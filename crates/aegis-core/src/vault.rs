//! Secure Storage: age-encrypted vault (ADR 0002, 0006).
//!
//! * One standard `.age` file per secret version: `vault/<vault-id>/<version>.age`.
//!   `vault-id` is a random UUID so file names reveal nothing.
//! * Identity (hybrid ML-KEM-768 + X25519, `age::pq`) stored in the OS keychain or in `keys/identity.txt` (0600).
//! * Retired identities are kept (and tried for decryption) until explicitly retired, so an
//!   interrupted rotation is recoverable.
//! * All writes are atomic and serialized by an exclusive lock on `$AEGIS_HOME/.lock`.

use crate::error::{Code, Error, Result, io_ctx};
use crate::fingerprint::Fingerprinter;
use crate::paths::{AegisHome, ensure_private_dir, write_atomic};
use crate::secret::SecretValue;
use age::secrecy::ExposeSecret;
use serde::Serialize;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use zeroize::Zeroizing;

const KEYCHAIN_SERVICE: &str = "dev.aegis.vault";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackend {
    File,
    Keychain,
}

impl KeyBackend {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "file" => Some(Self::File),
            "keychain" => Some(Self::Keychain),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Keychain => "keychain",
        }
    }
}

/// Isolation level reported by `aegis doctor` and enforced by the gateway (THREAT_MODEL A2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Isolation {
    /// identity readable by any same-user process
    None,
    /// identity in the OS keychain (access-controlled per application)
    Keychain,
    /// gateway runs as a different OS user than the caller
    SeparateUser,
}

pub struct Vault {
    home: AegisHome,
    identity: age::pq::Identity,
    retired: Vec<age::pq::Identity>,
    backend: KeyBackend,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("home", &self.home.root())
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

fn keychain_account(home: &AegisHome) -> String {
    // One keychain item per AEGIS_HOME (tests and multiple homes must not collide).
    format!(
        "identity:{}",
        crate::fingerprint::sha256_hex(home.root().to_string_lossy().as_bytes())[..16].to_owned()
    )
}

fn store_identity(home: &AegisHome, backend: KeyBackend, id: &age::pq::Identity) -> Result<()> {
    let secret = id.to_string();
    match backend {
        KeyBackend::File => write_atomic(
            &home.keys_dir().join("identity.txt"),
            secret.expose_secret().as_bytes(),
        ),
        KeyBackend::Keychain => {
            let e = keyring::Entry::new(KEYCHAIN_SERVICE, &keychain_account(home))
                .map_err(|_| Error::new(Code::Crypto, "OS keychain unavailable"))?;
            e.set_password(secret.expose_secret())
                .map_err(|_| Error::new(Code::Crypto, "cannot store identity in the OS keychain"))
        }
    }
}

fn load_identity(home: &AegisHome, backend: KeyBackend) -> Result<age::pq::Identity> {
    let s: Zeroizing<String> = match backend {
        KeyBackend::File => {
            let p = home.keys_dir().join("identity.txt");
            let mut f = crate::paths::open_nofollow(&p)
                .map_err(|e| io_ctx(e, "cannot read identity", &p))?;
            let mut s = String::new();
            f.read_to_string(&mut s)
                .map_err(|e| io_ctx(e, "cannot read identity", &p))?;
            Zeroizing::new(s)
        }
        KeyBackend::Keychain => {
            let e = keyring::Entry::new(KEYCHAIN_SERVICE, &keychain_account(home))
                .map_err(|_| Error::new(Code::Crypto, "OS keychain unavailable"))?;
            Zeroizing::new(e.get_password().map_err(|_| {
                Error::new(Code::Locked, "cannot read identity from the OS keychain")
            })?)
        }
    };
    parse_identity(&s)
}

pub fn parse_identity(s: &str) -> Result<age::pq::Identity> {
    let line = s
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("AGE-SECRET-KEY-PQ-"))
        .ok_or_else(|| Error::new(Code::Crypto, "no age identity found"))?;
    age::pq::Identity::from_str(line).map_err(|_| Error::new(Code::Crypto, "invalid age identity"))
}

pub fn read_backend(home: &AegisHome) -> Result<KeyBackend> {
    let p = home.keys_dir().join("backend");
    let s = std::fs::read_to_string(&p).map_err(|_| {
        Error::new(Code::NotInitialized, "AEGIS is not initialized").with_hint("run `aegis init`")
    })?;
    KeyBackend::parse(&s).ok_or_else(|| Error::internal("unknown key backend marker"))
}

pub fn keychain_available() -> bool {
    cfg!(any(target_os = "macos", target_os = "linux"))
        && keyring::Entry::new(KEYCHAIN_SERVICE, "probe").is_ok()
}

/// Encrypt to recipients (standard age binary format).
pub fn encrypt_to(recipients: &[age::pq::Recipient], plaintext: &[u8]) -> Result<Vec<u8>> {
    let rs: Vec<&dyn age::Recipient> = recipients
        .iter()
        .map(|r| r as &dyn age::Recipient)
        .collect();
    let enc = age::Encryptor::with_recipients(rs.into_iter())
        .map_err(|_| Error::new(Code::Crypto, "no recipients"))?;
    let mut out = vec![];
    let mut w = enc
        .wrap_output(&mut out)
        .map_err(|_| Error::new(Code::Crypto, "encryption failed"))?;
    w.write_all(plaintext)
        .map_err(|_| Error::new(Code::Crypto, "encryption failed"))?;
    w.finish()
        .map_err(|_| Error::new(Code::Crypto, "encryption failed"))?;
    Ok(out)
}

pub fn decrypt_with(
    identities: &[&age::pq::Identity],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let dec =
        age::Decryptor::new(ciphertext).map_err(|_| Error::new(Code::Crypto, "not an age file"))?;
    let ids = identities.iter().map(|i| *i as &dyn age::Identity);
    let mut r = dec
        .decrypt(ids)
        .map_err(|_| Error::new(Code::Crypto, "decryption failed (wrong identity?)"))?;
    let mut out = Zeroizing::new(vec![]);
    r.read_to_end(&mut out)
        .map_err(|_| Error::new(Code::Crypto, "decryption failed (corrupt ciphertext)"))?;
    Ok(out)
}

pub fn encrypt_with_passphrase(passphrase: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let enc = age::Encryptor::with_user_passphrase(age::secrecy::SecretString::from(
        passphrase.to_owned(),
    ));
    let mut out = vec![];
    let mut w = enc
        .wrap_output(&mut out)
        .map_err(|_| Error::new(Code::Crypto, "encryption failed"))?;
    w.write_all(plaintext)
        .map_err(|_| Error::new(Code::Crypto, "encryption failed"))?;
    w.finish()
        .map_err(|_| Error::new(Code::Crypto, "encryption failed"))?;
    Ok(out)
}

pub fn decrypt_with_passphrase(passphrase: &str, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let dec =
        age::Decryptor::new(ciphertext).map_err(|_| Error::new(Code::Crypto, "not an age file"))?;
    let id = age::scrypt::Identity::new(age::secrecy::SecretString::from(passphrase.to_owned()));
    let mut r = dec
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .map_err(|_| Error::new(Code::Crypto, "wrong passphrase or corrupt file"))?;
    let mut out = Zeroizing::new(vec![]);
    r.read_to_end(&mut out)
        .map_err(|_| Error::new(Code::Crypto, "decryption failed"))?;
    Ok(out)
}

struct HomeLock {
    _file: std::fs::File,
}

fn lock_home(home: &AegisHome) -> Result<HomeLock> {
    use std::os::unix::io::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.lock_path())
        .map_err(|e| io_ctx(e, "cannot open lock", &home.lock_path()))?;
    crate::paths::set_private_file(&home.lock_path())?;
    // SAFETY: valid fd; flock blocks until the exclusive lock is acquired. Released on close.
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(Error::new(Code::Locked, "cannot lock AEGIS_HOME"));
    }
    Ok(HomeLock { _file: f })
}

impl Vault {
    /// Initialize keys for a new home. Idempotent: refuses to overwrite an existing identity.
    pub fn init(home: &AegisHome, backend: KeyBackend) -> Result<()> {
        home.ensure_dirs()?;
        let marker = home.keys_dir().join("backend");
        if marker.exists() {
            return Err(Error::conflict("vault already initialized")
                .with_hint("use `aegis key rotate` to change keys"));
        }
        let _l = lock_home(home)?;
        let id = age::pq::Identity::generate();
        store_identity(home, backend, &id)?;
        // public recipient is not secret; kept for encrypt-only callers (backups, other machines)
        write_atomic(
            &home.keys_dir().join("recipient.txt"),
            id.to_public().to_string().as_bytes(),
        )?;
        // fingerprint key, encrypted in the vault
        let fk = Fingerprinter::random_key();
        let enc = encrypt_to(&[id.to_public()], &fk)?;
        write_atomic(&home.vault_dir().join("_system/fingerprint.age"), &enc)?;
        // file digest key (change detection only) — not secret-grade, 0600
        write_atomic(
            &home.keys_dir().join("scan.key"),
            hex::encode(Fingerprinter::random_key()).as_bytes(),
        )?;
        write_atomic(&marker, backend.as_str().as_bytes())?;
        Ok(())
    }

    /// Unlock: load the current identity (and retired ones for decryption).
    pub fn unlock(home: &AegisHome) -> Result<Self> {
        let backend = read_backend(home)?;
        let identity = load_identity(home, backend)?;
        let mut retired = vec![];
        if let Ok(rd) = std::fs::read_dir(home.keys_dir().join("retired")) {
            for e in rd.flatten() {
                if let Ok(s) = std::fs::read_to_string(e.path()) {
                    let s = Zeroizing::new(s);
                    if let Ok(i) = parse_identity(&s) {
                        retired.push(i);
                    }
                }
            }
        }
        Ok(Self {
            home: home.clone(),
            identity,
            retired,
            backend,
        })
    }

    /// Unlock with an explicitly provided identity (restore, tests).
    pub fn with_identity(
        home: &AegisHome,
        identity: age::pq::Identity,
        backend: KeyBackend,
    ) -> Self {
        Self {
            home: home.clone(),
            identity,
            retired: vec![],
            backend,
        }
    }

    pub fn backend(&self) -> KeyBackend {
        self.backend
    }

    pub fn isolation(&self) -> Isolation {
        match self.backend {
            KeyBackend::File => Isolation::None,
            KeyBackend::Keychain => Isolation::Keychain,
        }
    }

    pub fn recipient(&self) -> age::pq::Recipient {
        self.identity.to_public()
    }

    fn identities(&self) -> Vec<&age::pq::Identity> {
        std::iter::once(&self.identity)
            .chain(self.retired.iter())
            .collect()
    }

    fn secret_dir(&self, vault_id: &str) -> Result<PathBuf> {
        if uuid::Uuid::parse_str(vault_id).is_err() {
            return Err(Error::invalid("invalid vault id"));
        }
        Ok(self.home.vault_dir().join(vault_id))
    }

    fn versions(dir: &Path) -> Vec<u32> {
        let mut v: Vec<u32> = std::fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str()?.strip_suffix(".age")?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        v.sort_unstable();
        v
    }

    /// Store a new version. Returns the version number (1-based).
    pub fn put(&self, vault_id: &str, value: &SecretValue) -> Result<u32> {
        let dir = self.secret_dir(vault_id)?;
        let _l = lock_home(&self.home)?;
        ensure_private_dir(&dir)?;
        let next = Self::versions(&dir).last().copied().unwrap_or(0) + 1;
        let enc = encrypt_to(&[self.recipient()], value.expose())?;
        write_atomic(&dir.join(format!("{next}.age")), &enc)?;
        Ok(next)
    }

    pub fn get(&self, vault_id: &str, version: Option<u32>) -> Result<SecretValue> {
        let dir = self.secret_dir(vault_id)?;
        let v = match version {
            Some(v) => v,
            None => *Self::versions(&dir)
                .last()
                .ok_or_else(|| Error::not_found("secret has no stored versions"))?,
        };
        let p = dir.join(format!("{v}.age"));
        let mut f = crate::paths::open_nofollow(&p)
            .map_err(|_| Error::not_found(format!("version {v} not found")))?;
        let mut buf = vec![];
        f.read_to_end(&mut buf)
            .map_err(|e| io_ctx(e, "cannot read", &p))?;
        let pt = decrypt_with(&self.identities(), &buf)?;
        Ok(SecretValue::new(pt.to_vec()))
    }

    pub fn list_versions(&self, vault_id: &str) -> Result<Vec<u32>> {
        Ok(Self::versions(&self.secret_dir(vault_id)?))
    }

    pub fn fingerprinter(&self) -> Result<Fingerprinter> {
        let p = self.home.vault_dir().join("_system/fingerprint.age");
        let buf = std::fs::read(&p).map_err(|e| io_ctx(e, "cannot read", &p))?;
        let pt = decrypt_with(&self.identities(), &buf)?;
        let key: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| Error::new(Code::Crypto, "corrupt fingerprint key"))?;
        Ok(Fingerprinter::for_values(key))
    }

    /// Rotate the vault identity: re-encrypt every blob to a new identity. The old identity
    /// is moved to `keys/retired/`. Returns the number of re-encrypted files.
    pub fn rotate(&mut self) -> Result<usize> {
        let _l = lock_home(&self.home)?;
        let new_id = age::pq::Identity::generate();
        let new_r = new_id.to_public();
        // 1. retire the old identity first (crash-safe: it stays available for decryption)
        let ts = crate::paths::now().unix_timestamp();
        write_atomic(
            &self
                .home
                .keys_dir()
                .join("retired")
                .join(format!("{ts}.txt")),
            self.identity.to_string().expose_secret().as_bytes(),
        )?;
        // 2. re-encrypt everything
        let mut n = 0;
        let mut files = vec![];
        collect_age_files(&self.home.vault_dir(), &mut files)?;
        for p in files {
            let buf = std::fs::read(&p).map_err(|e| io_ctx(e, "cannot read", &p))?;
            let pt = decrypt_with(&self.identities(), &buf)?;
            let enc = encrypt_to(std::slice::from_ref(&new_r), &pt)?;
            write_atomic(&p, &enc)?;
            n += 1;
        }
        // 3. switch the active identity
        store_identity(&self.home, self.backend, &new_id)?;
        write_atomic(
            &self.home.keys_dir().join("recipient.txt"),
            new_r.to_string().as_bytes(),
        )?;
        let old = std::mem::replace(&mut self.identity, new_id);
        self.retired.push(old);
        Ok(n)
    }

    /// Delete retired identities after a successful rotation has been verified.
    pub fn retire_old_identities(&mut self) -> Result<usize> {
        let dir = self.home.keys_dir().join("retired");
        let mut n = 0;
        for e in std::fs::read_dir(&dir)
            .map_err(|e| io_ctx(e, "cannot list", &dir))?
            .flatten()
        {
            std::fs::remove_file(e.path()).map_err(|e2| io_ctx(e2, "cannot remove", &e.path()))?;
            n += 1;
        }
        self.retired.clear();
        Ok(n)
    }

    /// Export the identity wrapped with a passphrase (age scrypt) for offline recovery.
    pub fn export_identity(&self, passphrase: &str) -> Result<Vec<u8>> {
        if passphrase.chars().count() < 12 {
            return Err(Error::invalid("passphrase must be at least 12 characters"));
        }
        encrypt_with_passphrase(
            passphrase,
            self.identity.to_string().expose_secret().as_bytes(),
        )
    }

    /// Plaintext identity string (age-keygen format) — only for writing into a new home.
    pub(crate) fn identity(&self) -> &age::pq::Identity {
        &self.identity
    }
}

fn collect_age_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in std::fs::read_dir(dir)
        .map_err(|e| io_ctx(e, "cannot list", dir))?
        .flatten()
    {
        let ft = e
            .file_type()
            .map_err(|e2| io_ctx(e2, "cannot stat", &e.path()))?;
        if ft.is_dir() {
            collect_age_files(&e.path(), out)?;
        } else if ft.is_file() && e.path().extension().map(|x| x == "age").unwrap_or(false) {
            out.push(e.path());
        }
    }
    Ok(())
}

/// Install an identity into a fresh home (used by restore).
pub fn install_identity(home: &AegisHome, backend: KeyBackend, identity_text: &str) -> Result<()> {
    home.ensure_dirs()?;
    let id = parse_identity(identity_text)?;
    store_identity(home, backend, &id)?;
    write_atomic(
        &home.keys_dir().join("recipient.txt"),
        id.to_public().to_string().as_bytes(),
    )?;
    if !home.keys_dir().join("scan.key").exists() {
        write_atomic(
            &home.keys_dir().join("scan.key"),
            hex::encode(Fingerprinter::random_key()).as_bytes(),
        )?;
    }
    write_atomic(
        &home.keys_dir().join("backend"),
        backend.as_str().as_bytes(),
    )?;
    Ok(())
}

pub fn identity_text(v: &Vault) -> Zeroizing<String> {
    Zeroizing::new(v.identity().to_string().expose_secret().to_string())
}

/// Load the file-digest key (no unlock required).
pub fn scan_digester(home: &AegisHome) -> Result<Fingerprinter> {
    let p = home.keys_dir().join("scan.key");
    let s = Zeroizing::new(std::fs::read_to_string(&p).map_err(|_| {
        Error::new(Code::NotInitialized, "AEGIS is not initialized").with_hint("run `aegis init`")
    })?);
    let bytes =
        Zeroizing::new(hex::decode(s.trim()).map_err(|_| Error::internal("corrupt scan key"))?);
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::internal("corrupt scan key"))?;
    Ok(Fingerprinter::for_files(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> (tempfile::TempDir, AegisHome) {
        let t = tempfile::tempdir().unwrap();
        let h = AegisHome::at(t.path().join("home"));
        Vault::init(&h, KeyBackend::File).unwrap();
        (t, h)
    }

    #[test]
    fn vault_roundtrip_and_versions() {
        let (_t, h) = home();
        let v = Vault::unlock(&h).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        assert_eq!(
            v.put(&id, &SecretValue::from_str_value("AEGIS-CANARY-v1abcdef"))
                .unwrap(),
            1
        );
        assert_eq!(
            v.put(&id, &SecretValue::from_str_value("AEGIS-CANARY-v2abcdef"))
                .unwrap(),
            2
        );
        assert_eq!(v.get(&id, None).unwrap().expose(), b"AEGIS-CANARY-v2abcdef");
        assert_eq!(
            v.get(&id, Some(1)).unwrap().expose(),
            b"AEGIS-CANARY-v1abcdef"
        );
        // ciphertext on disk does not contain the plaintext
        let raw = std::fs::read(h.vault_dir().join(&id).join("1.age")).unwrap();
        assert!(!raw.windows(12).any(|w| w == b"AEGIS-CANARY"));
        assert!(v.get("../../etc", None).is_err());
    }

    #[test]
    fn init_is_not_destructive() {
        let (_t, h) = home();
        assert!(Vault::init(&h, KeyBackend::File).is_err());
    }

    #[test]
    fn key_rotation_reencrypts_all() {
        let (_t, h) = home();
        let mut v = Vault::unlock(&h).unwrap();
        let fp_before = v.fingerprinter().unwrap().fingerprint(b"x");
        let id = uuid::Uuid::new_v4().to_string();
        v.put(&id, &SecretValue::from_str_value("value-one"))
            .unwrap();
        let old_recipient = v.recipient().to_string();
        let n = v.rotate().unwrap();
        assert_eq!(n, 2); // secret + fingerprint key
        assert_ne!(v.recipient().to_string(), old_recipient);
        assert_eq!(v.retire_old_identities().unwrap(), 1);
        let v2 = Vault::unlock(&h).unwrap();
        assert_eq!(v2.get(&id, None).unwrap().expose(), b"value-one");
        assert_eq!(v2.fingerprinter().unwrap().fingerprint(b"x"), fp_before);
    }

    #[test]
    fn concurrent_vault_writes() {
        let (_t, h) = home();
        let id = uuid::Uuid::new_v4().to_string();
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let h = h.clone();
                let id = id.clone();
                std::thread::spawn(move || {
                    let v = Vault::unlock(&h).unwrap();
                    v.put(&id, &SecretValue::from_str_value(&format!("value-{i}")))
                        .unwrap()
                })
            })
            .collect();
        let mut versions: Vec<u32> = handles.into_iter().map(|j| j.join().unwrap()).collect();
        versions.sort();
        assert_eq!(versions, (1..=8).collect::<Vec<_>>());
    }

    #[test]
    fn identity_export_roundtrip() {
        let (_t, h) = home();
        let v = Vault::unlock(&h).unwrap();
        assert!(v.export_identity("short").is_err());
        let blob = v.export_identity("correct horse battery staple").unwrap();
        let pt = decrypt_with_passphrase("correct horse battery staple", &blob).unwrap();
        assert_eq!(
            parse_identity(std::str::from_utf8(&pt).unwrap())
                .unwrap()
                .to_public()
                .to_string(),
            v.recipient().to_string()
        );
        assert!(decrypt_with_passphrase("wrong passphrase!!", &blob).is_err());
    }
}
