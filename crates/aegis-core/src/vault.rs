//! Secure Storage: age-encrypted vault (ADR 0002, 0006).
//!
//! * One standard `.age` file per secret version: `vault/<vault-id>/<version>.age`.
//!   `vault-id` is a random UUID so file names reveal nothing.
//! * Identity (hybrid ML-KEM-768 + X25519, `age::pq`) stored in the OS keychain or in `keys/identity.txt` (0600).
//! * Identities live in *slots* of the configured backend: `active`, `pending` (a rotation
//!   in progress) and `retired/<ts>`. With the keychain backend no slot is ever written to
//!   disk in plaintext. Every slot is tried for decryption, so no interruption of a rotation
//!   can make a value unreadable (ADR 0011).
//! * `keys/generation` changes whenever the set of identities changes; long-running processes
//!   (the gateway) reload when it does.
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
    /// Identity of an interrupted rotation (persisted before anything was encrypted to it).
    pending: Option<age::pq::Identity>,
    retired: Vec<age::pq::Identity>,
    backend: KeyBackend,
    generation: u64,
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
    // One keychain item per AEGIS home. Homes created by 1.1+ carry a random id in
    // keys/keychain-id (so a home built in a temporary directory, e.g. by restore, keeps its
    // items when moved); 1.0 homes fall back to a hash of the path.
    if let Ok(id) = std::fs::read_to_string(home.keys_dir().join("keychain-id"))
        && let id = id.trim()
        && !id.is_empty()
        && id.chars().all(|c| c.is_ascii_hexdigit())
    {
        return format!("identity:{id}");
    }
    format!(
        "identity:{}",
        crate::fingerprint::sha256_hex(home.root().to_string_lossy().as_bytes())[..16].to_owned()
    )
}

fn write_keychain_id(home: &AegisHome) -> Result<()> {
    write_atomic(
        &home.keys_dir().join("keychain-id"),
        uuid::Uuid::new_v4().simple().to_string().as_bytes(),
    )
}

/// A place where one identity is stored, in the configured backend.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Slot {
    Active,
    Pending,
    Retired(String),
}

impl Slot {
    fn file(&self, home: &AegisHome) -> PathBuf {
        match self {
            Slot::Active => home.keys_dir().join("identity.txt"),
            Slot::Pending => home.keys_dir().join("pending-identity.txt"),
            Slot::Retired(ts) => home.keys_dir().join("retired").join(format!("{ts}.txt")),
        }
    }
    fn account(&self, home: &AegisHome) -> String {
        // The active slot keeps the 1.0 account name.
        let base = keychain_account(home);
        match self {
            Slot::Active => base,
            Slot::Pending => format!("pending-{base}"),
            Slot::Retired(ts) => format!("retired-{ts}-{base}"),
        }
    }
}

fn keychain_entry(home: &AegisHome, slot: &Slot) -> Result<keyring::Entry> {
    keyring::Entry::new(KEYCHAIN_SERVICE, &slot.account(home))
        .map_err(|_| Error::new(Code::Crypto, "OS keychain unavailable"))
}

fn store_slot(
    home: &AegisHome,
    backend: KeyBackend,
    slot: &Slot,
    id: &age::pq::Identity,
) -> Result<()> {
    let secret = id.to_string();
    match backend {
        KeyBackend::File => {
            let p = slot.file(home);
            if let Some(d) = p.parent() {
                ensure_private_dir(d)?;
            }
            write_atomic(&p, secret.expose_secret().as_bytes())
        }
        KeyBackend::Keychain => keychain_entry(home, slot)?
            .set_password(secret.expose_secret())
            .map_err(|_| Error::new(Code::Crypto, "cannot store identity in the OS keychain")),
    }
}

/// `Ok(None)` when the slot is empty.
fn load_slot(
    home: &AegisHome,
    backend: KeyBackend,
    slot: &Slot,
) -> Result<Option<age::pq::Identity>> {
    let s: Zeroizing<String> = match backend {
        KeyBackend::File => {
            let p = slot.file(home);
            let mut f = match crate::paths::open_nofollow(&p) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(io_ctx(e, "cannot read identity", &p)),
            };
            let mut s = Zeroizing::new(String::new());
            f.read_to_string(&mut s)
                .map_err(|e| io_ctx(e, "cannot read identity", &p))?;
            s
        }
        KeyBackend::Keychain => match keychain_entry(home, slot)?.get_password() {
            Ok(s) => Zeroizing::new(s),
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(_) => {
                return Err(Error::new(
                    Code::Locked,
                    "cannot read identity from the OS keychain",
                ));
            }
        },
    };
    parse_identity(&s).map(Some)
}

fn delete_slot(home: &AegisHome, backend: KeyBackend, slot: &Slot) -> Result<()> {
    match backend {
        KeyBackend::File => match std::fs::remove_file(slot.file(home)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(io_ctx(e, "cannot remove", &slot.file(home)))
            }
            _ => Ok(()),
        },
        KeyBackend::Keychain => match keychain_entry(home, slot)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(Error::new(Code::Crypto, "cannot delete a keychain item")),
        },
    }
}

/// Store, then read back and compare: an identity that cannot be loaded again must never be
/// used to encrypt anything.
fn store_slot_verified(
    home: &AegisHome,
    backend: KeyBackend,
    slot: &Slot,
    id: &age::pq::Identity,
) -> Result<()> {
    store_slot(home, backend, slot, id)?;
    match load_slot(home, backend, slot)? {
        Some(back) if back.to_public().to_string() == id.to_public().to_string() => Ok(()),
        _ => Err(Error::new(
            Code::Crypto,
            "identity could not be read back from its key store; nothing was changed",
        )),
    }
}

/// Retired slot names (`keys/retired.idx` plus, for the file backend, `keys/retired/*.txt`).
/// The index holds timestamps only, never key material.
fn retired_slots(home: &AegisHome, backend: KeyBackend) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_to_string(home.keys_dir().join("retired.idx"))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .map(str::to_string)
        .collect();
    if backend == KeyBackend::File
        && let Ok(rd) = std::fs::read_dir(home.keys_dir().join("retired"))
    {
        for e in rd.flatten() {
            if let Some(ts) = e.file_name().to_str().and_then(|n| n.strip_suffix(".txt")) {
                v.push(ts.to_string());
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

fn write_retired_index(home: &AegisHome, slots: &[String]) -> Result<()> {
    let mut s = slots.join("\n");
    s.push('\n');
    write_atomic(&home.keys_dir().join("retired.idx"), s.as_bytes())
}

fn load_active(home: &AegisHome, backend: KeyBackend) -> Result<age::pq::Identity> {
    load_slot(home, backend, &Slot::Active)?.ok_or_else(|| match backend {
        KeyBackend::File => Error::new(
            Code::Locked,
            "cannot read identity: keys/identity.txt is missing",
        ),
        KeyBackend::Keychain => {
            Error::new(Code::Locked, "cannot read identity from the OS keychain")
        }
    })
}

/// Monotonic counter of key changes (`keys/generation`).
pub fn generation(home: &AegisHome) -> u64 {
    std::fs::read_to_string(home.keys_dir().join("generation"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn bump_generation(home: &AegisHome) -> Result<u64> {
    let g = generation(home) + 1;
    write_atomic(
        &home.keys_dir().join("generation"),
        g.to_string().as_bytes(),
    )?;
    Ok(g)
}

const JOURNAL: &str = "rotation.json";

/// Rotation journal (`keys/rotation.json`): public recipients only.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq)]
pub struct RotationJournal {
    pub format: String,
    pub old_recipient: String,
    pub new_recipient: String,
    pub started_at: String,
}

pub fn rotation_in_progress(home: &AegisHome) -> Result<Option<RotationJournal>> {
    let p = home.keys_dir().join(JOURNAL);
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|_| {
            Error::new(
                Code::Crypto,
                "corrupt rotation journal (keys/rotation.json)",
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_ctx(e, "cannot read", &p)),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RotationReport {
    pub reencrypted: usize,
    pub verified: usize,
    /// true when an interrupted rotation was completed
    pub resumed: bool,
    pub new_recipient: String,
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

pub(crate) struct HomeLock {
    _file: std::fs::File,
}

pub(crate) fn lock_home(home: &AegisHome) -> Result<HomeLock> {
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
        // checked again under the lock: two concurrent inits must not both create identities
        if marker.exists() {
            return Err(Error::conflict("vault already initialized")
                .with_hint("use `aegis key rotate` to change keys"));
        }
        write_keychain_id(home)?;
        let id = age::pq::Identity::generate();
        store_slot_verified(home, backend, &Slot::Active, &id)?;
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
        bump_generation(home)?;
        write_atomic(&marker, backend.as_str().as_bytes())?;
        Ok(())
    }

    /// Unlock: load the active identity, plus the pending (interrupted rotation) and retired
    /// identities, which are only used for decryption.
    pub fn unlock(home: &AegisHome) -> Result<Self> {
        let backend = read_backend(home)?;
        let generation = generation(home);
        let identity = load_active(home, backend)?;
        let pending = load_slot(home, backend, &Slot::Pending)?;
        let mut retired = vec![];
        for ts in retired_slots(home, backend) {
            // an unreadable retired slot must not lock the vault: the active identity still works
            if let Ok(Some(i)) = load_slot(home, backend, &Slot::Retired(ts)) {
                retired.push(i);
            }
        }
        Ok(Self {
            home: home.clone(),
            identity,
            pending,
            retired,
            backend,
            generation,
        })
    }

    /// True when another process rotated or retired keys since this vault was unlocked.
    pub fn is_stale(&self) -> bool {
        generation(&self.home) != self.generation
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
            pending: None,
            retired: vec![],
            backend,
            generation: generation(home),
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
            .chain(self.pending.iter())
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
        // Encrypt to the recipient on disk, read under the lock: a vault object opened before
        // another process rotated the keys must not write values for a retired identity.
        let enc = encrypt_to(&[current_recipient(&self.home)?], value.expose())?;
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

    /// Remove every stored version of a secret. Each file is overwritten with zeros before
    /// it is unlinked (best effort: copy-on-write filesystems and SSDs may keep old blocks;
    /// the blobs are encrypted either way).
    pub fn destroy(&self, vault_id: &str) -> Result<()> {
        let dir = self.secret_dir(vault_id)?;
        let _l = lock_home(&self.home)?;
        for v in Self::versions(&dir) {
            let p = dir.join(format!("{v}.age"));
            if let Ok(meta) = std::fs::symlink_metadata(&p)
                && meta.is_file()
            {
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&p) {
                    use std::io::Write;
                    let _ = f.write_all(&vec![0u8; meta.len() as usize]);
                    let _ = f.sync_all();
                }
                std::fs::remove_file(&p).map_err(|e| io_ctx(e, "cannot remove", &p))?;
            }
        }
        match std::fs::remove_dir(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_ctx(e, "cannot remove", &dir)),
        }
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

    /// Rotate the vault identity (ADR 0011). Crash-safe and resumable:
    ///
    /// 1. the new identity is stored in the `pending` slot and read back, and a journal with
    ///    both public recipients is written — before anything is encrypted to it;
    /// 2. every blob (all versions, the fingerprint key) is re-encrypted to it;
    /// 3. every blob is verified with the new identity alone;
    /// 4. commit: the old identity moves to a `retired` slot (same backend, never plaintext
    ///    with the keychain), the new one becomes `active`, `pending` and the journal go.
    ///
    /// Every identity in any slot is tried for decryption, so stopping at any point leaves
    /// every value readable. Calling `rotate` again completes an interrupted rotation.
    pub fn rotate(&mut self) -> Result<RotationReport> {
        let _l = lock_home(&self.home)?;
        // Reload under the lock: another process may have changed the keys.
        *self = Self::unlock(&self.home)?;
        let home = self.home.clone();
        let backend = self.backend;
        let (new_id, old_recipient, resumed) = match rotation_in_progress(&home)? {
            Some(j) => {
                let new_id = match load_slot(&home, backend, &Slot::Pending)? {
                    Some(i) if i.to_public().to_string() == j.new_recipient => i,
                    _ if self.identity.to_public().to_string() == j.new_recipient => {
                        load_active(&home, backend)?
                    }
                    _ => {
                        return Err(Error::new(
                            Code::Crypto,
                            "a rotation journal exists but its new identity is in no key slot",
                        )
                        .with_hint("no value was encrypted to it before it was stored; remove keys/rotation.json and retry"));
                    }
                };
                (new_id, j.old_recipient, true)
            }
            None => {
                let new_id = age::pq::Identity::generate();
                store_slot_verified(&home, backend, &Slot::Pending, &new_id)?;
                crate::failpoint::hit("rotate:after_pending")?;
                let j = RotationJournal {
                    format: "aegis-rotation/1".into(),
                    old_recipient: self.identity.to_public().to_string(),
                    new_recipient: new_id.to_public().to_string(),
                    started_at: crate::paths::now_rfc3339(),
                };
                write_atomic(
                    &home.keys_dir().join(JOURNAL),
                    &serde_json::to_vec_pretty(&j)?,
                )?;
                bump_generation(&home)?;
                crate::failpoint::hit("rotate:after_journal")?;
                (new_id, j.old_recipient, false)
            }
        };
        let new_r = new_id.to_public();
        let mut files = vec![];
        collect_age_files(&home.vault_dir(), &mut files)?;
        let mut n = 0;
        {
            let mut ids = self.identities();
            ids.push(&new_id);
            for p in &files {
                let buf = std::fs::read(p).map_err(|e| io_ctx(e, "cannot read", p))?;
                let pt = decrypt_with(&ids, &buf)?;
                write_atomic(p, &encrypt_to(std::slice::from_ref(&new_r), &pt)?)?;
                n += 1;
                if n == 1 {
                    crate::failpoint::hit("rotate:mid_reencrypt")?;
                }
            }
        }
        crate::failpoint::hit("rotate:after_reencrypt")?;
        for p in &files {
            let buf = std::fs::read(p).map_err(|e| io_ctx(e, "cannot read", p))?;
            decrypt_with(&[&new_id], &buf).map_err(|_| {
                Error::new(Code::Crypto, "verification failed: a re-encrypted file cannot be read with the new identity; old identities were kept")
            })?;
        }
        // ---- commit (each step idempotent)
        let already_retired = self
            .retired
            .iter()
            .any(|i| i.to_public().to_string() == old_recipient);
        if !already_retired {
            let old = std::iter::once(&self.identity)
                .chain(self.retired.iter())
                .find(|i| i.to_public().to_string() == old_recipient)
                .ok_or_else(|| {
                    Error::new(Code::Crypto, "the identity being replaced is not loaded")
                })?;
            let ts = format!(
                "{}-{}",
                crate::paths::now().unix_timestamp(),
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            );
            store_slot_verified(&home, backend, &Slot::Retired(ts.clone()), old)?;
            let mut idx = retired_slots(&home, backend);
            idx.push(ts);
            write_retired_index(&home, &idx)?;
        }
        crate::failpoint::hit("rotate:after_retire_old")?;
        if self.identity.to_public().to_string() != new_r.to_string() {
            store_slot_verified(&home, backend, &Slot::Active, &new_id)?;
        }
        write_atomic(
            &home.keys_dir().join("recipient.txt"),
            new_r.to_string().as_bytes(),
        )?;
        crate::failpoint::hit("rotate:after_activate")?;
        delete_slot(&home, backend, &Slot::Pending)?;
        crate::failpoint::hit("rotate:after_pending_deleted")?;
        std::fs::remove_file(home.keys_dir().join(JOURNAL))
            .map_err(|e| io_ctx(e, "cannot remove", &home.keys_dir().join(JOURNAL)))?;
        bump_generation(&home)?;
        *self = Self::unlock(&home)?;
        Ok(RotationReport {
            reencrypted: n,
            verified: files.len(),
            resumed,
            new_recipient: new_r.to_string(),
        })
    }

    /// Delete retired identities. Refused while a rotation is unfinished, and only after every
    /// blob has been verified to decrypt with the active identity alone.
    pub fn retire_old_identities(&mut self) -> Result<usize> {
        let _l = lock_home(&self.home)?;
        *self = Self::unlock(&self.home)?;
        if rotation_in_progress(&self.home)?.is_some() {
            return Err(Error::conflict("a key rotation is unfinished")
                .with_hint("run `aegis key rotate` to complete it first"));
        }
        let mut files = vec![];
        collect_age_files(&self.home.vault_dir(), &mut files)?;
        for p in &files {
            let buf = std::fs::read(p).map_err(|e| io_ctx(e, "cannot read", p))?;
            decrypt_with(&[&self.identity], &buf).map_err(|_| {
                Error::new(
                    Code::Crypto,
                    format!(
                        "{} still needs a retired identity; nothing was deleted",
                        p.display()
                    ),
                )
                .with_hint("run `aegis key rotate` to re-encrypt everything to the active identity")
            })?;
        }
        let slots = retired_slots(&self.home, self.backend);
        for ts in &slots {
            delete_slot(&self.home, self.backend, &Slot::Retired(ts.clone()))?;
        }
        write_retired_index(&self.home, &[])?;
        if self.pending.is_some() {
            delete_slot(&self.home, self.backend, &Slot::Pending)?;
        }
        bump_generation(&self.home)?;
        *self = Self::unlock(&self.home)?;
        Ok(slots.len())
    }

    /// Decrypt one vault blob with any loaded identity (backup).
    pub(crate) fn decrypt_blob(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        decrypt_with(&self.identities(), ciphertext)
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

/// Create the keys of a home being restored: a **new** identity (the backup's identity or a
/// recovery identity is only used to read the backup, never installed), a new file-digest
/// key and the backend marker. Returns the new recipient.
pub(crate) fn init_keys_for_restore(
    home: &AegisHome,
    backend: KeyBackend,
) -> Result<age::pq::Recipient> {
    home.ensure_dirs()?;
    write_keychain_id(home)?;
    let id = age::pq::Identity::generate();
    store_slot_verified(home, backend, &Slot::Active, &id)?;
    let r = id.to_public();
    write_atomic(
        &home.keys_dir().join("recipient.txt"),
        r.to_string().as_bytes(),
    )?;
    write_atomic(
        &home.keys_dir().join("scan.key"),
        hex::encode(Fingerprinter::random_key()).as_bytes(),
    )?;
    bump_generation(home)?;
    write_atomic(
        &home.keys_dir().join("backend"),
        backend.as_str().as_bytes(),
    )?;
    Ok(r)
}

/// Remove every key slot of a home that is being discarded (failed restore).
pub(crate) fn discard_keys(home: &AegisHome, backend: KeyBackend) {
    let _ = delete_slot(home, backend, &Slot::Active);
    let _ = delete_slot(home, backend, &Slot::Pending);
}

/// Install an identity into a fresh home (used by restore).
pub fn install_identity(home: &AegisHome, backend: KeyBackend, identity_text: &str) -> Result<()> {
    home.ensure_dirs()?;
    let id = parse_identity(identity_text)?;
    store_slot_verified(home, backend, &Slot::Active, &id)?;
    bump_generation(home)?;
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

/// The active recipient as recorded on disk (`keys/recipient.txt`).
pub fn current_recipient(home: &AegisHome) -> Result<age::pq::Recipient> {
    let p = home.keys_dir().join("recipient.txt");
    let s = std::fs::read_to_string(&p).map_err(|e| io_ctx(e, "cannot read", &p))?;
    age::pq::Recipient::from_str(s.trim())
        .map_err(|_| Error::new(Code::Crypto, "corrupt keys/recipient.txt"))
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
        let n = v.rotate().unwrap().reencrypted;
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

    // ------------------------------------------------------------ rotation fault injection

    const STAGES: &[&str] = &[
        "rotate:after_pending",
        "rotate:after_journal",
        "rotate:mid_reencrypt",
        "rotate:after_reencrypt",
        "rotate:after_retire_old",
        "rotate:after_activate",
        "rotate:after_pending_deleted",
    ];

    /// Several secrets, several versions each.
    fn populate(h: &AegisHome) -> Vec<(String, u32, String)> {
        let v = Vault::unlock(h).unwrap();
        let mut out = vec![];
        for s in 0..5 {
            let id = uuid::Uuid::new_v4().to_string();
            for ver in 1..=3 {
                let val = format!("AEGIS-CANARY-rot{s}v{ver}");
                assert_eq!(v.put(&id, &SecretValue::from_str_value(&val)).unwrap(), ver);
                out.push((id.clone(), ver, val));
            }
        }
        out
    }

    fn all_readable(h: &AegisHome, expect: &[(String, u32, String)], fp: &str) {
        let v = Vault::unlock(h).unwrap();
        for (id, ver, val) in expect {
            assert_eq!(v.get(id, Some(*ver)).unwrap().expose(), val.as_bytes());
        }
        assert_eq!(v.fingerprinter().unwrap().fingerprint(b"x"), fp);
    }

    #[test]
    fn rotation_survives_an_interruption_at_every_stage() {
        for stage in STAGES {
            let (_t, h) = home();
            let expect = populate(&h);
            let fp = Vault::unlock(&h)
                .unwrap()
                .fingerprinter()
                .unwrap()
                .fingerprint(b"x");
            let before = Vault::unlock(&h).unwrap().recipient().to_string();
            // interrupted rotation: the error leaves the files exactly as a crash would
            crate::failpoint::set(Some(stage));
            let mut v = Vault::unlock(&h).unwrap();
            assert!(v.rotate().is_err(), "{stage}: failpoint did not fire");
            crate::failpoint::set(None);
            // 1. every value of every version is still readable by a fresh process
            all_readable(&h, &expect, &fp);
            // 2. writes during the interrupted state stay readable after completion
            let extra = uuid::Uuid::new_v4().to_string();
            Vault::unlock(&h)
                .unwrap()
                .put(&extra, &SecretValue::from_str_value("AEGIS-CANARY-during"))
                .unwrap();
            // 3. retiring is refused while the rotation is unfinished (or the commit is partial)
            if rotation_in_progress(&h).unwrap().is_some() {
                assert!(Vault::unlock(&h).unwrap().retire_old_identities().is_err());
            }
            // 4. rotate again completes it (or, if it had completed, rotates once more)
            let mut v = Vault::unlock(&h).unwrap();
            let r = v.rotate().unwrap();
            assert!(rotation_in_progress(&h).unwrap().is_none());
            assert_ne!(r.new_recipient, before, "{stage}");
            all_readable(&h, &expect, &fp);
            // 5. after retiring old identities, everything is still readable
            v.retire_old_identities().unwrap();
            all_readable(&h, &expect, &fp);
            let v = Vault::unlock(&h).unwrap();
            assert_eq!(
                v.get(&extra, None).unwrap().expose(),
                b"AEGIS-CANARY-during"
            );
            assert!(v.pending.is_none() && v.retired.is_empty(), "{stage}");
            assert!(!h.keys_dir().join("pending-identity.txt").exists());
        }
    }

    #[test]
    fn stale_vault_object_cannot_write_for_a_retired_identity() {
        let (_t, h) = home();
        let stale = Vault::unlock(&h).unwrap();
        let mut other = Vault::unlock(&h).unwrap();
        other.rotate().unwrap();
        other.retire_old_identities().unwrap();
        assert!(stale.is_stale());
        let id = uuid::Uuid::new_v4().to_string();
        stale
            .put(&id, &SecretValue::from_str_value("AEGIS-CANARY-stale"))
            .unwrap();
        // readable by the current identity alone
        assert_eq!(
            Vault::unlock(&h).unwrap().get(&id, None).unwrap().expose(),
            b"AEGIS-CANARY-stale"
        );
    }

    #[test]
    fn concurrent_writes_during_rotation_stay_readable() {
        let (_t, h) = home();
        populate(&h);
        let writers: Vec<_> = (0..4)
            .map(|i| {
                let h = h.clone();
                std::thread::spawn(move || {
                    let mut ids = vec![];
                    for k in 0..10 {
                        let id = uuid::Uuid::new_v4().to_string();
                        let v = Vault::unlock(&h).unwrap();
                        v.put(
                            &id,
                            &SecretValue::from_str_value(&format!("AEGIS-CANARY-c{i}-{k}")),
                        )
                        .unwrap();
                        ids.push((id, format!("AEGIS-CANARY-c{i}-{k}")));
                    }
                    ids
                })
            })
            .collect();
        let rot = {
            let h = h.clone();
            std::thread::spawn(move || {
                let mut v = Vault::unlock(&h).unwrap();
                v.rotate().unwrap();
                v.rotate().unwrap();
            })
        };
        rot.join().unwrap();
        let written: Vec<_> = writers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect();
        let mut v = Vault::unlock(&h).unwrap();
        v.retire_old_identities().unwrap();
        for (id, val) in written {
            assert_eq!(v.get(&id, None).unwrap().expose(), val.as_bytes());
        }
    }

    #[test]
    fn retired_identities_live_in_slots_and_retire_verifies_first() {
        let (_t, h) = home();
        populate(&h);
        let mut v = Vault::unlock(&h).unwrap();
        v.rotate().unwrap();
        assert_eq!(retired_slots(&h, KeyBackend::File).len(), 1);
        // a blob still encrypted to the retired identity blocks retirement
        let old = Vault::unlock(&h).unwrap().retired[0].to_public();
        let id = uuid::Uuid::new_v4().to_string();
        let dir = h.vault_dir().join(&id);
        ensure_private_dir(&dir).unwrap();
        write_atomic(
            &dir.join("1.age"),
            &encrypt_to(&[old], b"AEGIS-CANARY-old").unwrap(),
        )
        .unwrap();
        let e = Vault::unlock(&h)
            .unwrap()
            .retire_old_identities()
            .unwrap_err();
        assert!(
            e.message.contains("still needs a retired identity"),
            "{}",
            e.message
        );
        assert_eq!(retired_slots(&h, KeyBackend::File).len(), 1);
        // rotate re-encrypts it; then retirement succeeds
        let mut v = Vault::unlock(&h).unwrap();
        v.rotate().unwrap();
        assert_eq!(v.retire_old_identities().unwrap(), 2);
        assert_eq!(
            Vault::unlock(&h).unwrap().get(&id, None).unwrap().expose(),
            b"AEGIS-CANARY-old"
        );
    }
}
