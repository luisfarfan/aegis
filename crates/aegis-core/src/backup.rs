//! Encrypted backup and restore (ADR 0013, docs/backup-recovery.md).
//!
//! Format `aegis-backup/2`: one age file, encrypted to every backup recipient, containing a tar
//! of `manifest.json`, a consistent copy of `registry.db` and every vault blob (all versions
//! plus the fingerprint key). **Each blob is re-encrypted to the same recipient set**, so any
//! one recipient identity — the vault's or an independent recovery identity — can restore the
//! whole backup on its own. The manifest lists the SHA-256 and size of every entry.
//!
//! The vault identity is never included. Restore:
//! * reads the backup with the given identity (vault or recovery) and never installs it: the
//!   restored home gets a **new** identity, and every blob is re-encrypted to it;
//! * validates the whole archive before writing anything (regular files only, safe and
//!   expected paths, no duplicates, hashes and sizes match the manifest, nothing missing);
//! * builds the home in a temporary directory next to the target, verifies that every
//!   version of every secret decrypts, then renames it into place — an interruption never
//!   leaves a partial home at the target;
//! * revokes every session, expires every pending or approved access request, revokes every
//!   approved run profile and suspends every device: a restore never reactivates permissions.
//!
//! Format `aegis-backup/1` (1.0) is still readable, with the identity it was made for.

use crate::error::{Code, Error, Result};
use crate::fingerprint::sha256_hex;
use crate::paths::{AegisHome, ensure_private_dir, write_atomic};
use crate::registry::Registry;
use crate::vault::{self, KeyBackend, Vault};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path};
use std::str::FromStr;
use zeroize::Zeroizing;

const FORMAT: &str = "aegis-backup/2";
const FORMAT_V1: &str = "aegis-backup/1";
const MAX_ENTRIES: usize = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EntryInfo {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format: String,
    pub aegis_version: String,
    pub created_at: String,
    pub vault_files: usize,
    pub secrets: i64,
    #[serde(default)]
    pub secret_versions: i64,
    pub recipients: Vec<String>,
    /// v2: every entry except the manifest itself
    #[serde(default)]
    pub entries: Vec<EntryInfo>,
}

/// Drop every trigger and view (AEGIS defines none) and refuse a database that still has
/// some. Runs before the registry is opened through `Registry::open`, whose migrations write.
fn strip_planted_schema(db: &Path) -> Result<usize> {
    let conn = rusqlite::Connection::open(db)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF;")?;
    let objs: Vec<(String, String)> = conn
        .prepare("SELECT type, name FROM sqlite_master WHERE type IN ('trigger','view')")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    for (kind, name) in &objs {
        let q = name.replace('"', "\"\"");
        conn.execute_batch(&format!(
            "DROP {} IF EXISTS \"{q}\";",
            if kind == "trigger" { "TRIGGER" } else { "VIEW" }
        ))?;
    }
    let left: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('trigger','view')",
        [],
        |r| r.get(0),
    )?;
    if left > 0 {
        return Err(Error::invalid(
            "the backup's registry contains objects AEGIS never creates; refusing to restore it",
        ));
    }
    Ok(objs.len())
}

fn parse_recipients(v: &Vault, extra: &[String]) -> Result<Vec<age::pq::Recipient>> {
    let mut recipients = vec![v.recipient()];
    for r in extra {
        let r = age::pq::Recipient::from_str(r.trim()).map_err(|_| {
            // never echo the input: an identity pasted here by mistake must not be printed
            Error::invalid("invalid age recipient (expected age1pq1…; this takes a public recipient, never an identity)")
        })?;
        if !recipients.iter().any(|x| x.to_string() == r.to_string()) {
            recipients.push(r);
        }
    }
    Ok(recipients)
}

/// Create a backup. Holds the home lock, so no vault write or key rotation can interleave.
pub fn create(
    home: &AegisHome,
    reg: &Registry,
    v: &Vault,
    out: &Path,
    extra_recipients: &[String],
) -> Result<BackupManifest> {
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        return Err(Error::invalid(format!(
            "directory {} does not exist",
            parent.display()
        )));
    }
    let _lock = vault::lock_home(home)?;
    if vault::rotation_in_progress(home)?.is_some() {
        return Err(Error::conflict("a key rotation is unfinished")
            .with_hint("run `aegis key rotate` to complete it, then back up"));
    }
    // Reload under the lock so the identities match the blobs on disk.
    let v = if v.is_stale() {
        &Vault::unlock(home)?
    } else {
        v
    };
    let recipients = parse_recipients(v, extra_recipients)?;
    let tmp = tempfile::Builder::new()
        .prefix(".backup-")
        .tempdir_in(home.run_dir())?;
    let db_copy = tmp.path().join("registry.db");
    reg.conn
        .execute("VACUUM INTO ?1", [db_copy.to_string_lossy()])?;
    let db = std::fs::read(&db_copy)?;
    let mut files = vec![];
    collect(&home.vault_dir(), &home.vault_dir(), &mut files)?;
    // entries: (path, bytes) — blobs re-encrypted to the backup recipients
    let mut entries: Vec<(String, Vec<u8>)> = vec![("registry.db".into(), db)];
    for rel in &files {
        let blob = std::fs::read(home.vault_dir().join(rel))?;
        let pt = v.decrypt_blob(&blob)?;
        entries.push((format!("vault/{rel}"), vault::encrypt_to(&recipients, &pt)?));
    }
    let (secrets, versions): (i64, i64) = reg.conn.query_row(
        "SELECT COUNT(DISTINCT s.id), COUNT(v.version) FROM secrets s
         LEFT JOIN secret_versions v ON v.secret_id = s.id WHERE s.provider='aegis-vault'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let manifest = BackupManifest {
        format: FORMAT.into(),
        aegis_version: crate::VERSION.into(),
        created_at: crate::paths::now_rfc3339(),
        vault_files: files.len(),
        secrets,
        secret_versions: versions,
        recipients: recipients.iter().map(|r| r.to_string()).collect(),
        entries: entries
            .iter()
            .map(|(p, d)| EntryInfo {
                path: p.clone(),
                sha256: sha256_hex(d),
                size: d.len() as u64,
            })
            .collect(),
    };
    let mut tarbuf = vec![];
    {
        let mut t = tar::Builder::new(&mut tarbuf);
        let mut add = |name: &str, data: &[u8]| -> Result<()> {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o600);
            h.set_mtime(0);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            t.append_data(&mut h, name, data)
                .map_err(|_| Error::internal("tar write failed"))
        };
        add("manifest.json", &serde_json::to_vec_pretty(&manifest)?)?;
        for (p, d) in &entries {
            add(p, d)?;
        }
        t.finish()
            .map_err(|_| Error::internal("tar write failed"))?;
    }
    let enc = vault::encrypt_to(&recipients, &tarbuf)?;
    zeroize::Zeroize::zeroize(&mut tarbuf);
    crate::failpoint::hit("backup:before_write")?;
    write_atomic(out, &enc)?;
    Ok(manifest)
}

fn collect(base: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    for e in std::fs::read_dir(dir)?.flatten() {
        let ft = e.file_type()?;
        if ft.is_dir() {
            collect(base, &e.path(), out)?;
        } else if ft.is_file() {
            let rel = e
                .path()
                .strip_prefix(base)
                .map_err(|_| Error::internal("path"))?
                .to_string_lossy()
                .into_owned();
            if !rel.contains(".aegis-tmp-") {
                out.push(rel);
            }
        }
    }
    out.sort();
    Ok(())
}

/// `vault/_system/fingerprint.age` or `vault/<uuid>/<n>.age`, nothing else.
fn vault_entry_ok(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.as_slice() {
        ["_system", "fingerprint.age"] => true,
        [id, file] => {
            uuid::Uuid::parse_str(id).is_ok()
                && file.strip_suffix(".age").is_some_and(|n| {
                    !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit())
                })
        }
        _ => false,
    }
}

fn safe_rel(p: &Path) -> bool {
    p.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Parse and fully validate the archive in memory. Nothing is written.
fn read_archive(plain: &[u8]) -> Result<(BackupManifest, BTreeMap<String, Vec<u8>>)> {
    let mut archive = tar::Archive::new(plain);
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut manifest: Option<BackupManifest> = None;
    for entry in archive
        .entries()
        .map_err(|_| Error::invalid("corrupt backup archive"))?
    {
        let mut entry = entry.map_err(|_| Error::invalid("corrupt backup archive"))?;
        if entry.header().entry_type() != tar::EntryType::Regular {
            return Err(Error::invalid(
                "backup contains a non-file entry (link, directory or device)",
            ));
        }
        let path = entry
            .path()
            .map_err(|_| Error::invalid("bad entry path"))?
            .into_owned();
        if !safe_rel(&path) {
            return Err(Error::invalid("backup contains an unsafe path"));
        }
        let s = path
            .to_str()
            .ok_or_else(|| Error::invalid("backup contains a non-UTF-8 path"))?
            .to_string();
        let mut data = vec![];
        entry
            .read_to_end(&mut data)
            .map_err(|_| Error::invalid("corrupt or truncated backup entry"))?;
        if s == "manifest.json" {
            if manifest.is_some() {
                return Err(Error::invalid("backup contains a duplicate entry"));
            }
            let m: BackupManifest = serde_json::from_slice(&data)
                .map_err(|_| Error::invalid("backup manifest is not valid"))?;
            manifest = Some(m);
            continue;
        }
        let ok = s == "registry.db" || s.strip_prefix("vault/").is_some_and(vault_entry_ok);
        if !ok {
            return Err(Error::invalid(format!("unexpected entry {s} in backup")));
        }
        if entries.insert(s, data).is_some() {
            return Err(Error::invalid("backup contains a duplicate entry"));
        }
        if entries.len() > MAX_ENTRIES {
            return Err(Error::invalid("backup has too many entries"));
        }
    }
    let m = manifest.ok_or_else(|| Error::invalid("backup has no manifest"))?;
    match m.format.as_str() {
        FORMAT => {
            let listed: BTreeMap<&str, &EntryInfo> =
                m.entries.iter().map(|e| (e.path.as_str(), e)).collect();
            if listed.len() != m.entries.len() {
                return Err(Error::invalid("backup manifest lists an entry twice"));
            }
            for (p, d) in &entries {
                let e = listed.get(p.as_str()).ok_or_else(|| {
                    Error::invalid(format!("backup entry {p} is not in the manifest"))
                })?;
                if e.size != d.len() as u64 || e.sha256 != sha256_hex(d) {
                    return Err(Error::invalid(format!(
                        "backup entry {p} does not match its manifest hash (corrupt or tampered)"
                    )));
                }
            }
            if let Some(missing) = listed.keys().find(|p| !entries.contains_key(**p)) {
                return Err(Error::invalid(format!(
                    "backup is incomplete: {missing} is missing"
                )));
            }
        }
        FORMAT_V1 => {}
        other => {
            return Err(Error::unsupported(format!(
                "unsupported backup format {other}"
            )));
        }
    }
    if !entries.contains_key("registry.db") {
        return Err(Error::invalid(
            "backup is incomplete: registry.db is missing",
        ));
    }
    Ok((m, entries))
}

#[derive(Debug, Serialize)]
pub struct BackupCheck {
    pub manifest: BackupManifest,
    /// Vault files that decrypt with an identity of this vault
    pub readable_vault_files: usize,
    pub vault_files: usize,
}

/// Check a backup without restoring anything: it must decrypt with an identity of this
/// vault, every entry must match the manifest's hashes, and every vault file must decrypt.
/// Nothing is written and no value leaves this function.
pub fn verify(v: &Vault, backup: &Path) -> Result<BackupCheck> {
    let mut f = crate::paths::open_nofollow(backup)
        .map_err(|e| crate::error::io_ctx(e, "cannot open backup", backup))?;
    let mut enc = vec![];
    f.read_to_end(&mut enc)?;
    let plain = v.decrypt_blob(&enc).map_err(|_| {
        Error::new(
            Code::Crypto,
            "this vault's identities cannot decrypt the backup (another vault, or the file is corrupt or truncated)",
        )
    })?;
    let (manifest, entries) = read_archive(&plain)?;
    drop(plain);
    let mut vault_files = 0;
    let mut readable = 0;
    for (p, data) in &entries {
        if p.starts_with("vault/") && p.ends_with(".age") {
            vault_files += 1;
            if v.decrypt_blob(data).is_ok() {
                readable += 1;
            }
        }
    }
    Ok(BackupCheck {
        manifest,
        readable_vault_files: readable,
        vault_files,
    })
}

#[derive(Debug, Serialize)]
pub struct RestoreReport {
    pub manifest: BackupManifest,
    pub restored_files: usize,
    pub verified_secrets: usize,
    pub verified_versions: usize,
    pub revoked_sessions: usize,
    pub expired_requests: usize,
    pub revoked_profiles: usize,
    pub suspended_devices: usize,
    /// owner presence keys (ADR 0019): bound to the Secure Enclave of the device that made
    /// them; the owner enrolls again with `aegis owner init`
    pub revoked_owner_keys: usize,
    /// triggers/views found in the archive's registry and dropped (AEGIS creates none)
    pub dropped_schema_objects: usize,
    /// the policy restored with the registry (review it: it may be older than the current one)
    pub policy_sha256: Option<String>,
    pub home: String,
}

/// Restore into a location that does not exist yet (or is an empty directory).
/// `identity_text` (`AGE-SECRET-KEY-PQ-…`) may be the vault identity the backup was made
/// with, or any recovery identity it was encrypted to.
pub fn restore(
    target: &AegisHome,
    backup: &Path,
    identity_text: &str,
    backend: KeyBackend,
) -> Result<RestoreReport> {
    let root = target.root();
    let empty_dir = root.is_dir()
        && std::fs::read_dir(root)
            .map(|mut d| d.next().is_none())
            .unwrap_or(false);
    if root.exists() && !empty_dir {
        return Err(Error::conflict(format!(
            "{} is not empty; restore only into a new or empty location",
            root.display()
        )));
    }
    let parent = root
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        return Err(Error::invalid(format!(
            "directory {} does not exist",
            parent.display()
        )));
    }
    let identity = vault::parse_identity(identity_text)?;
    let mut f = crate::paths::open_nofollow(backup)
        .map_err(|e| crate::error::io_ctx(e, "cannot open backup", backup))?;
    let mut enc = vec![];
    f.read_to_end(&mut enc)?;
    let plain = vault::decrypt_with(&[&identity], &enc).map_err(|_| {
        Error::new(
            Code::Crypto,
            "cannot decrypt backup with the provided identity (wrong identity, or the file is corrupt or truncated)",
        )
    })?;
    let (manifest, entries) = read_archive(&plain)?;
    drop(plain);

    // Build the new home next to the target; move it into place only when verified.
    let staging = tempfile::Builder::new()
        .prefix(".aegis-restore-")
        .tempdir_in(parent)?;
    let home = AegisHome::at(staging.path().join("home"));
    let result = build_home(&home, &manifest, &entries, &identity, backend);
    let report = match result {
        Ok(r) => r,
        Err(e) => {
            vault::discard_keys(&home, backend);
            return Err(e);
        }
    };
    crate::failpoint::hit("restore:before_commit")?;
    if empty_dir {
        std::fs::remove_dir(root).map_err(|e| crate::error::io_ctx(e, "cannot replace", root))?;
    }
    std::fs::rename(home.root(), root)
        .map_err(|e| crate::error::io_ctx(e, "cannot move the restored home to", root))?;
    Ok(RestoreReport {
        home: root.display().to_string(),
        ..report
    })
}

fn build_home(
    home: &AegisHome,
    manifest: &BackupManifest,
    entries: &BTreeMap<String, Vec<u8>>,
    identity: &age::pq::Identity,
    backend: KeyBackend,
) -> Result<RestoreReport> {
    let recipient = vault::init_keys_for_restore(home, backend)?;
    let mut n = 0;
    for (p, data) in entries {
        if p == "registry.db" {
            write_atomic(&home.db_path(), data)?;
        } else if let Some(rel) = p.strip_prefix("vault/") {
            let pt: Zeroizing<Vec<u8>> = vault::decrypt_with(&[identity], data).map_err(|_| {
                Error::new(
                    Code::Crypto,
                    format!("{p} cannot be decrypted with the provided identity"),
                )
                .with_hint(if manifest.format == FORMAT_V1 {
                    "aegis-backup/1 blobs are readable only with the vault identity the backup was made with"
                } else {
                    "the backup is corrupt"
                })
            })?;
            let dest = home.vault_dir().join(rel);
            if let Some(d) = dest.parent() {
                ensure_private_dir(d)?;
            }
            write_atomic(
                &dest,
                &vault::encrypt_to(std::slice::from_ref(&recipient), &pt)?,
            )?;
        }
        n += 1;
        if n == 2 {
            crate::failpoint::hit("restore:mid_extract")?;
        }
    }
    // The archive's registry is attacker-chosen content (ADR 0013): AEGIS's schema has no
    // triggers or views, so any present were planted (a trigger could undo the revocations
    // below, or rewrite audit). Drop them before anything writes to the database.
    let planted = strip_planted_schema(&home.db_path())?;
    let reg = Registry::open(home)?;
    // ---- never reactivate permissions
    let now = crate::paths::now_rfc3339();
    let revoked_sessions = reg.conn.execute(
        "UPDATE sessions SET revoked_at=?1 WHERE revoked_at IS NULL",
        [&now],
    )?;
    let expired_requests = reg.conn.execute(
        "UPDATE access_requests SET status='expired', decided_at=?1, decided_by='restore'
         WHERE status IN ('pending','approved')",
        [&now],
    )?;
    let revoked_profiles = reg.conn.execute(
        "UPDATE run_profiles SET revoked_at=?1 WHERE revoked_at IS NULL",
        [&now],
    )?;
    let revoked_project_grants = reg.conn.execute(
        "UPDATE project_grants SET revoked_at=?1 WHERE revoked_at IS NULL",
        [&now],
    )?;
    let suspended_devices = reg.conn.execute(
        "UPDATE devices SET revoked_at=?1 WHERE revoked_at IS NULL",
        [&now],
    )?;
    let revoked_owner_keys = reg.conn.execute(
        "UPDATE owner_keys SET revoked_at=?1 WHERE revoked_at IS NULL",
        [&now],
    )?;
    let revoked_sessions = revoked_sessions
        + reg.conn.execute(
            "UPDATE owner_sessions SET revoked_at=?1 WHERE revoked_at IS NULL",
            [&now],
        )?;
    reg.conn.execute("DELETE FROM owner_challenges", [])?;
    // Generated .env files live on the machine the backup came from: forget them, so that
    // `aegis env clean` here never touches files at the same paths.
    reg.conn.execute("DELETE FROM generated_files", [])?;
    let policy_sha256 = crate::policy::active_info(&reg)?.map(|p| p.sha256);
    let _ = crate::audit::record(
        &reg,
        &crate::audit::Actor::human(),
        "backup.restore",
        None,
        "ok",
        serde_json::json!({"backup_created_at": manifest.created_at, "format": manifest.format,
            "revoked_sessions": revoked_sessions, "expired_requests": expired_requests,
            "revoked_profiles": revoked_profiles, "revoked_project_grants": revoked_project_grants, "suspended_devices": suspended_devices,
            "revoked_owner_keys": revoked_owner_keys, "dropped_schema_objects": planted}),
    );
    // ---- verify: the fingerprint key and every version of every vault secret
    let v = Vault::unlock(home)?;
    v.fingerprinter()?;
    let mut st = reg.conn.prepare(
        "SELECT s.vault_id, v.version FROM secrets s JOIN secret_versions v ON v.secret_id=s.id
         WHERE s.provider='aegis-vault' AND s.vault_id IS NOT NULL",
    )?;
    let rows: Vec<(String, u32)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut secrets = std::collections::BTreeSet::new();
    for (id, ver) in &rows {
        v.get(id, Some(*ver)).map_err(|_| {
            Error::new(
                Code::Crypto,
                format!(
                    "verification failed: version {ver} of a vault secret is missing or unreadable"
                ),
            )
        })?;
        secrets.insert(id.clone());
    }
    if manifest.format == FORMAT
        && (secrets.len() as i64 != manifest.secrets
            || rows.len() as i64 != manifest.secret_versions)
    {
        return Err(Error::invalid(format!(
            "verification failed: the backup lists {} secrets / {} versions, {} / {} were restored",
            manifest.secrets,
            manifest.secret_versions,
            secrets.len(),
            rows.len()
        )));
    }
    crate::failpoint::hit("restore:after_verify")?;
    Ok(RestoreReport {
        manifest: manifest.clone(),
        restored_files: n,
        verified_secrets: secrets.len(),
        verified_versions: rows.len(),
        revoked_sessions,
        expired_requests,
        revoked_profiles,
        suspended_devices,
        revoked_owner_keys,
        dropped_schema_objects: planted,
        policy_sha256,
        home: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SecretValue;

    fn setup(t: &tempfile::TempDir) -> (AegisHome, Registry, Vault) {
        let h = AegisHome::at(t.path().join("a"));
        Vault::init(&h, KeyBackend::File).unwrap();
        let v = Vault::unlock(&h).unwrap();
        let reg = Registry::open(&h).unwrap();
        for (r, vals) in [
            (
                "aegis://shared/dev/gemini",
                vec!["AEGIS-CANARY-bk-g1", "AEGIS-CANARY-bk-g2"],
            ),
            ("aegis://shop/prod/stripe", vec!["AEGIS-CANARY-bk-s1"]),
        ] {
            for val in vals {
                crate::secrets::put_value(
                    &reg,
                    &v,
                    r,
                    &SecretValue::from_str_value(val),
                    "test",
                    None,
                )
                .unwrap();
            }
        }
        (h, reg, v)
    }

    fn read_all(h: &AegisHome) -> Vec<(String, u32, Vec<u8>)> {
        let reg = Registry::open(h).unwrap();
        let v = Vault::unlock(h).unwrap();
        let mut st = reg
            .conn
            .prepare("SELECT s.ref, s.vault_id, v.version FROM secrets s JOIN secret_versions v ON v.secret_id=s.id ORDER BY 1,3")
            .unwrap();
        st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u32>(2)?,
            ))
        })
        .unwrap()
        .map(|r| {
            let (re, id, ver) = r.unwrap();
            (re, ver, v.get(&id, Some(ver)).unwrap().expose().to_vec())
        })
        .collect()
    }

    #[test]
    fn backup_restore_roundtrip() {
        let t = tempfile::tempdir().unwrap();
        let (h, reg, v) = setup(&t);
        let out = t.path().join("b.aegisbackup");
        let m = create(&h, &reg, &v, &out, &[]).unwrap();
        assert_eq!((m.secrets, m.secret_versions), (2, 3));
        let raw = std::fs::read(&out).unwrap();
        assert!(!raw.windows(12).any(|w| w == b"AEGIS-CANARY"));
        let id = vault::identity_text(&v);
        let h2 = AegisHome::at(t.path().join("restored"));
        let rep = restore(&h2, &out, &id, KeyBackend::File).unwrap();
        assert_eq!((rep.verified_secrets, rep.verified_versions), (2, 3));
        assert_eq!(read_all(&h2), read_all(&h));
        // the restored home has its own identity
        assert_ne!(
            Vault::unlock(&h2).unwrap().recipient().to_string(),
            v.recipient().to_string()
        );
        // restoring over an initialized home is refused
        assert!(restore(&h2, &out, &id, KeyBackend::File).is_err());
    }

    #[test]
    fn independent_recovery_identity_restores_everything() {
        // Regression (1.1.0 audit, P0 backup #1): extra recipients only protected the outer
        // container; the blobs inside stayed readable only by the vault identity.
        let t = tempfile::tempdir().unwrap();
        let (h, reg, v) = setup(&t);
        let recovery = age::pq::Identity::generate();
        let out = t.path().join("b.aegisbackup");
        create(&h, &reg, &v, &out, &[recovery.to_public().to_string()]).unwrap();
        let expected = read_all(&h);
        // the original vault is gone; only the recovery identity is left
        drop((reg, v));
        std::fs::remove_dir_all(h.root()).unwrap();
        let h2 = AegisHome::at(t.path().join("restored"));
        let rid = age::secrecy::ExposeSecret::expose_secret(&recovery.to_string()).to_string();
        let rep = restore(&h2, &out, &rid, KeyBackend::File).unwrap();
        assert_eq!(rep.verified_versions, 3);
        assert_eq!(read_all(&h2), expected);
    }

    #[test]
    fn restore_never_reactivates_permissions() {
        // Regression (1.1.0 audit, P0 backup #2): sessions active at backup time came back
        // active after a restore even if they had been revoked since.
        use crate::registry::model::PrincipalKind;
        let t = tempfile::tempdir().unwrap();
        let (h, reg, v) = setup(&t);
        let issued = crate::session::create(
            &reg,
            PrincipalKind::Agent,
            "test-agent",
            3600,
            crate::session::Scope::default(),
            "test",
            None,
        )
        .unwrap();
        let (s, token) = (issued.session, issued.token);
        let svc = crate::services::ServiceManifest::parse(
            "version: 1\nname: openai\nbase_url: https://api.example.com\nenvironment: development\ncredential: {ref: aegis://ai/development/openai/key, scheme: bearer}\noperations:\n  chat: {method: POST, path: /v1/chat, body: json}\n",
        )
        .unwrap();
        crate::services::apply(&reg, &svc).unwrap();
        let req = crate::session::request_access_for(
            &reg,
            &s,
            "service",
            "openai",
            "service.invoke",
            Some("chat"),
            Some("development"),
            Some("r"),
        )
        .unwrap();
        crate::session::decide(&reg, &req.id, true, "human").unwrap();
        // an owner presence key and a live owner session (ADR 0019): device-bound
        let key = crate::owner::testkey::TestKey::new();
        let ok = crate::owner::enroll(
            &reg,
            &key.public_b64(),
            crate::owner::KeyKind::Software,
            None,
        )
        .unwrap();
        let owner_session = crate::owner::open_session(&reg, &ok.id).unwrap();
        let out = t.path().join("b.aegisbackup");
        create(&h, &reg, &v, &out, &[]).unwrap();
        crate::session::revoke(&reg, &s.id).unwrap();
        let h2 = AegisHome::at(t.path().join("restored"));
        let rep = restore(&h2, &out, &vault::identity_text(&v), KeyBackend::File).unwrap();
        assert_eq!(
            (
                rep.revoked_sessions,
                rep.expired_requests,
                rep.revoked_owner_keys
            ),
            (2, 1, 1)
        );
        let reg2 = Registry::open(&h2).unwrap();
        assert!(crate::session::authenticate(&reg2, &token).is_err());
        assert!(crate::owner::authenticate(&reg2, &owner_session.token).is_err());
        assert!(
            crate::owner::keys(&reg2)
                .unwrap()
                .iter()
                .all(|k| k.revoked_at.is_some())
        );
        assert_eq!(
            crate::session::get_request(&reg2, &req.id).unwrap().status,
            "expired"
        );
    }

    #[test]
    fn backup_without_identity_is_useless() {
        let t = tempfile::tempdir().unwrap();
        let (h, reg, v) = setup(&t);
        let out = t.path().join("b.aegisbackup");
        create(&h, &reg, &v, &out, &[]).unwrap();
        let other = age::pq::Identity::generate();
        let h2 = AegisHome::at(t.path().join("x"));
        let e = restore(
            &h2,
            &out,
            age::secrecy::ExposeSecret::expose_secret(&other.to_string()),
            KeyBackend::File,
        )
        .unwrap_err();
        assert_eq!(e.code, Code::Crypto);
        assert!(!h2.root().exists());
    }

    /// Build a backup with arbitrary tar content, encrypted to `r` (an attacker who knows
    /// the public recipient can do the same; the content checks must hold anyway).
    fn forge(
        path: &Path,
        r: &age::pq::Recipient,
        build: impl FnOnce(&mut tar::Builder<&mut Vec<u8>>),
    ) {
        let mut buf = vec![];
        {
            let mut t = tar::Builder::new(&mut buf);
            build(&mut t);
            t.finish().unwrap();
        }
        std::fs::write(
            path,
            vault::encrypt_to(std::slice::from_ref(r), &buf).unwrap(),
        )
        .unwrap();
    }

    fn add(t: &mut tar::Builder<&mut Vec<u8>>, name: &str, data: &[u8]) {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o600);
        h.set_entry_type(tar::EntryType::Regular);
        // write the name raw so "../x" is not normalized by the builder
        let b = name.as_bytes();
        h.as_old_mut().name[..b.len()].copy_from_slice(b);
        h.set_cksum();
        t.append(&h, data).unwrap();
    }

    #[test]
    fn hostile_archives_are_rejected_and_leave_nothing_behind() {
        let t = tempfile::tempdir().unwrap();
        let (h, reg, v) = setup(&t);
        let good = t.path().join("good.aegisbackup");
        create(&h, &reg, &v, &good, &[]).unwrap();
        let plain = vault::decrypt_with(&[v_identity(&v)], &std::fs::read(&good).unwrap()).unwrap();
        let (m, entries) = read_archive(&plain).unwrap();
        let r = v.recipient();
        let id = vault::identity_text(&v);
        let manifest = serde_json::to_vec(&m).unwrap();
        type Build = Box<dyn Fn(&mut tar::Builder<&mut Vec<u8>>)>;
        let db = entries["registry.db"].clone();
        let blob = entries
            .iter()
            .find(|(k, _)| k.starts_with("vault/") && !k.contains("_system"))
            .unwrap();
        let (blob_name, blob_data) = (blob.0.clone(), blob.1.clone());
        let cases: Vec<(&str, Build)> = vec![
            ("path traversal", {
                let m = manifest.clone();
                Box::new(move |t| {
                    add(t, "manifest.json", &m);
                    add(t, "../escape", b"x");
                })
            }),
            ("absolute path", {
                let m = manifest.clone();
                Box::new(move |t| {
                    add(t, "manifest.json", &m);
                    add(t, "/tmp/abs", b"x");
                })
            }),
            ("unexpected name", {
                let m = manifest.clone();
                Box::new(move |t| {
                    add(t, "manifest.json", &m);
                    add(t, "vault/notauuid/1.age", b"x");
                })
            }),
            ("duplicate", {
                let m = manifest.clone();
                let db = db.clone();
                Box::new(move |t| {
                    add(t, "manifest.json", &m);
                    add(t, "registry.db", &db);
                    add(t, "registry.db", &db);
                })
            }),
            ("symlink", {
                let m = manifest.clone();
                Box::new(move |t| {
                    add(t, "manifest.json", &m);
                    let mut hd = tar::Header::new_gnu();
                    hd.set_entry_type(tar::EntryType::Symlink);
                    hd.set_size(0);
                    t.append_link(&mut hd, "registry.db", "/etc/passwd")
                        .unwrap();
                })
            }),
            ("tampered blob", {
                let m = manifest.clone();
                let db = db.clone();
                let n = blob_name.clone();
                let mut d = blob_data.clone();
                let last = d.len() - 1;
                d[last] ^= 1;
                Box::new(move |t| {
                    add(t, "manifest.json", &m);
                    add(t, "registry.db", &db);
                    add(t, &n, &d);
                })
            }),
            ("missing entries", {
                let m = manifest.clone();
                let db = db.clone();
                Box::new(move |t| {
                    add(t, "manifest.json", &m);
                    add(t, "registry.db", &db);
                })
            }),
            ("no manifest", {
                let db = db.clone();
                Box::new(move |t| {
                    add(t, "registry.db", &db);
                })
            }),
        ];
        for (name, build) in cases {
            let p = t.path().join(format!("{}.bak", name.replace(' ', "-")));
            forge(&p, &r, build);
            let target = AegisHome::at(t.path().join(format!("r-{}", name.replace(' ', "-"))));
            let e = restore(&target, &p, &id, KeyBackend::File);
            assert!(e.is_err(), "{name}: accepted");
            assert!(!target.root().exists(), "{name}: left files at the target");
        }
        // truncated file
        let bytes = std::fs::read(&good).unwrap();
        let p = t.path().join("truncated.bak");
        std::fs::write(&p, &bytes[..bytes.len() / 2]).unwrap();
        assert!(
            restore(
                &AegisHome::at(t.path().join("r-trunc")),
                &p,
                &id,
                KeyBackend::File
            )
            .is_err()
        );
        // no staging directories are left behind
        let left: Vec<_> = std::fs::read_dir(t.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".aegis-restore-")
            })
            .collect();
        assert!(left.is_empty());
    }

    fn v_identity(v: &Vault) -> &age::pq::Identity {
        v.identity()
    }

    #[test]
    fn interrupted_restore_leaves_the_target_untouched() {
        let t = tempfile::tempdir().unwrap();
        let (h, reg, v) = setup(&t);
        let out = t.path().join("b.aegisbackup");
        create(&h, &reg, &v, &out, &[]).unwrap();
        let id = vault::identity_text(&v);
        for stage in [
            "restore:mid_extract",
            "restore:after_verify",
            "restore:before_commit",
        ] {
            let target = AegisHome::at(t.path().join("r"));
            crate::failpoint::set(Some(stage));
            assert!(
                restore(&target, &out, &id, KeyBackend::File).is_err(),
                "{stage}"
            );
            crate::failpoint::set(None);
            assert!(!target.root().exists(), "{stage}");
        }
        let target = AegisHome::at(t.path().join("r"));
        restore(&target, &out, &id, KeyBackend::File).unwrap();
        assert_eq!(read_all(&target), read_all(&h));
    }

    #[test]
    fn backup_refuses_during_an_unfinished_rotation_and_works_after() {
        let t = tempfile::tempdir().unwrap();
        let (h, reg, _v) = setup(&t);
        crate::failpoint::set(Some("rotate:mid_reencrypt"));
        assert!(Vault::unlock(&h).unwrap().rotate().is_err());
        crate::failpoint::set(None);
        let v = Vault::unlock(&h).unwrap();
        let out = t.path().join("b.aegisbackup");
        assert_eq!(
            create(&h, &reg, &v, &out, &[]).unwrap_err().code,
            Code::Conflict
        );
        let mut v = Vault::unlock(&h).unwrap();
        v.rotate().unwrap();
        create(&h, &reg, &v, &out, &[]).unwrap();
        let h2 = AegisHome::at(t.path().join("r"));
        restore(&h2, &out, &vault::identity_text(&v), KeyBackend::File).unwrap();
        assert_eq!(read_all(&h2), read_all(&h));
    }
}
