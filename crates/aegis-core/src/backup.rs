//! Encrypted backup and restore (docs/backup-recovery.md).
//!
//! A backup is one age file containing a tar of: a consistent copy of `registry.db`
//! (`VACUUM INTO`), the encrypted vault blobs and a manifest. It is encrypted to the vault
//! recipient (plus optional extra recipients). **The identity is never included**; restore
//! needs the identity (or a passphrase-wrapped identity export).

use crate::error::{Code, Error, Result};
use crate::paths::{AegisHome, ensure_private_dir, write_atomic};
use crate::registry::Registry;
use crate::vault::{self, KeyBackend, Vault};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Component, Path};
use std::str::FromStr;

const FORMAT: &str = "aegis-backup/1";

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format: String,
    pub aegis_version: String,
    pub created_at: String,
    pub vault_files: usize,
    pub secrets: i64,
    pub recipients: Vec<String>,
}

pub fn create(
    home: &AegisHome,
    reg: &Registry,
    v: &Vault,
    out: &Path,
    extra_recipients: &[String],
) -> Result<BackupManifest> {
    let mut recipients = vec![v.recipient()];
    for r in extra_recipients {
        recipients.push(age::pq::Recipient::from_str(r.trim()).map_err(|_| {
            Error::invalid(format!("invalid age recipient '{r}' (expected age1pq1…)"))
        })?);
    }
    let tmp = tempfile::Builder::new()
        .prefix(".backup-")
        .tempdir_in(home.run_dir())?;
    let db_copy = tmp.path().join("registry.db");
    reg.conn
        .execute("VACUUM INTO ?1", [db_copy.to_string_lossy()])?;
    let mut files = vec![];
    collect(&home.vault_dir(), &home.vault_dir(), &mut files)?;
    let manifest = BackupManifest {
        format: FORMAT.into(),
        aegis_version: crate::VERSION.into(),
        created_at: crate::paths::now_rfc3339(),
        vault_files: files.len(),
        secrets: reg.conn.query_row(
            "SELECT COUNT(*) FROM secrets WHERE provider='aegis-vault'",
            [],
            |r| r.get(0),
        )?,
        recipients: recipients.iter().map(|r| r.to_string()).collect(),
    };
    let mut tarbuf = vec![];
    {
        let mut t = tar::Builder::new(&mut tarbuf);
        let add = |t: &mut tar::Builder<&mut Vec<u8>>, name: &str, data: &[u8]| -> Result<()> {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o600);
            h.set_mtime(0);
            h.set_cksum();
            t.append_data(&mut h, name, data)
                .map_err(|_| Error::internal("tar write failed"))
        };
        add(
            &mut t,
            "manifest.json",
            &serde_json::to_vec_pretty(&manifest)?,
        )?;
        add(&mut t, "registry.db", &std::fs::read(&db_copy)?)?;
        for rel in &files {
            add(
                &mut t,
                &format!("vault/{rel}"),
                &std::fs::read(home.vault_dir().join(rel))?,
            )?;
        }
        t.finish()
            .map_err(|_| Error::internal("tar write failed"))?;
    }
    let enc = vault::encrypt_to(&recipients, &tarbuf)?;
    // the tar holds only ciphertext blobs and metadata; still wipe it
    zeroize::Zeroize::zeroize(&mut tarbuf);
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        return Err(Error::invalid(format!(
            "directory {} does not exist",
            parent.display()
        )));
    }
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

fn safe_rel(p: &Path) -> bool {
    p.components().all(|c| matches!(c, Component::Normal(_)))
}

#[derive(Debug, Serialize)]
pub struct RestoreReport {
    pub manifest: BackupManifest,
    pub restored_files: usize,
    pub verified_secrets: usize,
    pub home: String,
}

/// Restore into an **uninitialized** home. `identity_text` is an age identity
/// (`AGE-SECRET-KEY-PQ-…`), obtained from a key export or a secure copy.
pub fn restore(
    target: &AegisHome,
    backup: &Path,
    identity_text: &str,
    backend: KeyBackend,
) -> Result<RestoreReport> {
    if target.is_initialized() || target.db_path().exists() {
        return Err(Error::conflict(format!(
            "{} already contains an AEGIS home; restore only into a clean location",
            target.root().display()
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
            "cannot decrypt backup with the provided identity",
        )
    })?;
    let mut archive = tar::Archive::new(plain.as_slice());
    target.ensure_dirs()?;
    let mut manifest: Option<BackupManifest> = None;
    let mut n = 0;
    for entry in archive
        .entries()
        .map_err(|_| Error::invalid("corrupt backup archive"))?
    {
        let mut entry = entry.map_err(|_| Error::invalid("corrupt backup archive"))?;
        if !entry.header().entry_type().is_file() {
            return Err(Error::invalid("backup contains a non-file entry"));
        }
        let path = entry
            .path()
            .map_err(|_| Error::invalid("bad entry path"))?
            .into_owned();
        if !safe_rel(&path) {
            return Err(Error::invalid("backup contains an unsafe path"));
        }
        let mut data = vec![];
        entry
            .read_to_end(&mut data)
            .map_err(|_| Error::invalid("corrupt backup entry"))?;
        let s = path.to_string_lossy().into_owned();
        if s == "manifest.json" {
            let m: BackupManifest = serde_json::from_slice(&data)?;
            if m.format != FORMAT {
                return Err(Error::unsupported(format!(
                    "unsupported backup format {}",
                    m.format
                )));
            }
            manifest = Some(m);
        } else if s == "registry.db" {
            write_atomic(&target.db_path(), &data)?;
            n += 1;
        } else if let Some(rel) = s.strip_prefix("vault/") {
            let dest = target.vault_dir().join(rel);
            if let Some(p) = dest.parent() {
                ensure_private_dir(p)?;
            }
            write_atomic(&dest, &data)?;
            n += 1;
        } else {
            return Err(Error::invalid(format!("unexpected entry {s} in backup")));
        }
    }
    let manifest = manifest.ok_or_else(|| Error::invalid("backup has no manifest"))?;
    vault::install_identity(target, backend, identity_text)?;
    // verify: open registry, decrypt the fingerprint key and every current secret version
    let reg = Registry::open(target)?;
    let v = Vault::unlock(target)?;
    v.fingerprinter()?;
    let mut st = reg.conn.prepare(
        "SELECT vault_id FROM secrets WHERE provider='aegis-vault' AND vault_id IS NOT NULL",
    )?;
    let ids: Vec<String> = st
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in &ids {
        v.get(id, None)?;
    }
    Ok(RestoreReport {
        manifest,
        restored_files: n,
        verified_secrets: ids.len(),
        home: target.root().display().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SecretValue;

    #[test]
    fn backup_restore_roundtrip() {
        let t = tempfile::tempdir().unwrap();
        let h = AegisHome::at(t.path().join("a"));
        Vault::init(&h, KeyBackend::File).unwrap();
        let v = Vault::unlock(&h).unwrap();
        let reg = Registry::open(&h).unwrap();
        crate::secrets::put_value(
            &reg,
            &v,
            "aegis://shared/dev/gemini",
            &SecretValue::from_str_value("AEGIS-CANARY-backup0001"),
            "test",
            None,
        )
        .unwrap();
        let out = t.path().join("b.aegisbackup");
        let m = create(&h, &reg, &v, &out, &[]).unwrap();
        assert_eq!(m.secrets, 1);
        let raw = std::fs::read(&out).unwrap();
        assert!(!raw.windows(12).any(|w| w == b"AEGIS-CANARY"));
        let id = vault::identity_text(&v);
        let h2 = AegisHome::at(t.path().join("restored"));
        let rep = restore(&h2, &out, &id, KeyBackend::File).unwrap();
        assert_eq!(rep.verified_secrets, 1);
        let v2 = Vault::unlock(&h2).unwrap();
        let reg2 = Registry::open(&h2).unwrap();
        assert_eq!(
            crate::secrets::read_vault_value(&reg2, &v2, "aegis://shared/dev/gemini")
                .unwrap()
                .expose(),
            b"AEGIS-CANARY-backup0001"
        );
        // restoring over an initialized home is refused
        assert!(restore(&h2, &out, &id, KeyBackend::File).is_err());
    }

    #[test]
    fn backup_without_identity_is_useless() {
        let t = tempfile::tempdir().unwrap();
        let h = AegisHome::at(t.path().join("a"));
        Vault::init(&h, KeyBackend::File).unwrap();
        let v = Vault::unlock(&h).unwrap();
        let reg = Registry::open(&h).unwrap();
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
    }
}
