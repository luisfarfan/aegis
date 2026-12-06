//! Local adapters: dotenv files and SOPS-encrypted files.

use super::{ItemMeta, infer_env};
use crate::discovery::{classify, dotenv, parsers};
use crate::error::{Code, Error, Result};
use crate::registry::model::FileKind;
use crate::secret::SecretValue;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

fn read_file(path: &str) -> Result<zeroize::Zeroizing<String>> {
    let p = Path::new(path);
    let mut f =
        crate::paths::open_nofollow(p).map_err(|e| crate::error::io_ctx(e, "cannot open", p))?;
    if f.metadata()?.len() > crate::discovery::DEFAULT_MAX_FILE_SIZE {
        return Err(Error::invalid("file too large"));
    }
    let mut s = zeroize::Zeroizing::new(String::new());
    f.read_to_string(&mut s)
        .map_err(|e| crate::error::io_ctx(e, "cannot read", p))?;
    Ok(s)
}

pub fn dotenv_list(path: &str) -> Result<Vec<ItemMeta>> {
    let s = read_file(path)?;
    let parsed = dotenv::parse(&s);
    let env = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(infer_env);
    Ok(parsed
        .entries
        .iter()
        .map(|e| {
            let (class, vk, _) = classify::classify(&e.key, Some(&e.value));
            ItemMeta {
                external_id: e.key.clone(),
                name: e.key.clone(),
                item_kind: if class == crate::registry::model::Classification::Public {
                    "variable".into()
                } else {
                    "secret".into()
                },
                environment: env.clone(),
                value_readable: true,
                updated_at: None,
                detail: Some(format!("{} ({})", class.as_str(), vk.as_str())),
            }
        })
        .collect())
}

pub fn dotenv_read(path: &str, key: &str) -> Result<SecretValue> {
    let s = read_file(path)?;
    let parsed = dotenv::parse(&s);
    parsed
        .entries
        .iter()
        .rev()
        .find(|e| e.key == key)
        .map(|e| SecretValue::from_str_value(&e.value))
        .ok_or_else(|| Error::not_found(format!("{key} not found in {path}")))
}

pub fn sops_available() -> bool {
    Command::new("sops")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn sops_list(path: &str) -> Result<Vec<ItemMeta>> {
    let s = read_file(path)?;
    let name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let kind = if name.contains(".env") {
        FileKind::Dotenv
    } else {
        FileKind::Config
    };
    let a = parsers::analyze(kind, name, &s);
    if !a.encrypted {
        return Err(Error::invalid(format!(
            "{path} is not a SOPS-encrypted file"
        )));
    }
    Ok(a.items
        .iter()
        .map(|i| ItemMeta {
            external_id: i.name.clone(),
            name: i.name.clone(),
            item_kind: "secret".into(),
            environment: infer_env(name),
            value_readable: sops_available(),
            updated_at: None,
            detail: Some("sops-encrypted".into()),
        })
        .collect())
}

/// Decrypt one key with the `sops` binary. Plaintext travels through a pipe to this
/// process only; it is never written to disk.
pub fn sops_read(path: &str, key: &str) -> Result<SecretValue> {
    if !sops_available() {
        return Err(Error::unsupported(
            "the `sops` binary is not installed; SOPS values cannot be read",
        ));
    }
    if !crate::discovery::dotenv::is_valid_key(key) {
        return Err(Error::invalid("invalid key"));
    }
    // An absolute path can never be read by `sops` as an option.
    let abs = std::fs::canonicalize(path)
        .map_err(|_| Error::not_found(format!("{path} is not readable")))?;
    let out = Command::new("sops")
        .args(["--decrypt", "--extract", &format!("[\"{key}\"]")])
        .arg(&abs)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| Error::new(Code::Provider, format!("cannot run sops: {}", e.kind())))?;
    if !out.status.success() {
        return Err(Error::new(
            Code::Provider,
            "sops could not decrypt the value (missing keys?)",
        ));
    }
    let mut v = out.stdout;
    while v.last() == Some(&b'\n') {
        v.pop();
    }
    Ok(SecretValue::new(v))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dotenv_adapter() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join(".env.production");
        std::fs::write(&p, "API_KEY=AEGIS-CANARY-dotenv001\nPORT=8080\n").unwrap();
        let items = dotenv_list(p.to_str().unwrap()).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].environment.as_deref(), Some("production"));
        assert!(!format!("{items:?}").contains("CANARY"));
        assert_eq!(
            dotenv_read(p.to_str().unwrap(), "API_KEY")
                .unwrap()
                .expose(),
            b"AEGIS-CANARY-dotenv001"
        );
    }
    #[test]
    fn sops_metadata_without_decrypting() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("secrets.enc.yaml");
        std::fs::write(&p, "db_password: ENC[AES256_GCM,data:abc,type:str]\nsops:\n  mac: ENC[x]\n  version: 3.9.0\n").unwrap();
        let items = sops_list(p.to_str().unwrap()).unwrap();
        assert_eq!(items[0].name, "db_password");
    }
}
