//! Secret values in Studio: reveal, copy and typed input. Nothing here implements `Debug`,
//! `Display` or `Serialize`, so a value cannot be logged or written by accident, and every
//! buffer is zeroized when dropped.

use crate::backend::Backend;
use aegis_core::owner_api::{Req, ValuePurpose};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::time::Duration;
use zeroize::Zeroizing;

/// How long a revealed value stays on screen, as in Studio 2.1.0.
pub const REVEAL_SECS: u64 = 30;
/// Default clipboard lifetime, and its bounds (as `copy_secret` in 2.1.0).
pub const CLEAR_AFTER_SECS: u64 = 30;
pub const CLEAR_AFTER_RANGE: (u64, u64) = (1, 300);
/// Largest value Studio accepts for `secret_put` (the core's limit).
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;

/// A value the owner asked to see. Text only: binary values are refused.
pub struct Revealed {
    text: Zeroizing<String>,
}

impl Revealed {
    /// The value itself. Its only caller in the app is the reveal card (a test checks).
    pub fn expose_secret(&self) -> &str {
        &self.text
    }
    pub fn len(&self) -> usize {
        self.text.chars().count()
    }
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

fn fetch(
    b: &dyn Backend,
    reference: &str,
    version: Option<u32>,
    purpose: ValuePurpose,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut v = b.call(Req::SecretValue {
        reference: reference.to_string(),
        version,
        purpose,
    })?;
    let b64 = Zeroizing::new(match v["value_b64"].take() {
        serde_json::Value::String(s) => s,
        _ => return Err("no value".into()),
    });
    drop(v);
    STANDARD
        .decode(b64.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| "invalid value".to_string())
}

/// Reveal a value (audited as `secret.reveal`; on the owner plane it needs Touch ID).
pub fn reveal(b: &dyn Backend, reference: &str, version: Option<u32>) -> Result<Revealed, String> {
    let bytes = fetch(b, reference, version, ValuePurpose::Reveal)?;
    match std::str::from_utf8(&bytes) {
        Ok(s) => Ok(Revealed {
            text: Zeroizing::new(s.to_string()),
        }),
        Err(_) => {
            Err("this value is binary and is not shown; use it with `aegis run` (as: file)".into())
        }
    }
}

/// Put a value on the clipboard, concealed from clipboard history, and clear it after
/// `clear_after` seconds (clamped to 1–300) if it is still there. Returns the seconds used.
pub fn copy(
    b: &dyn Backend,
    reference: &str,
    version: Option<u32>,
    clear_after: u64,
) -> Result<u64, String> {
    let secs = clear_after.clamp(CLEAR_AFTER_RANGE.0, CLEAR_AFTER_RANGE.1);
    let bytes = fetch(b, reference, version, ValuePurpose::Copy)?;
    let value = aegis_core::secret::SecretValue::new(bytes.to_vec());
    drop(bytes);
    let copied =
        aegis_core::clipboard::copy(&value, Duration::from_secs(secs)).map_err(|e| e.message)?;
    drop(value);
    std::thread::spawn(move || {
        let _ = copied.wait_and_clear(|| false);
    });
    Ok(secs)
}

/// A value typed or picked by the owner for `secret_put`: base64 for the request, zeroized.
pub struct NewValue {
    b64: Zeroizing<String>,
}

impl NewValue {
    pub fn from_text(text: &str) -> Result<Self, String> {
        Self::from_bytes(text.as_bytes())
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("the value is empty".into());
        }
        if bytes.len() > MAX_VALUE_BYTES {
            return Err("values are limited to 1 MiB".into());
        }
        Ok(Self {
            b64: Zeroizing::new(STANDARD.encode(bytes)),
        })
    }
    /// Read a file picked by the owner, at most 1 MiB, straight into a zeroized buffer.
    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        let meta =
            std::fs::metadata(path).map_err(|_| format!("cannot read {}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        if meta.len() as usize > MAX_VALUE_BYTES {
            return Err("values are limited to 1 MiB".into());
        }
        let bytes = Zeroizing::new(
            std::fs::read(path).map_err(|_| format!("cannot read {}", path.display()))?,
        );
        Self::from_bytes(&bytes)
    }
    /// Store it. `Req::SecretPut` carries a plain `String` (the core's type, shared with the
    /// owner plane), so that one copy lives until the core has decoded it; Studio keeps no
    /// other copy, and its own buffer is zeroized here.
    pub fn put(
        self,
        b: &dyn Backend,
        reference: &str,
        secret_type: Option<String>,
        description: Option<String>,
    ) -> crate::backend::R {
        b.call(Req::SecretPut {
            reference: reference.to_string(),
            secret_type,
            value_b64: self.b64.as_str().to_owned(),
            description,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ModeInfo, R};
    use std::sync::Mutex;

    struct Fake(Mutex<Vec<String>>, &'static [u8]);
    impl Backend for Fake {
        fn call(&self, req: Req) -> R {
            let v = serde_json::to_value(&req).unwrap();
            self.0
                .lock()
                .unwrap()
                .push(v["cmd"].as_str().unwrap().to_string());
            match req {
                Req::SecretValue { .. } => {
                    Ok(serde_json::json!({"value_b64": STANDARD.encode(self.1)}))
                }
                Req::SecretPut { value_b64, .. } => {
                    Ok(serde_json::json!({"len": STANDARD.decode(value_b64).unwrap().len()}))
                }
                _ => Ok(serde_json::Value::Null),
            }
        }
        fn mode(&self) -> ModeInfo {
            ModeInfo::Local
        }
    }

    #[test]
    fn reveal_text_and_refuse_binary() {
        let f = Fake(Mutex::default(), b"AEGIS-CANARY-test");
        assert_eq!(
            reveal(&f, "aegis://a/development/b", None)
                .unwrap()
                .expose_secret(),
            "AEGIS-CANARY-test"
        );
        let f = Fake(Mutex::default(), &[0xff, 0xfe, 0x00]);
        let Err(e) = reveal(&f, "aegis://a/development/b", Some(1)) else {
            panic!("binary revealed")
        };
        assert!(e.contains("binary"));
    }

    #[test]
    fn new_value_limits() {
        assert!(NewValue::from_text("").is_err());
        assert!(NewValue::from_bytes(&vec![b'a'; MAX_VALUE_BYTES + 1]).is_err());
        let f = Fake(Mutex::default(), b"");
        let r = NewValue::from_text("abc")
            .unwrap()
            .put(&f, "aegis://a/development/b", None, None)
            .unwrap();
        assert_eq!(r["len"], 3);
    }

    #[test]
    fn file_values_are_read_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("key.pem");
        std::fs::write(&p, b"-----BEGIN-----").unwrap();
        assert!(NewValue::from_file(&p).is_ok());
        assert!(NewValue::from_file(dir.path()).is_err());
    }
}
