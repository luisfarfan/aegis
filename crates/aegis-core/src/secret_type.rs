//! Typed secret values (ADR 0020).
//!
//! A type decides the size limit, whether the value is text, and a format check. Every check
//! reports the rule that failed, never the value or any part of it.

use crate::error::{Error, Result};
use crate::secret::SecretValue;
use serde::{Deserialize, Serialize};

pub const TEXT_LIMIT: usize = 64 * 1024;
pub const FILE_LIMIT: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SecretType {
    #[default]
    Generic,
    ApiKey,
    Token,
    Password,
    ConnectionString,
    ServiceAccountJson,
    Certificate,
    PrivateKey,
    File,
}

impl SecretType {
    pub const ALL: [SecretType; 9] = [
        Self::Generic,
        Self::ApiKey,
        Self::Token,
        Self::Password,
        Self::ConnectionString,
        Self::ServiceAccountJson,
        Self::Certificate,
        Self::PrivateKey,
        Self::File,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::ApiKey => "api_key",
            Self::Token => "token",
            Self::Password => "password",
            Self::ConnectionString => "connection_string",
            Self::ServiceAccountJson => "service_account_json",
            Self::Certificate => "certificate",
            Self::PrivateKey => "private_key",
            Self::File => "file",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }

    /// Types whose value is a whole file: multiline, not trimmed, up to 1 MiB.
    pub fn is_file_like(self) -> bool {
        matches!(
            self,
            Self::File | Self::ServiceAccountJson | Self::Certificate | Self::PrivateKey
        )
    }

    pub fn max_len(self) -> usize {
        if self.is_file_like() {
            FILE_LIMIT
        } else {
            TEXT_LIMIT
        }
    }

    /// Whether the value may be injected as an environment variable. Binary `file` values
    /// and anything that is not UTF-8 without NUL must be injected as a file instead.
    pub fn injectable_as_env(self, v: &SecretValue) -> bool {
        match v.expose_str() {
            Some(s) => !s.contains('\0'),
            None => false,
        }
    }

    /// Check the value against the type. Errors never quote the value.
    pub fn validate(self, v: &SecretValue) -> Result<()> {
        if v.is_empty() {
            return Err(Error::invalid("refusing to store an empty value"));
        }
        if v.len() > self.max_len() {
            return Err(Error::invalid(format!(
                "{} values are limited to {} KiB",
                self.as_str(),
                self.max_len() / 1024
            )));
        }
        if self == Self::File {
            return Ok(());
        }
        let s = v.expose_str().ok_or_else(|| {
            Error::invalid(format!(
                "{} values must be UTF-8 text; store binary content with --type file",
                self.as_str()
            ))
        })?;
        if s.contains('\0') {
            return Err(Error::invalid("value contains a NUL byte; use --type file"));
        }
        let single_line = || -> Result<()> {
            if s.contains(['\n', '\r']) {
                Err(Error::invalid(format!(
                    "{} values must be a single line",
                    self.as_str()
                )))
            } else {
                Ok(())
            }
        };
        match self {
            Self::Generic | Self::Password | Self::File => Ok(()),
            Self::ApiKey | Self::Token => {
                single_line()?;
                if s.trim() != s || s.chars().any(char::is_whitespace) {
                    return Err(Error::invalid(format!(
                        "{} values must not contain whitespace",
                        self.as_str()
                    )));
                }
                Ok(())
            }
            Self::ConnectionString => {
                single_line()?;
                let scheme = s.split_once("://").map(|(a, _)| a).unwrap_or("");
                let ok = !scheme.is_empty()
                    && scheme
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
                if ok {
                    Ok(())
                } else {
                    Err(Error::invalid(
                        "connection strings must start with a scheme (scheme://…)",
                    ))
                }
            }
            Self::ServiceAccountJson => match serde_json::from_str::<serde_json::Value>(s) {
                Ok(serde_json::Value::Object(m)) => {
                    if m.contains_key("type") {
                        Ok(())
                    } else {
                        Err(Error::invalid(
                            "service account JSON must be an object with a \"type\" field",
                        ))
                    }
                }
                _ => Err(Error::invalid(
                    "service account JSON must be a valid JSON object",
                )),
            },
            Self::Certificate => {
                if pem_blocks(s).iter().any(|l| l == "CERTIFICATE") {
                    Ok(())
                } else {
                    Err(Error::invalid(
                        "certificates must contain a PEM CERTIFICATE block",
                    ))
                }
            }
            Self::PrivateKey => {
                if pem_blocks(s).iter().any(|l| l.ends_with("PRIVATE KEY")) {
                    Ok(())
                } else {
                    Err(Error::invalid(
                        "private keys must contain a PEM … PRIVATE KEY block",
                    ))
                }
            }
        }
    }
}

/// Labels of complete PEM blocks (`BEGIN X` followed later by `END X`).
fn pem_blocks(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut open: Option<String> = None;
    for line in s.lines() {
        let l = line.trim();
        if let Some(label) = l
            .strip_prefix("-----BEGIN ")
            .and_then(|x| x.strip_suffix("-----"))
        {
            open = Some(label.to_string());
        } else if let Some(label) = l
            .strip_prefix("-----END ")
            .and_then(|x| x.strip_suffix("-----"))
            && open.as_deref() == Some(label)
        {
            out.push(label.to_string());
            open = None;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(s: &str) -> SecretValue {
        SecretValue::from_str_value(s)
    }

    #[test]
    fn round_trips_names() {
        for t in SecretType::ALL {
            assert_eq!(SecretType::parse(t.as_str()), Some(t));
        }
        assert_eq!(SecretType::parse("nope"), None);
    }

    #[test]
    fn checks_each_type_without_quoting_the_value() {
        let canary = "CANARY-type-check-7d1";
        let cases: &[(SecretType, String, bool)] = &[
            (SecretType::ApiKey, canary.to_string(), true),
            (SecretType::ApiKey, format!("{canary} x"), false),
            (SecretType::Token, format!("{canary}\nx"), false),
            (
                SecretType::ConnectionString,
                format!("postgres://u:{canary}@h/db"),
                true,
            ),
            (SecretType::ConnectionString, canary.to_string(), false),
            (
                SecretType::ServiceAccountJson,
                format!("{{\"type\":\"service_account\",\"private_key\":\"{canary}\"}}"),
                true,
            ),
            (
                SecretType::ServiceAccountJson,
                format!("{{\"k\":\"{canary}\"}}"),
                false,
            ),
            (SecretType::ServiceAccountJson, canary.to_string(), false),
            (
                SecretType::Certificate,
                format!("-----BEGIN CERTIFICATE-----\n{canary}\n-----END CERTIFICATE-----\n"),
                true,
            ),
            (
                SecretType::Certificate,
                format!("-----BEGIN CERTIFICATE-----\n{canary}\n"),
                false,
            ),
            (
                SecretType::PrivateKey,
                format!("-----BEGIN EC PRIVATE KEY-----\n{canary}\n-----END EC PRIVATE KEY-----"),
                true,
            ),
            (
                SecretType::PrivateKey,
                format!("-----BEGIN CERTIFICATE-----\n{canary}\n-----END CERTIFICATE-----"),
                false,
            ),
            (SecretType::Password, format!("{canary} with spaces"), true),
        ];
        for (t, s, ok) in cases {
            let r = t.validate(&v(s));
            assert_eq!(r.is_ok(), *ok, "{t:?}");
            if let Err(e) = r {
                assert!(!e.message.contains("CANARY"), "{t:?} leaked: {}", e.message);
            }
        }
    }

    #[test]
    fn binary_needs_the_file_type() {
        let bin = SecretValue::new(vec![0x30, 0x82, 0xff, 0x00, 0x01]);
        assert!(SecretType::Generic.validate(&bin).is_err());
        assert!(SecretType::File.validate(&bin).is_ok());
        assert!(!SecretType::File.injectable_as_env(&bin));
    }

    #[test]
    fn size_limits_depend_on_the_type() {
        let big = SecretValue::new(vec![b'a'; TEXT_LIMIT + 1]);
        assert!(SecretType::Generic.validate(&big).is_err());
        assert!(SecretType::File.validate(&big).is_ok());
        let huge = SecretValue::new(vec![b'a'; FILE_LIMIT + 1]);
        assert!(SecretType::File.validate(&huge).is_err());
    }
}
