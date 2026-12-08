//! Importers beyond dotenv (spec 2.0 §2): MCP client configurations and credential files.
//! The original is never modified or deleted. A value is imported only when its source
//! actually holds it: an interpolation (`${VAR}`) or an empty field is reported as such and
//! is never stored as a value.

use crate::discovery::classify;
use crate::discovery::parsers::strip_jsonc;
use crate::error::{Error, Result};
use crate::manifest::parse_ref;
use crate::registry::Registry;
use crate::secret::SecretValue;
use crate::secret_type::SecretType;
use crate::secrets::{ImportItem, put_typed};
use crate::vault::Vault;
use serde::Serialize;
use std::io::Read;
use std::path::Path;

const MAX_FILE: u64 = 1024 * 1024;

fn read(file: &Path) -> Result<(zeroize::Zeroizing<Vec<u8>>, String)> {
    let mut f = crate::paths::open_nofollow(file)
        .map_err(|e| crate::error::io_ctx(e, "cannot open", file))?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(Error::invalid(format!(
            "{} is not a regular file",
            file.display()
        )));
    }
    if meta.len() > MAX_FILE {
        return Err(Error::invalid(format!(
            "{} is larger than 1 MiB",
            file.display()
        )));
    }
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    f.read_to_end(&mut buf)
        .map_err(|e| crate::error::io_ctx(e, "cannot read", file))?;
    let canon = std::fs::canonicalize(file)?.to_string_lossy().into_owned();
    Ok((buf, canon))
}

fn slug(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    out.trim_matches('-').to_string()
}

// ---------------------------------------------------------------- MCP configurations

/// One `env` or `headers` field of an MCP server definition.
#[derive(Debug, Clone, Serialize)]
pub struct McpField {
    pub server: String,
    /// `env.KEY` or `headers.Name`
    pub field: String,
    #[serde(rename = "ref")]
    pub reference: String,
    /// `credential` (a detector or an Authorization header matched), `literal` (a plain
    /// value no detector recognizes), `interpolated` (`${VAR}`: the value lives elsewhere),
    /// `empty`, or `ambiguous` (another field of the file maps to the same ref; refused).
    pub holds: String,
    pub detector: Option<String>,
}

fn mcp_doc(file_name: &str, text: &str) -> Result<serde_json::Value> {
    let doc: Option<serde_json::Value> = if file_name.ends_with(".toml") {
        toml::from_str::<toml::Value>(text)
            .ok()
            .and_then(|t| serde_json::to_value(t).ok())
    } else {
        serde_json::from_str(&strip_jsonc(text)).ok()
    };
    doc.ok_or_else(|| Error::invalid("not a JSON, JSONC or TOML MCP configuration"))
}

/// Every env/header field of every MCP server, with the ref it would be imported to.
/// Values never leave this function.
fn mcp_fields(
    file: &Path,
    namespace: &str,
    environment: &str,
) -> Result<(Vec<(McpField, Option<SecretValue>)>, String)> {
    let (buf, canon) = read(file)?;
    let text = std::str::from_utf8(&buf).map_err(|_| Error::invalid("the file is not UTF-8"))?;
    let doc = mcp_doc(&canon, text)?;
    let servers = doc
        .get("mcpServers")
        .or_else(|| doc.get("mcp_servers"))
        .or_else(|| doc.get("servers"))
        .and_then(|s| s.as_object())
        .ok_or_else(|| Error::invalid("no mcpServers / mcp_servers / servers section"))?;
    let mut out = vec![];
    for (srv, def) in servers {
        for field in ["env", "headers"] {
            let Some(m) = def.get(field).and_then(|e| e.as_object()) else {
                continue;
            };
            for (k, v) in m {
                let val = match v {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                // A name made only of symbols still gets a stable, distinct ref.
                let named = |x: &str| {
                    let s = slug(x);
                    if s.is_empty() {
                        format!(
                            "unnamed-{}",
                            &crate::fingerprint::sha256_hex(x.as_bytes())[..8]
                        )
                    } else {
                        s
                    }
                };
                let name = if field == "headers" {
                    format!("header-{}", named(k))
                } else {
                    named(k)
                };
                let reference = parse_ref(&format!(
                    "aegis://{namespace}/{environment}/mcp/{}/{name}",
                    named(srv)
                ))?
                .to_uri();
                let detector = classify::detect(&val).map(str::to_string).or_else(|| {
                    (field == "headers"
                        && k.eq_ignore_ascii_case("authorization")
                        && val.len() > 16
                        && !val.contains("${"))
                    .then(|| "authorization-header".to_string())
                });
                let holds = if val.trim().is_empty() {
                    "empty"
                } else if val.contains("${") || (val.starts_with('$') && !val.contains(' ')) {
                    "interpolated"
                } else if detector.is_some() {
                    "credential"
                } else {
                    "literal"
                };
                let value = matches!(holds, "credential" | "literal")
                    .then(|| SecretValue::from_str_value(&val));
                out.push((
                    McpField {
                        server: srv.clone(),
                        field: format!("{field}.{k}"),
                        reference,
                        holds: holds.into(),
                        detector,
                    },
                    value,
                ));
            }
        }
    }
    // Two fields that slug to one ref (API_KEY and api-key, "my server" and "my-server")
    // would silently become versions of each other: both are refused instead.
    let mut uses = std::collections::HashMap::<String, usize>::new();
    for (f, _) in &out {
        *uses.entry(f.reference.clone()).or_default() += 1;
    }
    for (f, v) in out.iter_mut() {
        if uses[&f.reference] > 1 {
            f.holds = "ambiguous".into();
            *v = None;
        }
    }
    Ok((out, canon))
}

/// What `import_mcp` would do, without values.
pub fn preview_mcp(file: &Path, namespace: &str, environment: &str) -> Result<Vec<McpField>> {
    Ok(mcp_fields(file, namespace, environment)?
        .0
        .into_iter()
        .map(|(f, _)| f)
        .collect())
}

/// Import credentials from an MCP configuration. Without `fields`, every field a detector
/// recognizes is imported; with `fields` (`server:env.KEY`), exactly those (any literal).
/// Interpolated and empty fields are refused by name: there is no value to import.
pub fn import_mcp(
    reg: &Registry,
    vault: &Vault,
    file: &Path,
    namespace: &str,
    environment: &str,
    fields: &[String],
) -> Result<Vec<ImportItem>> {
    crate::admin::require_human("import credentials")?;
    let (all, canon) = mcp_fields(file, namespace, environment)?;
    for want in fields {
        let found = all
            .iter()
            .find(|(f, _)| format!("{}:{}", f.server, f.field) == *want)
            .ok_or_else(|| Error::not_found(format!("{want} is not in {canon}")))?;
        if found.0.holds == "ambiguous" {
            return Err(Error::conflict(format!(
                "{want} maps to {}, like another field of the file; rename one of them",
                found.0.reference
            )));
        }
        if found.1.is_none() {
            return Err(Error::invalid(format!(
                "{want} is {}: there is no value in the file to import",
                found.0.holds
            )));
        }
    }
    let mut out = vec![];
    for (f, value) in all {
        let selected = if fields.is_empty() {
            f.holds == "credential"
        } else {
            fields.contains(&format!("{}:{}", f.server, f.field))
        };
        let Some(value) = value.filter(|_| selected) else {
            continue;
        };
        let (view, version) = put_typed(
            reg,
            vault,
            &f.reference,
            &value,
            None,
            &format!("import:{canon}"),
            Some(&f.field),
        )?;
        let _ = crate::audit::record(
            reg,
            &crate::audit::Actor::human(),
            "secret.import",
            Some(&view.reference),
            "ok",
            serde_json::json!({"source": canon, "kind": "mcp", "server": f.server, "field": f.field, "version": version}),
        );
        out.push(ImportItem {
            key: format!("{}:{}", f.server, f.field),
            reference: view.reference,
            version,
            source_file: canon.clone(),
            linked_occurrences: 0,
        });
    }
    if out.is_empty() {
        return Err(Error::not_found(format!(
            "no credential to import in {canon}; name fields with --field server:env.KEY"
        )));
    }
    Ok(out)
}

// ---------------------------------------------------------------- credential files

/// The type a credential file looks like, from its content (never from its name alone).
pub fn detect_file_type(bytes: &[u8]) -> SecretType {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return SecretType::File;
    };
    let t = text.trim_start();
    let private = ["PRIVATE", "KEY-----"].join(" ");
    if t.starts_with("-----BEGIN") && t.contains(&private) {
        return SecretType::PrivateKey;
    }
    if t.starts_with("-----BEGIN CERTIFICATE-----") {
        return SecretType::Certificate;
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(t)
        && v.get("type").and_then(|x| x.as_str()).is_some()
        && (v.get("private_key").is_some() || v.get("client_secret").is_some())
    {
        return SecretType::ServiceAccountJson;
    }
    SecretType::File
}

/// Store a credential file (service account JSON, private key, certificate, any file) as a
/// new version of `reference`, byte for byte. The type is detected unless given.
pub fn import_file(
    reg: &Registry,
    vault: &Vault,
    file: &Path,
    reference: &str,
    ty: Option<SecretType>,
) -> Result<ImportItem> {
    crate::admin::require_human("import a credential file")?;
    let (buf, canon) = read(file)?;
    let ty = ty.unwrap_or_else(|| detect_file_type(&buf));
    let value = SecretValue::new(buf.to_vec());
    let (view, version) = put_typed(
        reg,
        vault,
        reference,
        &value,
        Some(ty),
        &format!("import:{canon}"),
        None,
    )?;
    let _ = crate::audit::record(
        reg,
        &crate::audit::Actor::human(),
        "secret.import",
        Some(&view.reference),
        "ok",
        serde_json::json!({"source": canon, "kind": "file", "type": ty.as_str(), "version": version}),
    );
    Ok(ImportItem {
        key: Path::new(&canon)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        reference: view.reference,
        version,
        source_file: canon,
        linked_occurrences: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_types_from_content() {
        let pk = format!(
            "-----BEGIN {}-----\nAAAA\n-----END {}-----\n",
            ["PRIVATE", "KEY"].join(" "),
            ["PRIVATE", "KEY"].join(" ")
        );
        assert_eq!(detect_file_type(pk.as_bytes()), SecretType::PrivateKey);
        assert_eq!(
            detect_file_type(b"-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n"),
            SecretType::Certificate
        );
        assert_eq!(
            detect_file_type(
                br#"{"type":"service_account","private_key":"x","client_email":"a@b"}"#
            ),
            SecretType::ServiceAccountJson
        );
        assert_eq!(detect_file_type(&[0, 159, 146, 150]), SecretType::File);
        assert_eq!(detect_file_type(b"plain"), SecretType::File);
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("GITHUB_TOKEN"), "github-token");
        assert_eq!(slug("my server"), "my-server");
        assert_eq!(slug("Authorization"), "authorization");
    }

    proptest::proptest! {
        /// Hostile configuration text never panics, and an error never echoes the input.
        #[test]
        fn mcp_parser_hostile_input(text in "\\PC{0,200}|[{}\\[\\]\":,a-z$ ]{0,200}", toml in proptest::bool::ANY) {
            let dir = tempfile::tempdir().unwrap();
            let f = dir.path().join(if toml { "c.toml" } else { "c.json" });
            std::fs::write(&f, &text).unwrap();
            if let Err(e) = preview_mcp(&f, "ns", "development") {
                let msg = e.to_string();
                if text.trim().len() > 8 {
                    proptest::prop_assert!(!msg.contains(text.trim()));
                }
            }
        }

        /// Any byte sequence gets a type; detection never panics.
        #[test]
        fn file_type_any_bytes(b in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
            let _ = detect_file_type(&b);
        }
    }

    #[test]
    fn mcp_deep_nesting_is_refused_not_a_crash() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("deep.json");
        std::fs::write(&f, "[".repeat(100_000)).unwrap();
        assert!(preview_mcp(&f, "ns", "development").is_err());
    }

    #[test]
    fn mcp_slug_collisions_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("c.json");
        std::fs::write(
            &f,
            r#"{"mcpServers":{"a":{"env":{"API_KEY":"x1","api-key":"x2","%%":"x3"}}}}"#,
        )
        .unwrap();
        let p = preview_mcp(&f, "ns", "development").unwrap();
        let holds: Vec<_> = p.iter().map(|x| x.holds.as_str()).collect();
        assert_eq!(
            holds.iter().filter(|h| **h == "ambiguous").count(),
            2,
            "{p:?}"
        );
        assert!(p.iter().any(|x| x.reference.contains("/unnamed-")), "{p:?}");
    }
}
