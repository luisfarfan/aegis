//! Logical secrets in the registry (metadata) + their vault-backed values.

use crate::discovery::{classify, dotenv};
use crate::error::{Code, Error, Result};
use crate::manifest::{normalize_ref, parse_ref};
use crate::registry::Registry;
use crate::registry::model::{
    Classification, OccurrenceView, Provenance, SecretView, Verification,
};
use crate::secret::SecretValue;
use crate::vault::Vault;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use std::io::Read;
use std::path::Path;

pub const VAULT_PROVIDER: &str = "aegis-vault";

const SCOLS: &str = "id, ref, name, namespace, environment, classification, kind, provider, service, description, tags, aliases, provenance, verification, current_version, value_readable, created_at, updated_at, external_id";

fn srow(r: &rusqlite::Row) -> rusqlite::Result<SecretView> {
    let tags: String = r.get(10)?;
    let aliases: String = r.get(11)?;
    Ok(SecretView {
        id: r.get(0)?,
        reference: r.get(1)?,
        name: r.get(2)?,
        namespace: r.get(3)?,
        environment: r.get(4)?,
        classification: r.get(5)?,
        kind: r.get(6)?,
        provider: r.get(7)?,
        service: r.get(8)?,
        description: r.get(9)?,
        tags: serde_json::from_str(&tags).unwrap_or_default(),
        aliases: serde_json::from_str(&aliases).unwrap_or_default(),
        provenance: r.get(12)?,
        verification: r.get(13)?,
        current_version: r.get(14)?,
        value_readable: r.get::<_, i64>(15)? != 0,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
        // The vault's internal file id is not provider metadata.
        external_id: if r.get::<_, String>(7)? == "aegis-vault" {
            None
        } else {
            r.get(18)?
        },
    })
}

pub fn get(reg: &Registry, reference: &str) -> Result<SecretView> {
    let r = normalize_ref(reference).unwrap_or_else(|_| reference.to_string());
    reg.conn
        .query_row(
            &format!("SELECT {SCOLS} FROM secrets WHERE ref=?1"),
            [&r],
            srow,
        )
        .optional()?
        .ok_or_else(|| Error::not_found(format!("secret {r} not found")))
}

pub fn exists(reg: &Registry, reference: &str) -> Result<bool> {
    Ok(get(reg, reference).is_ok())
}

#[derive(Debug, Default, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretFilter {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub fn list(reg: &Registry, f: &SecretFilter) -> Result<Vec<SecretView>> {
    let mut st = reg.conn.prepare(&format!(
        "SELECT {SCOLS} FROM secrets WHERE (?1 IS NULL OR namespace=?1) AND (?2 IS NULL OR environment=?2) AND (?3 IS NULL OR provider=?3) ORDER BY ref LIMIT ?4"
    ))?;
    let env = f
        .environment
        .as_deref()
        .map(crate::registry::model::normalize_env);
    let v = st
        .query_map(
            params![
                f.namespace,
                env,
                f.provider,
                f.limit.unwrap_or(500).clamp(1, 5000) as i64
            ],
            srow,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

/// Store a value in the vault under `reference` (creating the logical secret or adding a
/// version). Returns the new version.
pub fn put_value(
    reg: &Registry,
    vault: &Vault,
    reference: &str,
    value: &SecretValue,
    source: &str,
    name_hint: Option<&str>,
) -> Result<(SecretView, u32)> {
    if value.is_empty() {
        return Err(Error::invalid("refusing to store an empty value"));
    }
    if value.len() > 64 * 1024 {
        return Err(Error::invalid("secret values are limited to 64 KiB"));
    }
    let r = parse_ref(reference)?;
    let uri = r.to_uri();
    let fp = vault.fingerprinter()?.fingerprint(value.expose());
    let now = crate::paths::now_rfc3339();
    let existing: Option<(i64, Option<String>, String)> = reg
        .conn
        .query_row(
            "SELECT id, vault_id, provider FROM secrets WHERE ref=?1",
            [&uri],
            |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
        )
        .optional()?;
    let (id, vault_id) = match existing {
        Some((_, _, p)) if p != VAULT_PROVIDER => {
            return Err(Error::conflict(format!(
                "{uri} is linked to provider '{p}'; values cannot be stored locally"
            )));
        }
        Some((id, Some(vid), _)) => (id, vid),
        Some((id, None, _)) => {
            let vid = uuid::Uuid::new_v4().to_string();
            reg.conn.execute(
                "UPDATE secrets SET vault_id=?1 WHERE id=?2",
                params![vid, id],
            )?;
            (id, vid)
        }
        None => {
            let name = name_hint.map(str::to_string).unwrap_or_else(|| {
                r.path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&r.path)
                    .to_ascii_uppercase()
                    .replace(['-', '.'], "_")
            });
            let value_str = value.expose_str().unwrap_or("");
            let (class, _, det) = classify::classify(&name, Some(value_str));
            let class = if class == Classification::Public || class == Classification::Unclassified
            {
                Classification::Sensitive
            } else {
                class
            };
            let vid = uuid::Uuid::new_v4().to_string();
            reg.conn.execute(
                "INSERT INTO secrets(ref,name,namespace,environment,classification,kind,provider,provenance,verification,value_readable,vault_id,created_at,updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,1,?10,?11,?11)",
                params![uri, name, r.namespace, r.environment, class.as_str(), det, VAULT_PROVIDER, Provenance::DeclaredOrigin.as_str(), Verification::Verified.as_str(), vid, now],
            )?;
            (reg.conn.last_insert_rowid(), vid)
        }
    };
    let version = vault.put(&vault_id, value)?;
    reg.conn.execute(
        "INSERT INTO secret_versions(secret_id, version, created_at, fingerprint, source) VALUES(?1,?2,?3,?4,?5)",
        params![id, version, now, fp, source],
    )?;
    reg.conn.execute(
        "UPDATE secrets SET current_version=?1, fingerprint=?2, updated_at=?3, verification='verified' WHERE id=?4",
        params![version, fp, now, id],
    )?;
    Ok((get(reg, &uri)?, version))
}

/// Read a vault-backed secret value. Callers are responsible for authorization.
pub fn read_vault_value(reg: &Registry, vault: &Vault, reference: &str) -> Result<SecretValue> {
    let uri = normalize_ref(reference)?;
    let (provider, vault_id): (String, Option<String>) = reg
        .conn
        .query_row(
            "SELECT provider, vault_id FROM secrets WHERE ref=?1",
            [&uri],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| Error::not_found(format!("secret {uri} not found")))?;
    if provider != VAULT_PROVIDER {
        return Err(Error::new(
            Code::Unsupported,
            format!("{uri} is provided by '{provider}'"),
        ));
    }
    let vid = vault_id.ok_or_else(|| Error::not_found(format!("{uri} has no stored value")))?;
    vault.get(&vid, None)
}

/// Link a logical ref to a value held by a provider (e.g. an SSM parameter).
pub fn link_remote(
    reg: &Registry,
    reference: &str,
    provider: &str,
    external_id: &str,
    readable: bool,
) -> Result<SecretView> {
    let r = parse_ref(reference)?;
    let uri = r.to_uri();
    let now = crate::paths::now_rfc3339();
    let name = external_id
        .rsplit('/')
        .next()
        .unwrap_or(external_id)
        .to_ascii_uppercase()
        .replace(['-', '.'], "_");
    reg.conn.execute(
        "INSERT INTO secrets(ref,name,namespace,environment,classification,provider,provenance,verification,value_readable,external_id,created_at,updated_at)
         VALUES(?1,?2,?3,?4,'credential',?5,'identified_provider',?6,?7,?8,?9,?9)
         ON CONFLICT(ref) DO UPDATE SET provider=excluded.provider, external_id=excluded.external_id, value_readable=excluded.value_readable, updated_at=excluded.updated_at",
        params![uri, name, r.namespace, r.environment, provider, if readable { "unverified" } else { "write_only" }, readable, external_id, now],
    )?;
    get(reg, &uri)
}

pub fn remote_target(reg: &Registry, reference: &str) -> Result<Option<(String, String)>> {
    let uri = normalize_ref(reference)?;
    let row: Option<(String, Option<String>)> = reg
        .conn
        .query_row(
            "SELECT provider, external_id FROM secrets WHERE ref=?1",
            [&uri],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        Some((p, Some(e))) if p != VAULT_PROVIDER => Some((p, e)),
        _ => None,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportItem {
    pub key: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub version: u32,
    pub source_file: String,
    pub linked_occurrences: usize,
}

/// Import selected keys from a dotenv file into the vault. The original file is never
/// modified or deleted. `mapping`: (KEY, ref).
pub fn import_dotenv(
    reg: &Registry,
    vault: &Vault,
    file: &Path,
    mapping: &[(String, String)],
    dry_run: bool,
) -> Result<Vec<ImportItem>> {
    let mut f = crate::paths::open_nofollow(file)
        .map_err(|e| crate::error::io_ctx(e, "cannot open", file))?;
    let meta = f.metadata()?;
    if meta.len() > crate::discovery::DEFAULT_MAX_FILE_SIZE {
        return Err(Error::invalid("file too large"));
    }
    let mut content = zeroize::Zeroizing::new(String::new());
    f.read_to_string(&mut content)
        .map_err(|e| crate::error::io_ctx(e, "cannot read", file))?;
    let parsed = dotenv::parse(&content);
    let canon = std::fs::canonicalize(file)?.to_string_lossy().into_owned();
    let mut out = vec![];
    for (key, reference) in mapping {
        let entry = parsed
            .entries
            .iter()
            .rev()
            .find(|e| &e.key == key)
            .ok_or_else(|| {
                Error::not_found(format!("{key} is not defined in {}", file.display()))
            })?;
        let vk = classify::value_kind(&entry.value);
        if !matches!(
            vk,
            crate::registry::model::ValueKind::Literal
                | crate::registry::model::ValueKind::Interpolated
        ) {
            return Err(Error::invalid(format!(
                "{key} has a {} value; nothing to import",
                vk.as_str()
            )));
        }
        let r = parse_ref(reference)?;
        if dry_run {
            out.push(ImportItem {
                key: key.clone(),
                reference: r.to_uri(),
                version: 0,
                source_file: canon.clone(),
                linked_occurrences: 0,
            });
            continue;
        }
        let value = SecretValue::from_str_value(&entry.value);
        let (view, version) = put_value(
            reg,
            vault,
            &r.to_uri(),
            &value,
            &format!("import:{canon}"),
            Some(key),
        )?;
        // link to discovered occurrences of this key in this file
        let n = reg.conn.execute(
            "INSERT OR IGNORE INTO secret_sources(secret_id, occurrence_id, relation)
             SELECT ?1, o.id, 'imported_from' FROM occurrences o JOIN files f ON f.id=o.file_id WHERE f.path=?2 AND o.name=?3",
            params![view.id, canon, key],
        )?;
        reg.conn.execute(
            "UPDATE secrets SET provenance='verified_origin' WHERE id=?1",
            [view.id],
        )?;
        out.push(ImportItem {
            key: key.clone(),
            reference: view.reference,
            version,
            source_file: canon.clone(),
            linked_occurrences: n,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionInfo {
    pub version: i64,
    pub created_at: String,
    pub source: Option<String>,
    pub value_group: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretDetail {
    pub secret: SecretView,
    pub versions: Vec<VersionInfo>,
    pub sources: Vec<OccurrenceView>,
    pub same_value_locations: Vec<crate::graph::Location>,
    pub bindings: Vec<serde_json::Value>,
    pub services: Vec<String>,
    pub external_id: Option<String>,
}

pub fn describe(reg: &Registry, reference: &str) -> Result<SecretDetail> {
    let s = get(reg, reference)?;
    let mut st = reg.conn.prepare("SELECT version, created_at, source, fingerprint FROM secret_versions WHERE secret_id=?1 ORDER BY version DESC")?;
    let versions = st
        .query_map([s.id], |r| {
            let fp: Option<String> = r.get(3)?;
            Ok(VersionInfo {
                version: r.get(0)?,
                created_at: r.get(1)?,
                source: r.get(2)?,
                value_group: fp.map(|f| f[..8].to_string()),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut st = reg.conn.prepare(&format!(
        "{} WHERE o.id IN (SELECT occurrence_id FROM secret_sources WHERE secret_id=?1)",
        OCC_SELECT
    ))?;
    let sources = st
        .query_map([s.id], occ_row)?
        .collect::<rusqlite::Result<_>>()?;
    let impact = crate::graph::impact(reg, &s.reference)?;
    let mut st = reg.conn.prepare("SELECT p.name, b.key, b.environment, b.access FROM bindings b JOIN projects p ON p.id=b.project_id WHERE b.ref=?1")?;
    let bindings = st
        .query_map([&s.reference], |r| {
            Ok(serde_json::json!({"project": r.get::<_, String>(0)?, "key": r.get::<_, String>(1)?, "environment": r.get::<_, String>(2)?, "access": r.get::<_, String>(3)?}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let external_id: Option<String> =
        reg.conn
            .query_row("SELECT external_id FROM secrets WHERE id=?1", [s.id], |r| {
                r.get(0)
            })?;
    Ok(SecretDetail {
        secret: s,
        versions,
        sources,
        same_value_locations: impact.copies,
        bindings,
        services: impact.services,
        external_id,
    })
}

pub fn update_metadata(
    reg: &Registry,
    reference: &str,
    description: Option<&str>,
    tags: Option<&[String]>,
    aliases: Option<&[String]>,
    classification: Option<Classification>,
) -> Result<SecretView> {
    let s = get(reg, reference)?;
    let now = crate::paths::now_rfc3339();
    if let Some(d) = description {
        reg.conn.execute(
            "UPDATE secrets SET description=?1, updated_at=?2 WHERE id=?3",
            params![d, now, s.id],
        )?;
    }
    if let Some(t) = tags {
        reg.conn.execute(
            "UPDATE secrets SET tags=?1, updated_at=?2 WHERE id=?3",
            params![serde_json::to_string(t)?, now, s.id],
        )?;
    }
    if let Some(a) = aliases {
        reg.conn.execute(
            "UPDATE secrets SET aliases=?1, updated_at=?2 WHERE id=?3",
            params![serde_json::to_string(a)?, now, s.id],
        )?;
    }
    if let Some(c) = classification {
        reg.conn.execute(
            "UPDATE secrets SET classification=?1, updated_at=?2 WHERE id=?3",
            params![c.as_str(), now, s.id],
        )?;
    }
    get(reg, reference)
}

pub const OCC_SELECT: &str = "SELECT o.id, o.name, p.name, f.path, f.kind, o.line, o.role, o.value_kind, o.classification, o.detector, o.environment, w.path, o.fingerprint
    FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0 LEFT JOIN projects p ON p.id=o.project_id LEFT JOIN worktrees w ON w.id=f.worktree_id";

pub fn occ_row(r: &rusqlite::Row) -> rusqlite::Result<OccurrenceView> {
    let fp: Option<String> = r.get(12)?;
    Ok(OccurrenceView {
        id: r.get(0)?,
        name: r.get(1)?,
        project: r.get(2)?,
        file: r.get(3)?,
        file_kind: r.get(4)?,
        line: r.get(5)?,
        role: r.get(6)?,
        value_kind: r.get(7)?,
        classification: r.get(8)?,
        detector: r.get(9)?,
        environment: r.get(10)?,
        worktree: r.get(11)?,
        value_group: fp.map(|f| f[..8].to_string()),
    })
}

/// All occurrences of a variable name (optionally within a project).
pub fn occurrences(
    reg: &Registry,
    name: &str,
    project: Option<&str>,
    limit: usize,
) -> Result<Vec<OccurrenceView>> {
    let mut st = reg.conn.prepare(&format!("{OCC_SELECT} WHERE o.name=?1 AND (?2 IS NULL OR p.name=?2) ORDER BY p.name, f.path LIMIT ?3"))?;
    let v = st
        .query_map(params![name, project, limit.clamp(1, 5000) as i64], occ_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::AegisHome;
    use crate::vault::KeyBackend;

    #[test]
    fn import_and_versions_never_delete_original() {
        let t = tempfile::tempdir().unwrap();
        let h = AegisHome::at(t.path().join("h"));
        Vault::init(&h, KeyBackend::File).unwrap();
        let v = Vault::unlock(&h).unwrap();
        let reg = Registry::open(&h).unwrap();
        let env = t.path().join(".env");
        std::fs::write(&env, "GEMINI_API_KEY=AEGIS-CANARY-gemini0001\nPORT=1\n").unwrap();
        let items = import_dotenv(
            &reg,
            &v,
            &env,
            &[(
                "GEMINI_API_KEY".into(),
                "aegis://shared/dev/google-ai".into(),
            )],
            false,
        )
        .unwrap();
        assert_eq!(items[0].reference, "aegis://shared/development/google-ai");
        assert!(env.exists());
        assert_eq!(
            read_vault_value(&reg, &v, "aegis://shared/dev/google-ai")
                .unwrap()
                .expose(),
            b"AEGIS-CANARY-gemini0001"
        );
        let (_, ver) = put_value(
            &reg,
            &v,
            "aegis://shared/dev/google-ai",
            &SecretValue::from_str_value("AEGIS-CANARY-gemini0002"),
            "manual",
            None,
        )
        .unwrap();
        assert_eq!(ver, 2);
        let d = describe(&reg, "aegis://shared/development/google-ai").unwrap();
        assert_eq!(d.versions.len(), 2);
        assert!(!serde_json::to_string(&d).unwrap().contains("CANARY"));
        assert!(
            import_dotenv(
                &reg,
                &v,
                &env,
                &[("PORT".into(), "aegis://x/dev/port".into())],
                true
            )
            .is_ok()
        );
        assert!(
            import_dotenv(
                &reg,
                &v,
                &env,
                &[("NOPE".into(), "aegis://x/dev/n".into())],
                false
            )
            .is_err()
        );
    }
}
