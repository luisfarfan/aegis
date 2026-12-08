//! Logical secrets in the registry (metadata) + their vault-backed values.

use crate::discovery::{classify, dotenv};
use crate::error::{Code, Error, Result};
use crate::manifest::{normalize_ref, parse_ref};
use crate::registry::Registry;
use crate::registry::model::{
    Classification, OccurrenceView, Provenance, SecretView, Verification,
};
use crate::secret::SecretValue;
use crate::secret_type::SecretType;
use crate::vault::Vault;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use std::io::Read;
use std::path::Path;

pub const VAULT_PROVIDER: &str = "aegis-vault";

const SCOLS: &str = "id, ref, name, namespace, environment, classification, kind, provider, service, description, tags, aliases, provenance, verification, current_version, value_readable, created_at, updated_at, external_id, secret_type";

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
        secret_type: r.get(19)?,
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
    put_typed(reg, vault, reference, value, None, source, name_hint)
}

/// The type a ref already has, if it exists.
pub fn type_of(reg: &Registry, reference: &str) -> Result<Option<SecretType>> {
    let uri = normalize_ref(reference)?;
    let t: Option<String> = reg
        .conn
        .query_row(
            "SELECT secret_type FROM secrets WHERE ref=?1",
            [&uri],
            |r| r.get(0),
        )
        .optional()?;
    Ok(t.map(|t| SecretType::parse(&t).unwrap_or_default()))
}

/// Store a value with a type (ADR 0020). `None` keeps the ref's type (or `generic` for a
/// new ref). The value is checked against the type before anything is written.
pub fn put_typed(
    reg: &Registry,
    vault: &Vault,
    reference: &str,
    value: &SecretValue,
    secret_type: Option<SecretType>,
    source: &str,
    name_hint: Option<&str>,
) -> Result<(SecretView, u32)> {
    let ty = match secret_type {
        Some(t) => t,
        None => type_of(reg, reference)?.unwrap_or_default(),
    };
    ty.validate(value)?;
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
    // Storing the value a ref already holds (same type) is a no-op: imports and migrations
    // can be repeated without piling up identical versions.
    let current: Option<(Option<i64>, Option<String>, Option<String>)> = reg
        .conn
        .query_row(
            "SELECT current_version, fingerprint, secret_type FROM secrets WHERE id=?1",
            [id],
            |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
        )
        .optional()?;
    if let Some((Some(v), Some(cur_fp), cur_ty)) = current
        && cur_fp == fp
        && cur_ty.as_deref().unwrap_or(SecretType::default().as_str()) == ty.as_str()
    {
        return Ok((get(reg, &uri)?, v as u32));
    }
    let version = vault.put(&vault_id, value)?;
    reg.conn.execute(
        "INSERT INTO secret_versions(secret_id, version, created_at, fingerprint, source) VALUES(?1,?2,?3,?4,?5)",
        params![id, version, now, fp, source],
    )?;
    reg.conn.execute(
        "UPDATE secrets SET current_version=?1, fingerprint=?2, updated_at=?3, verification='verified', secret_type=?5 WHERE id=?4",
        params![version, fp, now, id, ty.as_str()],
    )?;
    Ok((get(reg, &uri)?, version))
}

/// Read one version of a vault-backed value (`None`: the current one). Callers are
/// responsible for authorization.
pub fn read_vault_version(
    reg: &Registry,
    vault: &Vault,
    reference: &str,
    version: Option<u32>,
) -> Result<SecretValue> {
    let uri = normalize_ref(reference)?;
    let vid = vault_id_of(reg, &uri)?;
    vault.get(&vid, version)
}

fn vault_id_of(reg: &Registry, uri: &str) -> Result<String> {
    let (provider, vault_id): (String, Option<String>) = reg
        .conn
        .query_row(
            "SELECT provider, vault_id FROM secrets WHERE ref=?1",
            [uri],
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
    vault_id.ok_or_else(|| Error::not_found(format!("{uri} has no stored value")))
}

/// Make version `to` current again by storing its bytes as a new version. History is never
/// rewritten, so a rollback can itself be rolled back.
pub fn rollback(
    reg: &Registry,
    vault: &Vault,
    reference: &str,
    to: u32,
) -> Result<(SecretView, u32)> {
    let uri = normalize_ref(reference)?;
    let known: bool = reg
        .conn
        .query_row(
            "SELECT 1 FROM secret_versions v JOIN secrets s ON s.id=v.secret_id WHERE s.ref=?1 AND v.version=?2",
            params![uri, to],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !known {
        return Err(Error::not_found(format!("{uri} has no version {to}")));
    }
    let value = read_vault_version(reg, vault, &uri, Some(to))?;
    put_typed(
        reg,
        vault,
        &uri,
        &value,
        None,
        &format!("rollback:{to}"),
        None,
    )
}

/// What still depends on a ref: bindings, destinations, services, approved profiles.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Dependents {
    pub bindings: usize,
    pub destinations: usize,
    pub services: Vec<String>,
}

impl Dependents {
    pub fn is_empty(&self) -> bool {
        self.bindings == 0 && self.destinations == 0 && self.services.is_empty()
    }
}

pub fn dependents(reg: &Registry, reference: &str) -> Result<Dependents> {
    let uri = normalize_ref(reference)?;
    let bindings: i64 =
        reg.conn
            .query_row("SELECT count(*) FROM bindings WHERE ref=?1", [&uri], |r| {
                r.get(0)
            })?;
    let destinations: i64 = reg.conn.query_row(
        "SELECT count(*) FROM destinations d JOIN secrets s ON s.id=d.secret_id WHERE s.ref=?1",
        [&uri],
        |r| r.get(0),
    )?;
    let services = crate::graph::impact(reg, &uri)?.services;
    Ok(Dependents {
        bindings: bindings as usize,
        destinations: destinations as usize,
        services,
    })
}

/// Delete a ref: its metadata, versions and (for vault refs) every encrypted version on
/// disk. Refuses while something depends on it unless `force`. Provider items are never
/// touched: deleting a linked ref only removes the link.
pub fn delete(
    reg: &Registry,
    vault: Option<&Vault>,
    reference: &str,
    force: bool,
) -> Result<Dependents> {
    let s = get(reg, reference)?;
    let deps = dependents(reg, &s.reference)?;
    if !force && !deps.is_empty() {
        return Err(Error::conflict(format!(
            "{} is still used by {} binding(s), {} destination(s) and {} service(s)",
            s.reference,
            deps.bindings,
            deps.destinations,
            deps.services.len()
        ))
        .with_hint("remove those first, or pass --force"));
    }
    let vid: Option<String> =
        reg.conn
            .query_row("SELECT vault_id FROM secrets WHERE id=?1", [s.id], |r| {
                r.get(0)
            })?;
    if s.provider == VAULT_PROVIDER
        && let Some(vid) = &vid
    {
        let v = vault.ok_or_else(|| {
            Error::new(
                Code::Locked,
                "the vault must be unlocked to delete a stored value",
            )
        })?;
        v.destroy(vid)?;
    }
    reg.conn
        .execute("DELETE FROM secrets WHERE id=?1", [s.id])?;
    Ok(deps)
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

    fn fresh() -> (tempfile::TempDir, AegisHome, Vault, Registry) {
        let t = tempfile::tempdir().unwrap();
        let h = AegisHome::at(t.path().join("h"));
        Vault::init(&h, KeyBackend::File).unwrap();
        let v = Vault::unlock(&h).unwrap();
        let reg = Registry::open(&h).unwrap();
        (t, h, v, reg)
    }

    #[test]
    fn typed_values_keep_their_type_and_reject_bad_formats() {
        let (_t, _h, v, reg) = fresh();
        let r = "aegis://app/dev/db-url";
        let bad = SecretValue::from_str_value("CANARY-not-a-url");
        let e = put_typed(
            &reg,
            &v,
            r,
            &bad,
            Some(SecretType::ConnectionString),
            "manual",
            None,
        )
        .unwrap_err();
        assert!(!e.message.contains("CANARY"));
        assert!(!exists(&reg, r).unwrap(), "a refused value creates nothing");
        let good = SecretValue::from_str_value("postgres://u:CANARY-pw@h/db");
        let (view, _) = put_typed(
            &reg,
            &v,
            r,
            &good,
            Some(SecretType::ConnectionString),
            "manual",
            None,
        )
        .unwrap();
        assert_eq!(view.secret_type, "connection_string");
        // A later put without a type keeps the type and is checked against it.
        assert!(put_value(&reg, &v, r, &bad, "manual", None).is_err());
        // Binary content needs the file type and keeps every byte.
        let bin = SecretValue::new(vec![0, 159, 146, 150, b'\n']);
        assert!(put_value(&reg, &v, "aegis://app/dev/blob", &bin, "manual", None).is_err());
        put_typed(
            &reg,
            &v,
            "aegis://app/dev/blob",
            &bin,
            Some(SecretType::File),
            "manual",
            None,
        )
        .unwrap();
        assert_eq!(
            read_vault_value(&reg, &v, "aegis://app/dev/blob")
                .unwrap()
                .expose(),
            bin.expose()
        );
    }

    #[test]
    fn rollback_adds_a_version_and_delete_destroys_files() {
        let (_t, h, v, reg) = fresh();
        let r = "aegis://app/dev/token";
        put_value(
            &reg,
            &v,
            r,
            &SecretValue::from_str_value("CANARY-one"),
            "manual",
            None,
        )
        .unwrap();
        put_value(
            &reg,
            &v,
            r,
            &SecretValue::from_str_value("CANARY-two"),
            "manual",
            None,
        )
        .unwrap();
        let (_, n) = rollback(&reg, &v, r, 1).unwrap();
        assert_eq!(n, 3);
        assert_eq!(
            read_vault_value(&reg, &v, r).unwrap().expose(),
            b"CANARY-one"
        );
        assert_eq!(
            read_vault_version(&reg, &v, r, Some(2)).unwrap().expose(),
            b"CANARY-two"
        );
        let d = describe(&reg, r).unwrap();
        assert_eq!(d.versions[0].source.as_deref(), Some("rollback:1"));
        assert!(rollback(&reg, &v, r, 9).is_err());

        let vid: String = reg
            .conn
            .query_row(
                "SELECT vault_id FROM secrets WHERE ref=?1",
                [normalize_ref(r).unwrap()],
                |x| x.get(0),
            )
            .unwrap();
        let dir = h.vault_dir().join(&vid);
        assert!(dir.exists());
        delete(&reg, Some(&v), r, false).unwrap();
        assert!(!dir.exists(), "encrypted versions are removed");
        assert!(!exists(&reg, r).unwrap());
        let n: i64 = reg
            .conn
            .query_row("SELECT count(*) FROM secret_versions", [], |x| x.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn delete_refuses_while_a_destination_depends_on_it() {
        let (_t, _h, v, reg) = fresh();
        let r = "aegis://app/production/k";
        put_value(
            &reg,
            &v,
            r,
            &SecretValue::from_str_value("CANARY-k"),
            "manual",
            None,
        )
        .unwrap();
        let id: i64 = reg
            .conn
            .query_row("SELECT id FROM secrets", [], |x| x.get(0))
            .unwrap();
        reg.conn.execute("INSERT INTO destinations(secret_id,provider,item,environment,added_at,added_by) VALUES(?1,'ssm','/p/k','production','t','human')", [id]).unwrap();
        let e = delete(&reg, Some(&v), r, false).unwrap_err();
        assert_eq!(e.code, Code::Conflict);
        assert!(exists(&reg, r).unwrap());
        let deps = delete(&reg, Some(&v), r, true).unwrap();
        assert_eq!(deps.destinations, 1);
        assert!(!exists(&reg, r).unwrap());
    }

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
