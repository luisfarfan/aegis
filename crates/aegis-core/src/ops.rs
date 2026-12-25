//! High-level operations shared by the CLI, the MCP server and AEGIS Studio. Every
//! function returns serializable, value-free views.

use crate::discovery::{self, ScanOptions, ScanReport};
use crate::error::{Error, Result};
use crate::graph;
use crate::manifest::{self, Resolution};
use crate::paths::AegisHome;
use crate::registry::Registry;
use crate::registry::model::{OccurrenceView, ProjectSummary, WorktreeInfo, normalize_env};
use crate::vault::{self, Vault};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------- scan

#[derive(Debug, Serialize)]
pub struct ScanOutcome {
    #[serde(flatten)]
    pub report: ScanReport,
    pub fingerprints: bool,
    pub manifests_synced: usize,
}

/// Scan all roots. Tries to unlock the vault for keyed fingerprints (dedup); continues
/// without them if the identity is not available.
pub fn scan(
    home: &AegisHome,
    reg: &mut Registry,
    gitleaks: bool,
    only_root: Option<PathBuf>,
    progress: Option<&discovery::ScanProgress>,
) -> Result<ScanOutcome> {
    let digester = vault::scan_digester(home)?;
    let fp = Vault::unlock(home)
        .ok()
        .and_then(|v| v.fingerprinter().ok());
    let report = discovery::scan(
        reg,
        &ScanOptions {
            max_file_size: discovery::DEFAULT_MAX_FILE_SIZE,
            file_digester: &digester,
            fingerprinter: fp.as_ref(),
            gitleaks,
            only_root,
            progress,
        },
    );
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            if let Some(p) = progress {
                p.finish();
            }
            return Err(e);
        }
    };
    // one transaction: readers see the old derived state or the new one, never a mix
    let synced = reg.atomic(|| {
        let n = sync_manifests(reg)?;
        graph::rebuild_edges(reg)?;
        reg.rebuild_search_index()?;
        Ok(n)
    })?;
    if let Some(p) = progress {
        p.finish();
    }
    Ok(ScanOutcome {
        report,
        fingerprints: fp.is_some(),
        manifests_synced: synced,
    })
}

/// Load bindings from every discovered `aegis.yaml` (for each declared environment).
pub fn sync_manifests(reg: &Registry) -> Result<usize> {
    reg.atomic(|| load_manifest_bindings(reg))
}

fn load_manifest_bindings(reg: &Registry) -> Result<usize> {
    let mut st = reg.conn.prepare("SELECT f.path, f.project_id FROM files f WHERE f.kind='aegis_manifest' AND f.deleted=0 AND f.project_id IS NOT NULL ORDER BY f.path")?;
    let rows: Vec<(String, i64)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    drop(st);
    reg.conn
        .execute("DELETE FROM bindings WHERE source='manifest'", [])?;
    let mut n = 0;
    for (path, pid) in rows {
        let Ok(m) = manifest::load(Path::new(&path)) else {
            continue;
        };
        let envs: Vec<String> = m.environments.clone().unwrap_or_else(|| {
            vec![
                m.environment
                    .clone()
                    .unwrap_or_else(|| "development".into()),
            ]
        });
        for env in envs {
            let Ok(r) = manifest::resolve(Path::new(&path), Some(&env)) else {
                continue;
            };
            for e in &r.entries {
                let (reference, access) = match &e.resolution {
                    Resolution::Ref {
                        reference, access, ..
                    } => (Some(reference.clone()), access.as_str()),
                    Resolution::Value { .. } | Resolution::Default { .. } => (None, "value"),
                    Resolution::Missing => (None, "missing"),
                };
                reg.conn.execute(
                    "INSERT INTO bindings(project_id,key,environment,ref,access,source,required) VALUES(?1,?2,?3,?4,?5,'manifest',?6)
                     ON CONFLICT(project_id,key,environment) DO UPDATE SET ref=excluded.ref, access=excluded.access, required=excluded.required",
                    params![pid, e.key, r.environment, reference, access, e.required],
                )?;
                n += 1;
            }
        }
    }
    Ok(n)
}

// ---------------------------------------------------------------- overview

#[derive(Debug, Serialize, Default)]
pub struct Overview {
    pub roots: i64,
    pub repositories: i64,
    pub worktrees: i64,
    pub projects: i64,
    pub files: i64,
    pub variables: i64,
    pub credentials: i64,
    pub unclassified: i64,
    pub vault_secrets: i64,
    pub remote_items: i64,
    pub providers: i64,
    pub services: i64,
    pub edges: i64,
    pub findings_high: i64,
    pub findings_medium: i64,
    pub findings_other: i64,
    pub missing_requirements: i64,
    pub broken_refs: i64,
    pub duplicate_groups: i64,
    pub active_sessions: i64,
    pub pending_requests: i64,
    pub last_scan: Option<String>,
}

fn q(reg: &Registry, sql: &str) -> Result<i64> {
    Ok(reg.conn.query_row(sql, [], |r| r.get(0))?)
}

pub fn overview(reg: &Registry) -> Result<Overview> {
    let sessions = crate::session::list(reg, false)?.len() as i64;
    Ok(Overview {
        roots: q(reg, "SELECT COUNT(*) FROM roots")?,
        repositories: q(reg, "SELECT COUNT(*) FROM repositories WHERE vcs='git'")?,
        worktrees: q(
            reg,
            "SELECT COUNT(*) FROM worktrees w JOIN repositories r ON r.id=w.repository_id WHERE r.vcs='git' AND w.missing=0",
        )?,
        projects: q(reg, "SELECT COUNT(*) FROM projects")?,
        files: q(reg, "SELECT COUNT(*) FROM files WHERE deleted=0")?,
        variables: q(
            reg,
            "SELECT COUNT(DISTINCT o.name || '@' || COALESCE(o.project_id,0)) FROM occurrences o",
        )?,
        credentials: q(
            reg,
            "SELECT COUNT(DISTINCT o.name || '@' || COALESCE(o.project_id,0)) FROM occurrences o WHERE o.classification='credential'",
        )?,
        unclassified: q(
            reg,
            "SELECT COUNT(DISTINCT o.name || '@' || COALESCE(o.project_id,0)) FROM occurrences o WHERE o.classification='unclassified'",
        )?,
        vault_secrets: q(
            reg,
            "SELECT COUNT(*) FROM secrets WHERE provider='aegis-vault'",
        )?,
        remote_items: q(
            reg,
            "SELECT COUNT(*) FROM secrets WHERE provider!='aegis-vault'",
        )?,
        providers: q(reg, "SELECT COUNT(*) FROM providers")? + 1,
        services: q(reg, "SELECT COUNT(*) FROM services")?,
        edges: q(reg, "SELECT COUNT(*) FROM edges")?,
        findings_high: q(
            reg,
            "SELECT COUNT(*) FROM findings fi JOIN files f ON f.id=fi.file_id AND f.deleted=0 WHERE fi.status='open' AND fi.severity='high'",
        )?,
        findings_medium: q(
            reg,
            "SELECT COUNT(*) FROM findings fi JOIN files f ON f.id=fi.file_id AND f.deleted=0 WHERE fi.status='open' AND fi.severity='medium'",
        )?,
        findings_other: q(
            reg,
            "SELECT COUNT(*) FROM findings fi JOIN files f ON f.id=fi.file_id AND f.deleted=0 WHERE fi.status='open' AND fi.severity NOT IN ('high','medium')",
        )?,
        missing_requirements: q(
            reg,
            "SELECT COUNT(*) FROM bindings WHERE access='missing' AND required=1",
        )?,
        broken_refs: q(
            reg,
            "SELECT COUNT(*) FROM bindings b WHERE b.ref IS NOT NULL AND NOT EXISTS (SELECT 1 FROM secrets s WHERE s.ref=b.ref)",
        )?,
        duplicate_groups: q(
            reg,
            "SELECT COUNT(*) FROM (SELECT o.fingerprint FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0 WHERE o.fingerprint IS NOT NULL GROUP BY o.fingerprint HAVING COUNT(DISTINCT o.file_id) > 1)",
        )?,
        active_sessions: sessions,
        pending_requests: q(
            reg,
            "SELECT COUNT(*) FROM access_requests WHERE status='pending'",
        )?,
        last_scan: reg
            .conn
            .query_row("SELECT MAX(last_scan) FROM roots", [], |r| r.get(0))?,
    })
}

// ---------------------------------------------------------------- projects

pub fn projects(reg: &Registry) -> Result<Vec<ProjectSummary>> {
    let mut st = reg.conn.prepare(
        "SELECT p.id, p.name, p.kind, r.name, p.rel_path, p.has_manifest,
           (SELECT COUNT(DISTINCT o.name) FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0 WHERE o.project_id=p.id),
           (SELECT COUNT(DISTINCT o.name) FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0 WHERE o.project_id=p.id AND o.classification='credential'),
           (SELECT COUNT(*) FROM bindings b WHERE b.project_id=p.id AND b.access='missing' AND b.required=1),
           (SELECT group_concat(DISTINCT COALESCE(o.environment,'default')) FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0 WHERE o.project_id=p.id)
         FROM projects p JOIN repositories r ON r.id=p.repository_id
         WHERE EXISTS (SELECT 1 FROM files f WHERE f.project_id=p.id AND f.deleted=0)
         ORDER BY p.name",
    )?;
    let rows: Vec<(
        i64,
        String,
        String,
        String,
        String,
        bool,
        i64,
        i64,
        i64,
        Option<String>,
    )> = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get::<_, i64>(5)? != 0,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(st);
    let mut out = vec![];
    for (id, name, kind, repo, rel, man, vars, creds, missing, envs) in rows {
        out.push(ProjectSummary {
            id,
            name,
            kind,
            repository: repo,
            rel_path: rel,
            worktrees: project_worktrees(reg, id)?,
            has_manifest: man,
            variables: vars,
            credentials: creds,
            missing,
            environments: envs
                .map(|e| e.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
        });
    }
    Ok(out)
}

fn project_worktrees(reg: &Registry, project_id: i64) -> Result<Vec<WorktreeInfo>> {
    let mut st = reg.conn.prepare(
        "SELECT DISTINCT w.path, w.branch, w.is_main, w.missing FROM worktrees w JOIN files f ON f.worktree_id=w.id
         WHERE f.project_id=?1 AND f.deleted=0 AND w.path NOT LIKE 'dir:%' ORDER BY w.is_main DESC, w.path",
    )?;
    let v = st
        .query_map([project_id], |r| {
            Ok(WorktreeInfo {
                path: r.get(0)?,
                branch: r.get(1)?,
                is_main: r.get::<_, i64>(2)? != 0,
                missing: r.get::<_, i64>(3)? != 0,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

/// Resolve a project selector: numeric id, exact name, or `repo/rel_path`.
pub fn find_project(reg: &Registry, selector: &str) -> Result<i64> {
    if let Ok(id) = selector.parse::<i64>()
        && reg
            .conn
            .query_row("SELECT 1 FROM projects WHERE id=?1", [id], |_| Ok(()))
            .optional()?
            .is_some()
    {
        return Ok(id);
    }
    let mut st = reg.conn.prepare("SELECT p.id, r.name || '/' || p.rel_path FROM projects p JOIN repositories r ON r.id=p.repository_id WHERE p.name=?1 OR (r.name || '/' || p.rel_path)=?1")?;
    let ids: Vec<(i64, String)> = st
        .query_map([selector], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    match ids.len() {
        0 => Err(Error::not_found(format!("project '{selector}' not found"))),
        1 => Ok(ids[0].0),
        _ => Err(Error::conflict(format!(
            "project name '{selector}' is ambiguous; use one of: {}",
            ids.iter()
                .map(|i| i.1.clone())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Find the project that contains a directory (e.g. a worktree path).
pub fn project_for_path(reg: &Registry, dir: &Path) -> Result<Option<i64>> {
    let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut st = reg.conn.prepare("SELECT w.path, p.id, p.rel_path FROM projects p JOIN worktrees w ON w.repository_id=p.repository_id WHERE w.missing=0")?;
    let rows: Vec<(String, i64, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut best: Option<(usize, i64)> = None;
    for (w, pid, rel) in rows {
        let root = if let Some(d) = w.strip_prefix("dir:") {
            PathBuf::from(d)
        } else {
            PathBuf::from(&w)
        };
        let pdir = if rel == "." { root } else { root.join(&rel) };
        if canon.starts_with(&pdir) {
            let depth = pdir.components().count();
            if best.map(|b| depth > b.0).unwrap_or(true) {
                best = Some((depth, pid));
            }
        }
    }
    Ok(best.map(|b| b.1))
}

/// Directory of a project in one of its worktrees: `worktree` if given (it must be one of
/// the project's present worktrees), else the main one.
pub fn project_dir(reg: &Registry, project_id: i64, worktree: Option<&str>) -> Result<PathBuf> {
    let mut st = reg.conn.prepare(
        "SELECT w.path, p.rel_path FROM projects p JOIN worktrees w ON w.repository_id=p.repository_id
         WHERE p.id=?1 AND w.missing=0 ORDER BY w.is_main DESC, w.path",
    )?;
    let rows: Vec<(String, String)> = st
        .query_map([project_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let (wt, rel) = rows
        .into_iter()
        .find(|(w, _)| worktree.is_none_or(|sel| w == sel))
        .ok_or_else(|| Error::not_found("the project has no such worktree"))?;
    let root = PathBuf::from(wt.strip_prefix("dir:").unwrap_or(&wt));
    Ok(if rel == "." { root } else { root.join(rel) })
}

/// The project's `aegis.yaml` as indexed by the last scan.
pub fn project_manifest(reg: &Registry, project_id: i64) -> Result<PathBuf> {
    reg.conn
        .query_row(
            "SELECT path FROM files WHERE project_id=?1 AND kind='aegis_manifest' AND deleted=0 ORDER BY length(path) LIMIT 1",
            [project_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .map(PathBuf::from)
        .ok_or_else(|| {
            Error::not_found("this project has no aegis.yaml yet")
                .with_hint("bind a reference to create one")
        })
}

/// Names of the profiles a manifest declares.
pub fn manifest_profiles(path: &Path) -> Result<Vec<String>> {
    Ok(manifest::load(path)?.profiles.into_keys().collect())
}

/// A dotenv file that the last scan indexed under a registered root and that still exists.
/// Studio imports only such files, never an arbitrary path.
pub fn indexed_dotenv(reg: &Registry, path: &str) -> Result<PathBuf> {
    let ok: Option<i64> = reg
        .conn
        .query_row(
            "SELECT id FROM files WHERE path=?1 AND kind='dotenv' AND deleted=0 AND root_id IS NOT NULL",
            [path],
            |r| r.get(0),
        )
        .optional()?;
    if ok.is_none() {
        return Err(Error::denied(
            "only dotenv files found by a scan of an authorized directory can be imported here",
        ));
    }
    let p = PathBuf::from(path);
    if !std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
        return Err(Error::not_found(format!(
            "{path} is no longer a regular file; scan again"
        )));
    }
    Ok(p)
}

#[derive(Debug, Serialize)]
pub struct ProjectDetail {
    pub project: ProjectSummary,
    pub requirements: Vec<graph::Requirement>,
    pub files: Vec<serde_json::Value>,
    pub bindings: Vec<serde_json::Value>,
    pub manifest: Option<String>,
    /// Profiles declared by the manifest (names only)
    pub profiles: Vec<String>,
}

pub fn project_detail(
    reg: &Registry,
    project_id: i64,
    environment: Option<&str>,
) -> Result<ProjectDetail> {
    reg.snapshot(|| read_project_detail(reg, project_id, environment))
}

fn read_project_detail(
    reg: &Registry,
    project_id: i64,
    environment: Option<&str>,
) -> Result<ProjectDetail> {
    let project = projects(reg)?
        .into_iter()
        .find(|p| p.id == project_id)
        .ok_or_else(|| Error::not_found("project has no indexed files"))?;
    let requirements = graph::project_requirements(reg, project_id, environment)?;
    let mut st = reg.conn.prepare(
        "SELECT f.path, f.kind, f.environment, f.encrypted, w.path, (SELECT COUNT(*) FROM occurrences o WHERE o.file_id=f.id), (SELECT COUNT(*) FROM findings fi WHERE fi.file_id=f.id AND fi.status='open')
         FROM files f LEFT JOIN worktrees w ON w.id=f.worktree_id WHERE f.project_id=?1 AND f.deleted=0 AND f.kind != 'source' ORDER BY f.path",
    )?;
    let files = st
        .query_map([project_id], |r| {
            Ok(serde_json::json!({"path": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?, "environment": r.get::<_, Option<String>>(2)?,
                "encrypted": r.get::<_, i64>(3)? != 0, "worktree": r.get::<_, Option<String>>(4)?, "entries": r.get::<_, i64>(5)?, "findings": r.get::<_, i64>(6)?}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut st = reg.conn.prepare("SELECT key, environment, ref, access, required, (SELECT 1 FROM secrets s WHERE s.ref=b.ref) FROM bindings b WHERE project_id=?1 ORDER BY environment, key")?;
    let bindings = st
        .query_map([project_id], |r| {
            let r_ref: Option<String> = r.get(2)?;
            let exists: Option<i64> = r.get(5)?;
            Ok(serde_json::json!({"key": r.get::<_, String>(0)?, "environment": r.get::<_, String>(1)?, "ref": r_ref, "access": r.get::<_, String>(3)?,
                "required": r.get::<_, i64>(4)? != 0, "ref_status": if r_ref.is_none() { "n/a" } else if exists.is_some() { "ok" } else { "broken" }}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let manifest: Option<String> = reg
        .conn
        .query_row("SELECT path FROM files WHERE project_id=?1 AND kind='aegis_manifest' AND deleted=0 ORDER BY length(path) LIMIT 1", [project_id], |r| r.get(0))
        .optional()?;
    let profiles = manifest
        .as_deref()
        .and_then(|m| manifest_profiles(Path::new(m)).ok())
        .unwrap_or_default();
    Ok(ProjectDetail {
        project,
        requirements,
        files,
        bindings,
        manifest,
        profiles,
    })
}

// ---------------------------------------------------------------- validation against the registry

#[derive(Debug, Serialize)]
pub struct Validation {
    pub resolved: manifest::Resolved,
    pub ok: bool,
}

/// Resolve a manifest and check every ref against the registry (broken refs, env
/// compatibility, readable values).
pub fn validate(
    reg: &Registry,
    manifest_path: &Path,
    environment: Option<&str>,
) -> Result<Validation> {
    let mut r = manifest::resolve(manifest_path, environment)?;
    let target_env = r.environment.clone();
    let mut extra = vec![];
    for e in &r.entries {
        if let Resolution::Ref {
            reference,
            access,
            service,
        } = &e.resolution
        {
            match crate::secrets::get(reg, reference) {
                Err(_) => extra.push(manifest::Issue {
                    severity: if e.required { "error" } else { "warning" }.into(),
                    key: Some(e.key.clone()),
                    code: "broken_ref".into(),
                    message: format!("{}: {reference} does not exist in the registry", e.key),
                }),
                Ok(s) => {
                    if s.environment != "any" && normalize_env(&s.environment) != target_env {
                        extra.push(manifest::Issue {
                            severity: "error".into(),
                            key: Some(e.key.clone()),
                            code: "environment_mismatch".into(),
                            message: format!(
                                "{}: {reference} belongs to '{}'",
                                e.key, s.environment
                            ),
                        });
                    }
                    if *access == crate::registry::model::Access::Runtime && !s.value_readable {
                        extra.push(manifest::Issue { severity: "error".into(), key: Some(e.key.clone()), code: "write_only".into(), message: format!("{}: {reference} is write-only at its provider and cannot be injected", e.key) });
                    }
                    if s.current_version.is_none() && s.provider == crate::secrets::VAULT_PROVIDER {
                        extra.push(manifest::Issue {
                            severity: if e.required { "error" } else { "warning" }.into(),
                            key: Some(e.key.clone()),
                            code: "no_value".into(),
                            message: format!("{}: {reference} has no stored value", e.key),
                        });
                    }
                }
            }
            if *access == crate::registry::model::Access::Brokered
                && let Some(svc) = service
            {
                match crate::services::get(reg, svc) {
                    Ok(m) if m.credential.reference != *reference => extra.push(manifest::Issue {
                        severity: "error".into(),
                        key: Some(e.key.clone()),
                        code: "service_mismatch".into(),
                        message: format!("{}: service '{svc}' uses a different credential", e.key),
                    }),
                    Ok(_) => {}
                    Err(_) => extra.push(manifest::Issue {
                        severity: "warning".into(),
                        key: Some(e.key.clone()),
                        code: "unknown_service".into(),
                        message: format!("{}: gateway service '{svc}' is not registered", e.key),
                    }),
                }
            }
        }
    }
    r.issues.extend(extra);
    let ok = r.is_ok();
    Ok(Validation { resolved: r, ok })
}

// ---------------------------------------------------------------- bind (edit aegis.yaml)

#[derive(Debug, Serialize)]
pub struct BindResult {
    pub manifest: String,
    pub key: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub environment: Option<String>,
    pub created_manifest: bool,
}

/// Add/replace a ref entry in a project's `aegis.yaml` (creating it if needed). The
/// edit is validated before being written atomically. Comments are not preserved.
pub fn bind(
    project_dir: &Path,
    project_name: &str,
    key: &str,
    reference: &str,
    access: crate::registry::model::Access,
    environment: Option<&str>,
    service: Option<&str>,
) -> Result<BindResult> {
    use serde_norway::{Mapping, Value};
    let reference = manifest::normalize_ref(reference)?;
    let path = project_dir.join(manifest::MANIFEST_FILE);
    if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
        return Err(Error::denied(format!(
            "{} is not a regular file (symbolic link?); refusing to edit it",
            path.display()
        )));
    }
    let created = !path.exists();
    let mut doc: Value = if created {
        let mut m = Mapping::new();
        m.insert("version".into(), Value::Number(1.into()));
        m.insert("project".into(), project_name.into());
        m.insert("environment".into(), "development".into());
        m.insert("configuration".into(), Value::Mapping(Mapping::new()));
        Value::Mapping(m)
    } else {
        serde_norway::from_str(&std::fs::read_to_string(&path)?)
            .map_err(|_| Error::invalid("existing aegis.yaml is not valid YAML"))?
    };
    let root = doc
        .as_mapping_mut()
        .ok_or_else(|| Error::invalid("aegis.yaml must be a mapping"))?;
    let default_env = root
        .get("environment")
        .and_then(|v| v.as_str())
        .map(normalize_env)
        .unwrap_or_else(|| "development".into());
    if !root.contains_key("configuration") {
        root.insert("configuration".into(), Value::Mapping(Mapping::new()));
    }
    let conf = root
        .get_mut("configuration")
        .and_then(|c| c.as_mapping_mut())
        .ok_or_else(|| Error::invalid("configuration must be a mapping"))?;
    let mut src = Mapping::new();
    src.insert("ref".into(), reference.clone().into());
    src.insert("access".into(), access.as_str().into());
    if let Some(s) = service {
        src.insert("service".into(), s.into());
    }
    let target_env = environment.map(normalize_env);
    match target_env.as_deref() {
        Some(e) if e != default_env => {
            let entry = conf
                .entry(key.into())
                .or_insert_with(|| Value::Mapping(Mapping::new()));
            let em = entry
                .as_mapping_mut()
                .ok_or_else(|| Error::invalid(format!("{key} must be a mapping")))?;
            let envs = em
                .entry("environments".into())
                .or_insert_with(|| Value::Mapping(Mapping::new()));
            envs.as_mapping_mut()
                .ok_or_else(|| Error::invalid("environments must be a mapping"))?
                .insert(e.into(), Value::Mapping(src));
        }
        _ => {
            let entry = conf
                .entry(key.into())
                .or_insert_with(|| Value::Mapping(Mapping::new()));
            let em = entry
                .as_mapping_mut()
                .ok_or_else(|| Error::invalid(format!("{key} must be a mapping")))?;
            for k in ["value", "ref", "access", "service", "default", "alias"] {
                em.remove(k);
            }
            for (k, v) in src {
                em.insert(k, v);
            }
        }
    }
    let text =
        serde_norway::to_string(&doc).map_err(|_| Error::internal("cannot serialize manifest"))?;
    let parsed = manifest::parse(&text)?;
    let errs: Vec<_> = manifest::validate_static(&parsed)
        .into_iter()
        .filter(|i| i.severity == "error")
        .collect();
    if !errs.is_empty() {
        return Err(Error::invalid(format!(
            "binding would make aegis.yaml invalid: {}",
            errs.iter()
                .map(|e| e.message.clone())
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    std::fs::write(&path, text).map_err(|e| crate::error::io_ctx(e, "cannot write", &path))?;
    Ok(BindResult {
        manifest: path.display().to_string(),
        key: key.into(),
        reference,
        environment: target_env,
        created_manifest: created,
    })
}

// ---------------------------------------------------------------- security audit

#[derive(Debug, Serialize)]
pub struct Finding {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub file: Option<String>,
    pub project: Option<String>,
    pub line: Option<i64>,
    pub detector: Option<String>,
    pub name: Option<String>,
    pub message: String,
    pub status: String,
}

pub fn findings(reg: &Registry, severity: Option<&str>, limit: usize) -> Result<Vec<Finding>> {
    let mut st = reg.conn.prepare(
        "SELECT fi.id, fi.kind, fi.severity, f.path, p.name, fi.line, fi.detector, fi.name, fi.message, fi.status
         FROM findings fi JOIN files f ON f.id=fi.file_id AND f.deleted=0 LEFT JOIN projects p ON p.id=f.project_id
         WHERE (?1 IS NULL OR fi.severity=?1) AND fi.kind != 'parse_error'
         ORDER BY CASE fi.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, f.path, fi.line LIMIT ?2",
    )?;
    let v = st
        .query_map(params![severity, limit.clamp(1, 10_000) as i64], |r| {
            Ok(Finding {
                id: r.get(0)?,
                kind: r.get(1)?,
                severity: r.get(2)?,
                file: r.get(3)?,
                project: r.get(4)?,
                line: r.get(5)?,
                detector: r.get(6)?,
                name: r.get(7)?,
                message: r.get(8)?,
                status: r.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

/// Review states of a finding.
pub const FINDING_STATUSES: [&str; 3] = ["open", "accepted", "false_positive"];

/// Set a finding's review state (`open`, `accepted` risk, `false_positive`). Findings are
/// recomputed when their file changes, which reopens them.
pub fn triage_finding(reg: &Registry, id: i64, status: &str) -> Result<Finding> {
    if !FINDING_STATUSES.contains(&status) {
        return Err(Error::invalid(
            "status must be open, accepted or false_positive",
        ));
    }
    let n = reg.conn.execute(
        "UPDATE findings SET status=?1 WHERE id=?2 AND kind != 'parse_error'",
        params![status, id],
    )?;
    if n == 0 {
        return Err(Error::not_found(format!("no finding {id}")));
    }
    findings(reg, None, 10_000)?
        .into_iter()
        .find(|f| f.id == id)
        .ok_or_else(|| Error::not_found(format!("no finding {id}")))
}

#[derive(Debug, Serialize)]
pub struct SecurityReport {
    pub findings: Vec<Finding>,
    pub duplicates: Vec<graph::DuplicateGroup>,
    pub conflicts: Vec<graph::Conflict>,
    pub name_collisions: Vec<graph::NameCollision>,
    pub broken_refs: Vec<serde_json::Value>,
    pub missing: Vec<serde_json::Value>,
    pub write_only: Vec<serde_json::Value>,
    pub unencrypted_files: Vec<String>,
    /// Informational: one value in production and outside it (never acted on automatically).
    pub shared_across_environments: Vec<graph::SharedAcrossEnvironments>,
    /// Informational: refs holding the same value.
    pub ref_duplicates: Vec<graph::RefDuplicate>,
}

pub fn security_report(reg: &Registry) -> Result<SecurityReport> {
    let mut st = reg.conn.prepare(
        "SELECT p.name, b.key, b.environment, b.ref FROM bindings b JOIN projects p ON p.id=b.project_id
         WHERE b.ref IS NOT NULL AND NOT EXISTS (SELECT 1 FROM secrets s WHERE s.ref=b.ref) ORDER BY p.name, b.key",
    )?;
    let broken_refs = st
        .query_map([], |r| Ok(serde_json::json!({"project": r.get::<_, String>(0)?, "key": r.get::<_, String>(1)?, "environment": r.get::<_, String>(2)?, "ref": r.get::<_, String>(3)?})))?
        .collect::<rusqlite::Result<_>>()?;
    let mut st = reg.conn.prepare("SELECT p.name, b.key, b.environment FROM bindings b JOIN projects p ON p.id=b.project_id WHERE b.access='missing' AND b.required=1 ORDER BY p.name, b.key")?;
    let missing = st
        .query_map([], |r| Ok(serde_json::json!({"project": r.get::<_, String>(0)?, "key": r.get::<_, String>(1)?, "environment": r.get::<_, String>(2)?})))?
        .collect::<rusqlite::Result<_>>()?;
    let mut st = reg.conn.prepare("SELECT ref, name, provider, environment, kind FROM secrets WHERE value_readable=0 ORDER BY provider, name")?;
    let write_only = st
        .query_map([], |r| {
            Ok(serde_json::json!({"ref": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "provider": r.get::<_, String>(2)?, "environment": r.get::<_, String>(3)?, "kind": r.get::<_, Option<String>>(4)?}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut st = reg.conn.prepare(
        "SELECT DISTINCT f.path FROM findings fi JOIN files f ON f.id=fi.file_id AND f.deleted=0 WHERE fi.kind='plaintext_credentials_file' ORDER BY f.path",
    )?;
    let unencrypted_files = st
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(SecurityReport {
        findings: findings(reg, None, 1000)?,
        duplicates: graph::duplicates(reg)?,
        conflicts: graph::conflicts(reg)?,
        name_collisions: graph::name_collisions(reg)?,
        broken_refs,
        missing,
        write_only,
        unencrypted_files,
        shared_across_environments: graph::shared_across_environments(reg)?,
        ref_duplicates: graph::ref_duplicates(reg)?,
    })
}

// ---------------------------------------------------------------- variables

#[derive(Debug, Serialize)]
pub struct VariableDetail {
    pub name: String,
    pub occurrences: Vec<OccurrenceView>,
    pub distinct_values: usize,
    pub projects: Vec<String>,
    pub secrets: Vec<crate::registry::model::SecretView>,
    pub note: Option<String>,
}

pub fn describe_variable(
    reg: &Registry,
    name: &str,
    project: Option<&str>,
) -> Result<VariableDetail> {
    let occ = crate::secrets::occurrences(reg, name, project, 1000)?;
    let mut groups: Vec<&str> = occ
        .iter()
        .filter_map(|o| o.value_group.as_deref())
        .collect();
    groups.sort();
    groups.dedup();
    let mut projects: Vec<String> = occ.iter().filter_map(|o| o.project.clone()).collect();
    projects.sort();
    projects.dedup();
    let mut st = reg
        .conn
        .prepare("SELECT ref FROM secrets WHERE name=?1 OR aliases LIKE ?2 ORDER BY ref")?;
    let refs: Vec<String> = st
        .query_map(params![name, format!("%\"{name}\"%")], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let secrets = refs
        .iter()
        .filter_map(|r| crate::secrets::get(reg, r).ok())
        .collect();
    let note = (groups.len() > 1).then(|| format!("{name} has {} distinct values across locations: these are different secrets that share a name", groups.len()));
    if occ.is_empty() && refs.is_empty() {
        return Err(Error::not_found(format!("variable {name} not found")));
    }
    Ok(VariableDetail {
        name: name.into(),
        distinct_values: groups.len(),
        occurrences: occ,
        projects,
        secrets,
        note,
    })
}

// ---------------------------------------------------------------- doctor

#[derive(Debug, Serialize)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
}

pub fn doctor(home: &AegisHome) -> Vec<Check> {
    let mut v = vec![];
    let c = |n: &str, ok: Option<bool>, d: String| Check {
        name: n.into(),
        status: match ok {
            Some(true) => "ok",
            Some(false) => "fail",
            None => "warn",
        }
        .into(),
        detail: d,
    };
    v.push(c(
        "home",
        Some(home.root().exists()),
        home.root().display().to_string(),
    ));
    if !home.is_initialized() {
        v.push(c("initialized", Some(false), "run `aegis init`".into()));
        return v;
    }
    let perms = home.permission_problems();
    v.push(c(
        "permissions",
        Some(perms.is_empty()),
        if perms.is_empty() {
            "home 0700, sensitive files 0600".into()
        } else {
            perms.join("; ")
        },
    ));
    match vault::read_backend(home) {
        Ok(b) => {
            v.push(c("key_backend", Some(true), b.as_str().into()));
            // Neither backend separates agents that run as this user (ADR 0014): the keychain
            // protects the identity at rest and from other users, not from same-user processes.
            v.push(c(
                "agent_isolation",
                None,
                if b == vault::KeyBackend::Keychain {
                    "same-user: the keychain protects the identity at rest, but agents running as this user are not isolated; use separate-user mode (docs/isolation.md)".into()
                } else {
                    "same-user: the identity is a file readable by every process of this user; use separate-user mode (docs/isolation.md)".into()
                },
            ));
            let require = Registry::open(home)
                .ok()
                .and_then(|r| crate::policy::active(&r).ok())
                .map(|p| p.require_isolation)
                .unwrap_or(false);
            v.push(c(
                "require_isolation",
                if require { Some(true) } else { None },
                if require {
                    "the policy refuses agent requests that do not come from another OS user".into()
                } else {
                    "not set: agents running as this user are served (check an agent's view with `aegis doctor --connect`)".into()
                },
            ));
        }
        Err(e) => v.push(c("key_backend", Some(false), e.message)),
    }
    match Vault::unlock(home) {
        Ok(_) => v.push(c("vault_unlock", Some(true), "identity available".into())),
        Err(e) => v.push(c("vault_unlock", Some(false), e.message)),
    }
    if let Ok(reg) = Registry::open(home) {
        v.push(c(
            "registry",
            Some(true),
            format!(
                "schema v{}",
                reg.meta_get("schema_version")
                    .ok()
                    .flatten()
                    .unwrap_or_default()
            ),
        ));
        match crate::policy::active_info(&reg) {
            Ok(Some(p)) => v.push(c(
                "policy",
                Some(true),
                format!("{} rules, sha256 {}", p.rules, &p.sha256[..12]),
            )),
            Ok(None) => v.push(c(
                "policy",
                None,
                "no policy applied: every non-human request is denied".into(),
            )),
            Err(e) => v.push(c("policy", Some(false), e.message)),
        }
        if let Err(e) = crate::policy::active(&reg) {
            v.push(c("policy_integrity", Some(false), e.message));
        }
        match crate::audit::verify_chain(&reg) {
            Ok(r) => v.push(c(
                "audit_chain",
                Some(r.valid),
                format!(
                    "{} events{}",
                    r.events,
                    r.first_broken_id
                        .map(|i| format!(", broken at #{i}"))
                        .unwrap_or_default()
                ),
            )),
            Err(e) => v.push(c("audit_chain", Some(false), e.message)),
        }
        let roots = discovery::list_roots(&reg).map(|r| r.len()).unwrap_or(0);
        v.push(c(
            "roots",
            if roots > 0 { Some(true) } else { None },
            format!("{roots} authorized roots"),
        ));
    }
    v.push(c(
        "gateway_socket",
        if home.socket_path().exists() {
            Some(true)
        } else {
            None
        },
        if home.socket_path().exists() {
            "present".into()
        } else {
            "gateway not running".into()
        },
    ));
    v.push(c(
        "gitleaks",
        if discovery::gitleaks::available() {
            Some(true)
        } else {
            None
        },
        if discovery::gitleaks::available() {
            "available".into()
        } else {
            "not installed (optional)".into()
        },
    ));
    v.push(c(
        "sops",
        if crate::providers::local::sops_available() {
            Some(true)
        } else {
            None
        },
        if crate::providers::local::sops_available() {
            "available".into()
        } else {
            "not installed (optional; SOPS values unreadable)".into()
        },
    ));
    let markers = crate::runtime::agent_markers_present();
    v.push(c(
        "agent_environment",
        if markers.is_empty() { Some(true) } else { None },
        if markers.is_empty() {
            "no agent markers in this environment".into()
        } else {
            format!(
                "running inside an agent environment ({})",
                markers.join(", ")
            )
        },
    ));
    v
}
