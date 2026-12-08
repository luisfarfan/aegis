//! Approved run profiles (ADR 0012): the only authority for `aegis run` started by an agent.
//!
//! A project manifest (`aegis.yaml`) lives in a repository the agent can edit, so it is never
//! a source of authority for an agent. A human approves a profile once with
//! `aegis profile approve`; AEGIS then stores a **snapshot**: the verified project (the one
//! discovery found at that manifest path), the environment, the pinned command and the exact
//! `KEY → aegis://ref` mapping. An agent run uses that snapshot only — later edits to the
//! manifest change nothing until a human approves again — and every reference in it is
//! authorized individually (session scope ∩ policy, operation `runtime.inject`).

use crate::error::{Code, Error, Result};
use crate::fingerprint::sha256_hex;
use crate::manifest::{self, Resolution};
use crate::policy::Request;
use crate::registry::Registry;
use crate::registry::model::{Access, normalize_env};
use crate::session::{self, Session};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// One variable of an approved profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MappedEntry {
    pub key: String,
    /// Non-secret literal from the manifest (`value:` or a default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Exact reference, canonical form.
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApprovedProfile {
    pub id: String,
    pub project: String,
    pub profile: String,
    pub environment: String,
    pub manifest_path: String,
    pub mapping: Vec<MappedEntry>,
    pub command: Vec<String>,
    pub inherit_env: Option<Vec<String>>,
    pub sha256: String,
    pub approved_at: String,
    pub approved_by: String,
    pub revoked_at: Option<String>,
}

#[derive(Serialize)]
struct Hashed<'a> {
    project: &'a str,
    profile: &'a str,
    environment: &'a str,
    mapping: &'a [MappedEntry],
    command: &'a [String],
    inherit_env: &'a Option<Vec<String>>,
}

#[derive(Serialize, Deserialize)]
struct StoredCommand {
    argv: Vec<String>,
    #[serde(default)]
    inherit_env: Option<Vec<String>>,
}

/// The discovered project that owns this manifest file, if any.
fn verified_project(reg: &Registry, manifest_path: &Path) -> Result<String> {
    let canon = std::fs::canonicalize(manifest_path)
        .map_err(|e| crate::error::io_ctx(e, "cannot read manifest", manifest_path))?;
    reg.conn
        .query_row(
            "SELECT p.name FROM files f JOIN projects p ON p.id=f.project_id
             WHERE f.path=?1 AND f.deleted=0",
            [canon.to_string_lossy()],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| {
            Error::new(
                Code::NotFound,
                format!(
                    "{} is not a discovered project manifest",
                    manifest_path.display()
                ),
            )
            .with_hint("register its root and run `aegis scan` first: profiles are bound to discovered projects")
        })
}

/// Snapshot and store a profile. Human only (the CLI enforces it).
pub fn approve(
    reg: &Registry,
    manifest_path: &Path,
    profile_name: &str,
    environment: Option<&str>,
    approved_by: &str,
) -> Result<ApprovedProfile> {
    let p = snapshot(reg, manifest_path, profile_name, environment, approved_by)?;
    store(reg, &p)
}

/// Build the snapshot a human is asked to approve, without storing it.
pub fn snapshot(
    reg: &Registry,
    manifest_path: &Path,
    profile_name: &str,
    environment: Option<&str>,
    approved_by: &str,
) -> Result<ApprovedProfile> {
    let m = manifest::load(manifest_path)?;
    let prof = m.profiles.get(profile_name).ok_or_else(|| {
        Error::not_found(format!(
            "profile '{profile_name}' is not defined in {}",
            manifest_path.display()
        ))
    })?;
    if !prof.allow_agents {
        return Err(Error::invalid(format!(
            "profile '{profile_name}' does not set `allow_agents: true`"
        )));
    }
    let command = prof
        .command
        .clone()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            Error::invalid(format!(
                "profile '{profile_name}' must pin a `command` to be approved for agents"
            ))
        })?;
    let project = verified_project(reg, manifest_path)?;
    if project != m.project {
        return Err(Error::denied(format!(
            "the manifest says project '{}' but discovery identified '{project}' at this path",
            m.project
        )));
    }
    let env = environment
        .map(str::to_string)
        .or(prof.environment.clone())
        .ok_or_else(|| Error::invalid("give --env or set `environment:` in the profile"))?;
    let resolved = manifest::resolve(manifest_path, Some(&env))?;
    // only the keys this profile injects have to resolve cleanly
    let selected = |k: &str| {
        prof.keys
            .as_ref()
            .is_none_or(|ks| ks.iter().any(|x| x == k))
    };
    if let Some(e) = resolved
        .errors()
        .find(|e| e.key.as_deref().is_none_or(selected))
    {
        return Err(
            Error::invalid(format!("manifest has errors: {} ({})", e.message, e.code))
                .with_hint("run `aegis validate`"),
        );
    }
    let env = resolved.environment.clone();
    let mut mapping = vec![];
    for e in &resolved.entries {
        if let Some(k) = &prof.keys
            && !k.contains(&e.key)
        {
            continue;
        }
        if e.as_file {
            // Agent runs receive variables over the gateway socket; a file the agent-side
            // runner would have to create and remove is not part of the 2.0 protocol.
            return Err(Error::unsupported(format!(
                "{}: `as: file` entries are not available to agent profiles",
                e.key
            ))
            .with_hint("drop the key from the profile with `keys:`, or run it as a human"));
        }
        let entry = match &e.resolution {
            Resolution::Value { value } | Resolution::Default { value } => MappedEntry {
                key: e.key.clone(),
                value: Some(value.clone()),
                reference: None,
                value_type: e.value_type.clone(),
            },
            Resolution::Ref {
                access: Access::Brokered,
                ..
            }
            | Resolution::Missing => continue,
            Resolution::Ref { reference, .. } => {
                let r = manifest::parse_ref(reference)?;
                if r.environment != env && r.environment != "any" {
                    return Err(Error::denied(format!(
                        "{} maps to {reference}, which belongs to environment '{}' (profile environment: '{env}')",
                        e.key, r.environment
                    )));
                }
                MappedEntry {
                    key: e.key.clone(),
                    value: None,
                    reference: Some(r.to_uri()),
                    value_type: e.value_type.clone(),
                }
            }
        };
        mapping.push(entry);
    }
    crate::grants::check_refs(
        reg,
        &project,
        mapping.iter().filter_map(|e| e.reference.as_deref()),
    )?;
    let sha256 = sha256_hex(&serde_json::to_vec(&Hashed {
        project: &project,
        profile: profile_name,
        environment: &env,
        mapping: &mapping,
        command: &command,
        inherit_env: &prof.inherit_env,
    })?);
    let canon = std::fs::canonicalize(manifest_path)?
        .to_string_lossy()
        .into_owned();
    Ok(ApprovedProfile {
        id: format!("prf_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        project,
        profile: profile_name.to_string(),
        environment: env,
        manifest_path: canon,
        mapping,
        command,
        inherit_env: prof.inherit_env.clone(),
        sha256,
        approved_at: crate::paths::now_rfc3339(),
        approved_by: approved_by.to_string(),
        revoked_at: None,
    })
}

/// Store an approved snapshot (replacing an earlier approval of the same profile).
pub fn store(reg: &Registry, p: &ApprovedProfile) -> Result<ApprovedProfile> {
    reg.conn.execute(
        "INSERT INTO run_profiles(id, project, profile, environment, manifest_path, mapping, command, sha256, approved_at, approved_by)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
         ON CONFLICT(project, profile, environment) DO UPDATE SET id=excluded.id, manifest_path=excluded.manifest_path,
           mapping=excluded.mapping, command=excluded.command, sha256=excluded.sha256, approved_at=excluded.approved_at,
           approved_by=excluded.approved_by, revoked_at=NULL",
        params![
            p.id,
            p.project,
            p.profile,
            p.environment,
            p.manifest_path,
            serde_json::to_string(&p.mapping)?,
            serde_json::to_string(&StoredCommand { argv: p.command.clone(), inherit_env: p.inherit_env.clone() })?,
            p.sha256,
            p.approved_at,
            p.approved_by
        ],
    )?;
    get(reg, &p.project, &p.profile, &p.environment)?
        .ok_or_else(|| Error::internal("profile not stored"))
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<ApprovedProfile> {
    let mapping: String = r.get(5)?;
    let command: String = r.get(6)?;
    let c: StoredCommand = serde_json::from_str(&command).unwrap_or(StoredCommand {
        argv: vec![],
        inherit_env: None,
    });
    Ok(ApprovedProfile {
        id: r.get(0)?,
        project: r.get(1)?,
        profile: r.get(2)?,
        environment: r.get(3)?,
        manifest_path: r.get(4)?,
        mapping: serde_json::from_str(&mapping).unwrap_or_default(),
        command: c.argv,
        inherit_env: c.inherit_env,
        sha256: r.get(7)?,
        approved_at: r.get(8)?,
        approved_by: r.get(9)?,
        revoked_at: r.get(10)?,
    })
}

const COLS: &str = "id, project, profile, environment, manifest_path, mapping, command, sha256, approved_at, approved_by, revoked_at";

pub fn get(
    reg: &Registry,
    project: &str,
    profile: &str,
    environment: &str,
) -> Result<Option<ApprovedProfile>> {
    Ok(reg
        .conn
        .query_row(
            &format!(
                "SELECT {COLS} FROM run_profiles WHERE project=?1 AND profile=?2 AND environment=?3"
            ),
            params![project, profile, normalize_env(environment)],
            row,
        )
        .optional()?)
}

pub fn list(reg: &Registry) -> Result<Vec<ApprovedProfile>> {
    let mut st = reg.conn.prepare(&format!(
        "SELECT {COLS} FROM run_profiles ORDER BY project, profile, environment"
    ))?;
    let v = st.query_map([], row)?.collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

pub fn revoke(reg: &Registry, id: &str) -> Result<bool> {
    Ok(reg.conn.execute(
        "UPDATE run_profiles SET revoked_at=?1 WHERE id=?2 AND revoked_at IS NULL",
        params![crate::paths::now_rfc3339(), id],
    )? > 0)
}

/// Authorize an agent run: the approved snapshot must exist and be active, the argv must be
/// its pinned command, and the session must be allowed `runtime.inject` for the project and
/// environment **and for every reference** in the snapshot.
pub fn authorize_agent_run(
    reg: &Registry,
    s: &Session,
    project: &str,
    profile: &str,
    environment: &str,
    argv: &[String],
) -> Result<ApprovedProfile> {
    let env = normalize_env(environment);
    let p = get(reg, project, profile, &env)?
        .filter(|p| p.revoked_at.is_none())
        .ok_or_else(|| {
            Error::denied(format!(
                "profile '{profile}' of project '{project}' ({env}) is not approved for agents"
            ))
            .with_hint("a human must run `aegis profile approve`")
        })?;
    if !argv.is_empty() && argv != p.command.as_slice() {
        return Err(Error::denied(
            "this profile only allows its pinned command (approved snapshot)",
        ));
    }
    // A share withdrawn after approval withdraws the snapshot's foreign refs too.
    crate::grants::check_refs(
        reg,
        &p.project,
        p.mapping.iter().filter_map(|e| e.reference.as_deref()),
    )?;
    let base = Request {
        operation: "runtime.inject".into(),
        project: Some(p.project.clone()),
        environment: Some(p.environment.clone()),
        ..Default::default()
    };
    // With references, each one is checked with the project and environment (so scope and
    // project/environment rules apply to every check). Without any, check the run itself.
    if !p.mapping.iter().any(|e| e.reference.is_some()) {
        let d = session::authorize(reg, s, base.clone())?;
        if !d.allowed {
            return Err(Error::denied(d.reason));
        }
    }
    for e in &p.mapping {
        if let Some(r) = &e.reference {
            let d = session::authorize(
                reg,
                s,
                Request {
                    secret: Some(r.clone()),
                    ..base.clone()
                },
            )?;
            if !d.allowed {
                return Err(Error::denied(format!("{} ({r}): {}", e.key, d.reason)));
            }
        }
    }
    Ok(p)
}
