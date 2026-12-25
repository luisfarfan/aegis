//! Human operations shared by the CLI and AEGIS Studio.
//!
//! Each function performs one change through the module that owns it and records one
//! audit event naming the front end (`via`). Operations that widen access (approvals,
//! imports, links, shares, policies, provider configuration, backups) refuse to run when
//! an agent environment is detected (`require_human`). Front ends add presentation and
//! confirmation only, so the CLI and Studio cannot drift apart.

use crate::audit::{self, Actor};
use crate::backup::{self, BackupCheck, BackupManifest};
use crate::discovery::{self, Root, ScanProgress};
use crate::error::{Error, Result};
use crate::ops::{self, BindResult, ScanOutcome};
use crate::paths::AegisHome;
use crate::profiles::{self, ApprovedProfile};
use crate::providers::{self, ProviderConfig};
use crate::registry::Registry;
use crate::registry::model::Access;
use crate::secrets::{self, ImportItem};
use crate::session::{self, AccessRequest, Session};
use crate::vault::{KeyBackend, Vault};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The front end that performed a human operation (recorded in the audit log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Cli,
    Studio,
    /// The custodian's owner plane (ADR 0019): Studio or `aegis owner` in separate-user mode,
    /// after a presence signature.
    OwnerPlane,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Cli => "cli",
            Via::Studio => "studio",
            Via::OwnerPlane => "owner-plane",
        }
    }
}

fn record(reg: &Registry, via: Via, action: &str, target: Option<&str>, mut details: Value) {
    if let Some(m) = details.as_object_mut() {
        m.insert("via".into(), via.as_str().into());
    }
    let _ = audit::record(reg, &Actor::human(), action, target, "ok", details);
}

/// Refuse an operation that widens access when an agent environment is detected. This is
/// a speed bump for agents running as the same OS user (THREAT_MODEL A1), not a boundary.
pub fn require_human(what: &str) -> Result<()> {
    // The message does not list the variables found: it is not a checklist of what to unset.
    if !crate::runtime::agent_markers_present().is_empty() {
        return Err(Error::denied(format!(
            "`{what}` must be done by a human: an agent environment was detected"
        ))
        .with_hint(
            "run it yourself; agents ask for access with `aegis access request` / the MCP tools",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- setup and discovery

#[derive(Debug, Serialize)]
pub struct InitOutcome {
    pub home: String,
    pub backend: &'static str,
    pub isolation: String,
}

/// Create the vault, identity and registry. `backend` None: the keychain when available.
pub fn init(
    home: &AegisHome,
    backend: Option<KeyBackend>,
    force_file: bool,
    via: Via,
) -> Result<InitOutcome> {
    if home.is_initialized() {
        return Err(Error::conflict(format!(
            "AEGIS is already initialized at {}",
            home.root().display()
        )));
    }
    let backend = match backend {
        Some(b) => b,
        None if !force_file && crate::vault::keychain_available() => KeyBackend::Keychain,
        None => KeyBackend::File,
    };
    Vault::init(home, backend)?;
    let reg = Registry::open(home)?;
    record(
        &reg,
        via,
        "init",
        None,
        json!({"backend": backend.as_str()}),
    );
    Ok(InitOutcome {
        home: home.root().display().to_string(),
        backend: backend.as_str(),
        isolation: format!("{:?}", Vault::unlock(home)?.isolation()).to_lowercase(),
    })
}

pub fn add_root(
    reg: &Registry,
    path: &Path,
    excludes: &[String],
    force: bool,
    via: Via,
) -> Result<Root> {
    let r = discovery::add_root(reg, path, excludes, force)?;
    record(
        reg,
        via,
        "roots.add",
        Some(&r.path),
        json!({"excludes": r.excludes}),
    );
    Ok(r)
}

pub fn remove_root(reg: &Registry, path: &Path, via: Via) -> Result<()> {
    if !discovery::remove_root(reg, path)? {
        return Err(Error::not_found("root not registered"));
    }
    record(
        reg,
        via,
        "roots.remove",
        Some(&path.display().to_string()),
        json!({}),
    );
    Ok(())
}

pub fn scan(
    home: &AegisHome,
    reg: &mut Registry,
    gitleaks: bool,
    only_root: Option<PathBuf>,
    progress: Option<&ScanProgress>,
    via: Via,
) -> Result<ScanOutcome> {
    let out = ops::scan(home, reg, gitleaks, only_root, progress)?;
    record(
        reg,
        via,
        "inventory.scan",
        None,
        json!({"files": out.report.files_seen, "new": out.report.new, "updated": out.report.updated}),
    );
    Ok(out)
}

/// Mark a finding as reviewed. A decision holds until the file changes: a rescan of a
/// modified file reopens its findings.
pub fn triage_finding(reg: &Registry, id: i64, status: &str, via: Via) -> Result<ops::Finding> {
    require_human("aegis findings triage")?;
    let f = ops::triage_finding(reg, id, status)?;
    record(
        reg,
        via,
        "finding.triage",
        Some(&id.to_string()),
        json!({"status": f.status, "kind": f.kind}),
    );
    Ok(f)
}

// ---------------------------------------------------------------- secrets and refs

/// Mapping of dotenv keys to refs: explicit `map` entries first, then (with a namespace
/// and environment) every other key as `aegis://<ns>/<env>/<key-lowercase-with-dashes>`.
/// `keys` limits the namespace mapping to those keys. Values are never part of the plan.
pub fn import_mapping(
    file: &Path,
    map: Vec<(String, String)>,
    namespace: Option<&str>,
    env: Option<&str>,
    keys: &[String],
) -> Result<Vec<(String, String)>> {
    let mut mapping = map;
    if let Some(ns) = namespace {
        let env = env.ok_or_else(|| Error::invalid("a namespace mapping needs an environment"))?;
        let mut f = crate::paths::open_nofollow(file)
            .map_err(|e| crate::error::io_ctx(e, "cannot open", file))?;
        let mut content = zeroize::Zeroizing::new(String::new());
        std::io::Read::read_to_string(&mut f, &mut content)
            .map_err(|e| crate::error::io_ctx(e, "cannot read", file))?;
        let parsed = discovery::dotenv::parse(&content);
        for item in parsed.entries.iter() {
            if !keys.is_empty() && !keys.contains(&item.key) {
                continue;
            }
            if mapping.iter().any(|(k, _)| k == &item.key) {
                continue;
            }
            let path = item.key.to_ascii_lowercase().replace('_', "-");
            mapping.push((item.key.clone(), format!("aegis://{ns}/{env}/{path}")));
        }
    }
    if mapping.is_empty() {
        return Err(Error::invalid(
            "nothing to import: map KEY=aegis://ns/env/path or give a namespace and environment",
        ));
    }
    Ok(mapping)
}

/// Import dotenv values into the vault (the file is never modified). A dry run checks the
/// plan and reports what would be imported without writing anything.
pub fn import_dotenv(
    reg: &Registry,
    vault: &Vault,
    file: &Path,
    mapping: &[(String, String)],
    dry_run: bool,
    via: Via,
) -> Result<Vec<ImportItem>> {
    if !dry_run {
        require_human("aegis import")?;
    }
    let items = secrets::import_dotenv(reg, vault, file, mapping, dry_run)?;
    if !dry_run {
        reg.rebuild_search_index()?;
        record(
            reg,
            via,
            "secret.import",
            Some(&file.display().to_string()),
            json!({"count": items.len()}),
        );
    }
    Ok(items)
}

/// Write a ref entry into a project's `aegis.yaml`. The ref must exist.
#[allow(clippy::too_many_arguments)]
pub fn bind(
    reg: &Registry,
    dir: &Path,
    key: &str,
    reference: &str,
    access: Access,
    env: Option<&str>,
    service: Option<&str>,
    via: Via,
) -> Result<BindResult> {
    let r = crate::manifest::normalize_ref(reference)?;
    if !secrets::exists(reg, &r)? {
        return Err(Error::not_found(format!("unknown secret reference {r}"))
            .with_hint("import it first (`aegis import dotenv` or `aegis secret put`)"));
    }
    let pid = ops::project_for_path(reg, dir)?;
    let name = match pid {
        Some(id) => ops::projects(reg)?
            .into_iter()
            .find(|p| p.id == id)
            .map(|p| p.name)
            .unwrap_or_default(),
        None => dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "project".into()),
    };
    let out = ops::bind(dir, &name, key, &r, access, env, service)?;
    let _ = ops::sync_manifests(reg);
    record(reg, via, "manifest.bind", Some(&r), json!({"key": key}));
    Ok(out)
}

pub fn link(
    reg: &Registry,
    reference: &str,
    provider: &str,
    external_id: &str,
    via: Via,
) -> Result<crate::registry::model::SecretView> {
    require_human("aegis secret link")?;
    let view = providers::link(reg, reference, provider, external_id)?;
    reg.rebuild_search_index()?;
    record(
        reg,
        via,
        "secret.link",
        Some(&view.reference),
        json!({"provider": provider, "lease": external_id.starts_with(providers::LEASE_PREFIX)}),
    );
    Ok(view)
}

pub fn share(reg: &Registry, namespace: &str, project: &str, via: Via) -> Result<()> {
    require_human("aegis secret share")?;
    crate::grants::share(reg, namespace, project, &Actor::human().name)?;
    record(
        reg,
        via,
        "secret.share",
        Some(namespace),
        json!({"project": project}),
    );
    Ok(())
}

/// Withdrawing a share only reduces access.
pub fn unshare(reg: &Registry, namespace: &str, project: &str, via: Via) -> Result<()> {
    if !crate::grants::unshare(reg, namespace, project)? {
        return Err(Error::not_found("no such share"));
    }
    record(
        reg,
        via,
        "secret.unshare",
        Some(namespace),
        json!({"project": project}),
    );
    Ok(())
}

// ---------------------------------------------------------------- providers

pub fn add_provider(reg: &Registry, name: &str, cfg: &ProviderConfig, via: Via) -> Result<()> {
    require_human("aegis providers add")?;
    providers::add(reg, name, cfg)?;
    record(
        reg,
        via,
        "provider.add",
        Some(name),
        json!({"kind": cfg.kind()}),
    );
    Ok(())
}

pub fn remove_provider(reg: &Registry, name: &str, via: Via) -> Result<()> {
    require_human("aegis providers remove")?;
    if !providers::remove(reg, name)? {
        return Err(Error::not_found("provider not found"));
    }
    record(reg, via, "provider.remove", Some(name), json!({}));
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct SyncResult {
    pub provider: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// List remote metadata (never values) for one provider or all of them.
#[cfg(feature = "remote")]
pub fn sync_providers(reg: &Registry, name: Option<&str>, via: Via) -> Result<Vec<SyncResult>> {
    let names: Vec<String> = match name {
        Some(n) => vec![n.to_string()],
        None => providers::list(reg)?
            .into_iter()
            .filter(|p| p.kind != "aegis-vault")
            .map(|p| p.name)
            .collect(),
    };
    let mut out = vec![];
    for n in names {
        match providers::sync(reg, &n) {
            Ok(c) => out.push(SyncResult {
                provider: n,
                ok: true,
                items: Some(c),
                error: None,
            }),
            Err(e) => out.push(SyncResult {
                provider: n,
                ok: false,
                items: None,
                error: Some(e.message),
            }),
        }
    }
    reg.rebuild_search_index()?;
    record(
        reg,
        via,
        "provider.sync",
        None,
        json!({"providers": out.len()}),
    );
    Ok(out)
}

#[cfg(not(feature = "remote"))]
pub fn sync_providers(_: &Registry, _: Option<&str>, _: Via) -> Result<Vec<SyncResult>> {
    Err(without_providers())
}

#[cfg(not(feature = "remote"))]
fn without_providers() -> Error {
    Error::unsupported("this build of AEGIS has no provider adapters (feature `remote`)")
}

/// Connectivity and credentials check. A failure is recorded on the provider.
#[cfg(feature = "remote")]
pub fn check_provider(reg: &Registry, name: &str) -> Result<usize> {
    let cfg = providers::get(reg, name)?;
    match providers::block_on(providers::check(&cfg))? {
        Ok(n) => Ok(n),
        Err(e) => {
            let _ = providers::mark_error(reg, name, &e);
            Err(e)
        }
    }
}

#[cfg(not(feature = "remote"))]
pub fn check_provider(_: &Registry, _: &str) -> Result<usize> {
    Err(without_providers())
}

// ---------------------------------------------------------------- agents

/// One line describing exactly what an approval grants.
pub fn describe_request(r: &AccessRequest) -> String {
    let what = match (&r.service_operation, &r.method) {
        (Some(o), Some(m)) => format!("{} {}.{} ({m})", r.operation, r.target, o),
        _ => format!("{} on {} {}", r.operation, r.target_kind, r.target),
    };
    format!(
        "{what} for {} in {} ({})",
        r.principal,
        r.environment.as_deref().unwrap_or("any environment"),
        r.reason.as_deref().unwrap_or("no reason")
    )
}

/// Issue or renew the session of each agent client. The result carries the tokens, for the
/// caller to write to the clients' private token files; they are audited by session id only.
pub fn issue_clients(
    reg: &Registry,
    clients: &[String],
    ttl_secs: i64,
    via: Via,
) -> Result<Vec<(session::IssuedSession, bool)>> {
    require_human("aegis client")?;
    if clients.is_empty() || clients.len() > 32 {
        return Err(Error::invalid("give between 1 and 32 clients"));
    }
    // All of them or none: a token is lost for good if a later client fails.
    let out = reg.atomic(|| {
        clients
            .iter()
            .map(|name| session::issue_client(reg, name, ttl_secs, &Actor::human().name))
            .collect::<Result<Vec<_>>>()
    })?;
    for (issued, renewed) in &out {
        let s = &issued.session;
        record(
            reg,
            via,
            if *renewed {
                "session.renew"
            } else {
                "session.create"
            },
            Some(&s.id),
            json!({"principal": s.principal, "kind": "agent", "expires_at": s.expires_at}),
        );
    }
    Ok(out)
}

/// Let agents run commands with `project`'s values in a development environment, and share
/// with it the other namespaces its manifest uses (ADR 0024, ADR 0016).
pub fn allow_project(
    reg: &Registry,
    project: &str,
    environment: &str,
    namespaces: &[String],
    via: Via,
) -> Result<()> {
    require_human("allow a project's agents")?;
    if project == crate::grants::ALL_PROJECTS && !namespaces.is_empty() {
        return Err(Error::invalid(
            "every project already reaches every development namespace: there is nothing to share",
        ));
    }
    reg.atomic(|| {
        crate::grants::allow_project(reg, project, environment, &Actor::human().name)?;
        for ns in namespaces.iter().filter(|n| *n != project) {
            crate::grants::share(reg, ns, project, &Actor::human().name)?;
        }
        Ok(())
    })?;
    record(
        reg,
        via,
        "project.allow",
        Some(project),
        json!({"environment": crate::registry::model::normalize_env(environment), "shared": namespaces}),
    );
    Ok(())
}

/// Withdrawing only reduces access.
pub fn disallow_project(
    reg: &Registry,
    project: &str,
    environment: Option<&str>,
    via: Via,
) -> Result<usize> {
    let n = crate::grants::disallow_project(reg, project, environment)?;
    if n == 0 {
        return Err(Error::not_found(format!(
            "{} allowed for agents",
            match project {
                crate::grants::ALL_PROJECTS => "no project is".to_string(),
                p => format!("project '{p}' is not"),
            }
        )));
    }
    record(
        reg,
        via,
        "project.disallow",
        Some(project),
        json!({"environment": environment}),
    );
    Ok(n)
}

pub fn approve_request(reg: &Registry, id: &str, ttl_secs: i64, via: Via) -> Result<AccessRequest> {
    require_human("aegis access approve")?;
    let r = session::decide_for(reg, id, true, &Actor::human().name, ttl_secs)?;
    record(
        reg,
        via,
        "access.approve",
        Some(id),
        json!({"target": r.target, "operation": r.operation, "service_operation": r.service_operation, "ttl_secs": ttl_secs}),
    );
    Ok(r)
}

/// Denying only reduces access.
pub fn deny_request(reg: &Registry, id: &str, via: Via) -> Result<AccessRequest> {
    let r = session::decide(reg, id, false, &Actor::human().name)?;
    record(reg, via, "access.deny", Some(id), json!({}));
    Ok(r)
}

/// Revoking only reduces access.
pub fn revoke_session(reg: &Registry, id: &str, via: Via) -> Result<Session> {
    let s = session::revoke(reg, id)?;
    record(reg, via, "session.revoke", Some(id), json!({}));
    Ok(s)
}

/// Store a profile snapshot built by `profiles::snapshot` (shown to the human first).
pub fn approve_profile(reg: &Registry, p: &ApprovedProfile, via: Via) -> Result<ApprovedProfile> {
    require_human("aegis profile approve")?;
    let p = profiles::store(reg, p)?;
    record(
        reg,
        via,
        "profile.approve",
        Some(&p.project),
        json!({"profile": p.profile, "environment": p.environment, "snapshot": p.sha256, "refs": p.mapping.iter().filter_map(|m| m.reference.clone()).collect::<Vec<_>>()}),
    );
    Ok(p)
}

/// Revoking only reduces access.
pub fn revoke_profile(reg: &Registry, id: &str, via: Via) -> Result<()> {
    if !profiles::revoke(reg, id)? {
        return Err(Error::not_found(format!("no active profile {id}")));
    }
    record(reg, via, "profile.revoke", Some(id), json!({}));
    Ok(())
}

pub fn apply_policy(
    reg: &Registry,
    content: &str,
    via: Via,
) -> Result<crate::policy::AppliedPolicy> {
    require_human("aegis policy apply")?;
    let a = crate::policy::apply(reg, content, &Actor::human().name)?;
    record(
        reg,
        via,
        "policy.apply",
        Some(&a.sha256),
        json!({"rules": a.rules}),
    );
    Ok(a)
}

pub fn revoke_leases(reg: &Registry, via: Via) -> Result<(usize, usize)> {
    require_human("aegis providers leases --revoke")?;
    let _ = via;
    #[cfg(feature = "remote")]
    return providers::leases::revoke_outstanding(reg, &Actor::human());
    #[cfg(not(feature = "remote"))]
    {
        let _ = reg;
        Err(without_providers())
    }
}

// ---------------------------------------------------------------- backup

pub fn backup(
    home: &AegisHome,
    reg: &Registry,
    v: &Vault,
    out: &Path,
    extra_recipients: &[String],
    via: Via,
) -> Result<BackupManifest> {
    require_human("aegis backup")?;
    let m = backup::create(home, reg, v, out, extra_recipients)?;
    record(
        reg,
        via,
        "backup.create",
        Some(&out.display().to_string()),
        json!({"secrets": m.secrets, "versions": m.secret_versions, "recipients": m.recipients.len()}),
    );
    Ok(m)
}

/// Read-only: nothing is restored or written.
pub fn verify_backup(reg: &Registry, v: &Vault, path: &Path, via: Via) -> Result<BackupCheck> {
    let c = backup::verify(v, path)?;
    record(
        reg,
        via,
        "backup.verify",
        Some(&path.display().to_string()),
        json!({"format": c.manifest.format, "vault_files": c.vault_files, "readable": c.readable_vault_files}),
    );
    Ok(c)
}

// ------------------------------------------------------------------ values (2.0)

/// Store a value (new ref or new version), audited `secret.write` without the value.
pub fn put_secret(
    reg: &Registry,
    v: &Vault,
    reference: &str,
    value: &crate::secret::SecretValue,
    ty: Option<crate::secret_type::SecretType>,
    description: Option<&str>,
    via: Via,
) -> Result<(crate::registry::model::SecretView, u32)> {
    require_human("store a secret value")?;
    let r = crate::manifest::normalize_ref(reference)?;
    let (view, version) = crate::secrets::put_typed(reg, v, &r, value, ty, "manual", None)?;
    if let Some(d) = description {
        crate::secrets::update_metadata(reg, &r, Some(d), None, None, None)?;
    }
    let fulfilled = session::fulfil_value_requests(reg, &r, &Actor::human().name)?;
    reg.rebuild_search_index()?;
    let _ = audit::record(
        reg,
        &Actor::human(),
        "secret.write",
        Some(&r),
        "ok",
        json!({"version": version, "type": view.secret_type, "requests": fulfilled, "via": via.as_str()}),
    );
    Ok((view, version))
}

pub fn rollback_secret(
    reg: &Registry,
    v: &Vault,
    reference: &str,
    to: u32,
    via: Via,
) -> Result<(crate::registry::model::SecretView, u32)> {
    require_human("roll back a secret")?;
    let r = crate::manifest::normalize_ref(reference)?;
    let out = crate::secrets::rollback(reg, v, &r, to)?;
    reg.rebuild_search_index()?;
    let _ = audit::record(
        reg,
        &Actor::human(),
        "secret.rollback",
        Some(&r),
        "ok",
        json!({"from_version": to, "version": out.1, "via": via.as_str()}),
    );
    Ok(out)
}

pub fn delete_secret(
    reg: &Registry,
    v: Option<&Vault>,
    reference: &str,
    force: bool,
    via: Via,
) -> Result<crate::secrets::Dependents> {
    require_human("delete a secret")?;
    let r = crate::manifest::normalize_ref(reference)?;
    let deps = crate::secrets::delete(reg, v, &r, force)?;
    reg.rebuild_search_index()?;
    let _ = audit::record(
        reg,
        &Actor::human(),
        "secret.delete",
        Some(&r),
        "ok",
        json!({"forced": force && !deps.is_empty(), "bindings": deps.bindings, "destinations": deps.destinations, "via": via.as_str()}),
    );
    Ok(deps)
}

/// Read a value for the owner (reveal or copy), audited `secret.reveal` / `secret.copy`.
pub fn read_secret_for_owner(
    reg: &Registry,
    v: &Vault,
    reference: &str,
    version: Option<u32>,
    purpose: crate::owner_api::ValuePurpose,
    via: Via,
) -> Result<crate::secret::SecretValue> {
    require_human("read a secret value")?;
    let r = crate::manifest::normalize_ref(reference)?;
    let value = crate::secrets::read_vault_version(reg, v, &r, version)?;
    let action = match purpose {
        crate::owner_api::ValuePurpose::Reveal => "secret.reveal",
        crate::owner_api::ValuePurpose::Copy => "secret.copy",
    };
    let _ = audit::record(
        reg,
        &Actor::human(),
        action,
        Some(&r),
        "ok",
        json!({"version": version, "via": via.as_str()}),
    );
    Ok(value)
}

/// The values of an approved run profile, for the owner to run its pinned command
/// (`aegis owner run`). Over the owner plane the human confirmed presence for this exact
/// profile; the values go to the owner's process, never to an agent session. Only an
/// approved, unrevoked snapshot runs: the owner reviews a profile once, when approving it.
pub fn run_profile_for_owner(
    reg: &Registry,
    v: &Vault,
    project: &str,
    profile: &str,
    environment: &str,
    via: Via,
) -> Result<Value> {
    require_human("run a profile with its values")?;
    let env = crate::registry::model::normalize_env(environment);
    let p = profiles::get(reg, project, profile, &env)?
        .filter(|p| p.revoked_at.is_none())
        .ok_or_else(|| {
            Error::denied(format!(
                "profile '{profile}' of project '{project}' ({env}) is not approved"
            ))
            .with_hint(
                "approve it first: `aegis admin profile approve <profile> --project <project>`",
            )
        })?;
    // A share withdrawn after approval withdraws the snapshot's foreign refs too.
    crate::grants::check_refs(
        reg,
        &p.project,
        p.mapping.iter().filter_map(|e| e.reference.as_deref()),
    )?;
    let plan = crate::runtime::plan_snapshot(&p, |r| match secrets::remote_target(reg, r)? {
        None => secrets::read_vault_value(reg, v, r),
        Some((provider, ext)) => read_remote(reg, &provider, &ext),
    })?;
    let _ = audit::record(
        reg,
        &Actor::human(),
        "runtime.inject",
        Some(&p.project),
        "ok",
        json!({"profile": p.profile, "environment": p.environment, "snapshot": p.sha256, "injected": plan.injected, "via": via.as_str()}),
    );
    let injected = plan.injected.clone();
    let mut vars = serde_json::Map::new();
    for (k, val) in plan.into_vars() {
        vars.insert(
            k,
            Value::String(val.expose_str().unwrap_or_default().to_string()),
        );
    }
    Ok(json!({
        "project": p.project,
        "profile": p.profile,
        "environment": p.environment,
        "snapshot": p.sha256,
        "command": p.command,
        "inherit_env": p.inherit_env,
        "injected": injected,
        "vars": vars,
        // The pinned command is relative to the project it was approved for.
        "directory": Path::new(&p.manifest_path).parent().map(|d| d.display().to_string()),
    }))
}

#[cfg(feature = "remote")]
fn read_remote(reg: &Registry, provider: &str, ext: &str) -> Result<crate::secret::SecretValue> {
    let cfg = providers::get(reg, provider)?;
    providers::block_on(providers::read(&cfg, ext))?
}

#[cfg(not(feature = "remote"))]
fn read_remote(_: &Registry, provider: &str, _: &str) -> Result<crate::secret::SecretValue> {
    Err(Error::unsupported(format!(
        "{provider}: this build has no remote providers"
    )))
}

// ---------------------------------------------------------------- destinations (ADR 0021)

pub fn add_destination(
    reg: &Registry,
    reference: &str,
    provider: &str,
    item: &str,
    via: Via,
) -> Result<crate::destinations::Destination> {
    require_human("add a destination")?;
    let d = crate::destinations::add(reg, reference, provider, item, "human")?;
    let _ = audit::record(
        reg,
        &Actor::human(),
        "destination.add",
        Some(&d.reference),
        "ok",
        json!({"provider": provider, "item": item, "via": via.as_str()}),
    );
    Ok(d)
}

pub fn remove_destination(
    reg: &Registry,
    provider: &str,
    item: &str,
    via: Via,
) -> Result<crate::destinations::Destination> {
    require_human("remove a destination")?;
    let d = crate::destinations::remove(reg, provider, item)?;
    let _ = audit::record(
        reg,
        &Actor::human(),
        "destination.remove",
        Some(&d.reference),
        "ok",
        json!({"provider": provider, "item": item, "via": via.as_str()}),
    );
    Ok(d)
}

/// Compare destinations with their sources. It reads values (to fingerprint them), so it
/// is human-only, but it changes nothing.
#[cfg(feature = "remote")]
pub fn sync_plan(
    reg: &Registry,
    v: &Vault,
    reference: Option<&str>,
    provider: Option<&str>,
) -> Result<Vec<crate::destinations::PlanItem>> {
    require_human("compare destinations with their sources")?;
    let fp = v.fingerprinter()?;
    crate::destinations::plan(
        reg,
        crate::destinations::source(reg, v).as_mut(),
        &fp,
        reference,
        provider,
    )
}

/// Push sources to their destinations; every item is audited (`destination.push`).
#[cfg(feature = "remote")]
pub fn sync_apply(
    reg: &Registry,
    v: &Vault,
    reference: Option<&str>,
    provider: Option<&str>,
    overwrite_conflicts: bool,
    via: Via,
) -> Result<Vec<crate::destinations::ApplyItem>> {
    require_human("push values to destinations")?;
    let fp = v.fingerprinter()?;
    let out = crate::destinations::apply(
        reg,
        crate::destinations::source(reg, v).as_mut(),
        &fp,
        reference,
        provider,
        overwrite_conflicts,
    )?;
    for o in &out {
        let _ = audit::record(
            reg,
            &Actor::human(),
            "destination.push",
            Some(&o.reference),
            if o.outcome == "error" { "error" } else { "ok" },
            json!({"provider": o.provider, "item": o.item, "before": o.before, "outcome": o.outcome,
                "overwrite_conflicts": overwrite_conflicts, "via": via.as_str()}),
        );
    }
    Ok(out)
}

#[cfg(not(feature = "remote"))]
pub fn sync_plan(
    _: &Registry,
    _: &Vault,
    _: Option<&str>,
    _: Option<&str>,
) -> Result<Vec<crate::destinations::PlanItem>> {
    Err(without_providers())
}

#[cfg(not(feature = "remote"))]
pub fn sync_apply(
    _: &Registry,
    _: &Vault,
    _: Option<&str>,
    _: Option<&str>,
    _: bool,
    _: Via,
) -> Result<Vec<crate::destinations::ApplyItem>> {
    Err(without_providers())
}
