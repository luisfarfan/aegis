//! The owner's typed operations (ADR 0017, ADR 0019): one request enum shared by Studio
//! (local mode) and the custodian's owner plane. Every variant maps to a function of this
//! crate; there is no business logic here, only argument mapping. Unknown commands and
//! unknown fields fail to deserialize before any code runs.
//!
//! Invariants:
//! * Only `SecretValue` and `ProfileRun` return values, and only `ClientIssue` returns
//!   session tokens, and only to the owner: locally (same user, no boundary) or over the
//!   owner plane after a presence signature bound to that request.
//! * Operations that widen access go through `crate::admin`, which refuses them in an
//!   agent environment and audits them with the caller's `via`.

use crate::admin::{self, Via};
use crate::discovery::ScanProgress;
use crate::paths::AegisHome;
use crate::providers::ProviderConfig;
use crate::registry::Registry;
use crate::registry::model::Access;
use crate::vault::{KeyBackend, Vault};
use crate::{audit, ops};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// Every request Studio can make. `deny_unknown_fields` + the tag make anything else a
/// deserialization error before any code runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum Req {
    // --- read
    Doctor {},
    Overview {},
    Roots {},
    Projects {},
    Project {
        project: String,
        environment: Option<String>,
    },
    Search {
        query: String,
        kind: Option<String>,
    },
    Secrets {
        provider: Option<String>,
    },
    Describe {
        target: String,
    },
    Graph {
        focus: Option<String>,
    },
    Impact {
        reference: String,
    },
    Providers {},
    Leases {},
    Sessions {},
    Requests {},
    Profiles {},
    Shares {},
    Findings {},
    Security {},
    Audit {
        action: Option<String>,
    },
    AuditVerify {},
    Policy {},
    ScanProgress {},
    Validate {
        project: String,
        environment: Option<String>,
    },
    ImportPreview {
        file: String,
        namespace: String,
        environment: String,
        keys: Option<Vec<String>>,
    },
    ProfilePreview {
        project: String,
        profile: String,
        environment: Option<String>,
    },
    BackupVerify {
        path: String,
    },
    // --- setup and discovery
    Init {
        backend: Option<String>,
    },
    RootAdd {
        path: String,
    },
    RootRemove {
        path: String,
    },
    Scan {},
    FindingTriage {
        id: i64,
        status: String,
    },
    // --- secrets and refs
    Import {
        file: String,
        namespace: String,
        environment: String,
        keys: Option<Vec<String>>,
    },
    Bind {
        project: String,
        worktree: Option<String>,
        key: String,
        reference: String,
        environment: Option<String>,
    },
    Link {
        reference: String,
        provider: String,
        external_id: String,
    },
    Share {
        namespace: String,
        project: String,
    },
    Unshare {
        namespace: String,
        project: String,
    },
    // --- providers
    ProviderAdd {
        name: String,
        config: ProviderConfig,
    },
    ProviderRemove {
        name: String,
    },
    ProviderCheck {
        name: String,
    },
    ProviderSync {
        name: Option<String>,
    },
    LeasesRevoke {},
    // --- agents
    RequestApprove {
        id: String,
        ttl_secs: i64,
    },
    RequestDeny {
        id: String,
    },
    SessionRevoke {
        id: String,
    },
    ProfileApprove {
        project: String,
        profile: String,
        environment: Option<String>,
        sha256: String,
    },
    ProfileRevoke {
        id: String,
    },
    /// Create or renew the sessions of agent clients; returns their tokens, which the
    /// owner's CLI writes to private files (`aegis client add|renew`).
    ClientIssue {
        clients: Vec<String>,
        ttl_secs: i64,
    },
    /// Let agents run commands with a project's development values (ADR 0024), sharing with
    /// it the other namespaces it uses.
    ProjectAllow {
        project: String,
        environment: String,
        #[serde(default)]
        namespaces: Vec<String>,
    },
    ProjectDisallow {
        project: String,
        environment: Option<String>,
    },
    ProjectGrants {},
    PolicyApply {
        path: String,
    },
    /// The policy text itself: over the owner plane the custodian cannot read files in the
    /// owner's home, so the client reads the file the human picked and sends its content.
    PolicyApplyContent {
        content: String,
    },
    // --- values (2.0)
    SecretHistory {
        reference: String,
    },
    /// Store a new version. `value_b64` is the value, base64-encoded (any bytes).
    SecretPut {
        reference: String,
        secret_type: Option<String>,
        value_b64: String,
        description: Option<String>,
    },
    /// Store several values with one confirmation (`aegis owner fill`). With `allow_all`,
    /// the same confirmation lets agents use every project's values in that environment
    /// (`aegis owner setup`).
    SecretFill {
        items: Vec<FillItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_all: Option<String>,
    },
    SecretRollback {
        reference: String,
        to: u32,
    },
    SecretDelete {
        reference: String,
        force: bool,
    },
    /// Return a value to the owner. `purpose` is `reveal` (shown) or `copy` (put on the
    /// clipboard by the client); it is recorded in the audit log.
    SecretValue {
        reference: String,
        version: Option<u32>,
        purpose: ValuePurpose,
    },
    /// Run an approved profile: return its values and pinned command to the owner's
    /// process (`aegis owner run`). The approved snapshot decides keys and command.
    ProfileRun {
        project: String,
        profile: String,
        environment: String,
    },
    // --- destinations and sync (ADR 0021)
    Destinations {
        reference: Option<String>,
        provider: Option<String>,
    },
    DestAdd {
        reference: String,
        provider: String,
        item: String,
    },
    DestRemove {
        provider: String,
        item: String,
    },
    /// Compare destinations with their sources (no value leaves the custodian).
    SyncPlan {
        reference: Option<String>,
        provider: Option<String>,
    },
    SyncApply {
        reference: Option<String>,
        provider: Option<String>,
        #[serde(default)]
        overwrite_conflicts: bool,
    },
    // --- backup
    BackupCreate {
        directory: String,
    },
}

/// How many values one `SecretFill` stores at most.
pub const MAX_FILL: usize = 1024;

/// One value of `SecretFill`, base64-encoded.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillItem {
    pub reference: String,
    pub value_b64: String,
}

impl FillItem {
    pub fn new(reference: &str, value: &crate::secret::SecretValue) -> Self {
        FillItem {
            reference: reference.into(),
            value_b64: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                value.expose(),
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValuePurpose {
    Reveal,
    Copy,
}

/// How much presence a request needs on the owner plane (ADR 0019).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    /// Any live owner session.
    Session,
    /// A fresh signature bound to this exact request.
    StepUp,
}

impl Req {
    /// Requests that return a value or widen access need a signature of their own.
    pub fn presence(&self) -> Presence {
        match self {
            Req::SecretValue { .. }
            | Req::ProfileRun { .. }
            | Req::SecretPut { .. }
            | Req::SecretFill { .. }
            | Req::ClientIssue { .. }
            | Req::ProjectAllow { .. }
            | Req::SecretRollback { .. }
            | Req::SecretDelete { .. }
            | Req::Import { .. }
            | Req::Link { .. }
            | Req::Share { .. }
            | Req::ProviderAdd { .. }
            | Req::RequestApprove { .. }
            | Req::ProfileApprove { .. }
            | Req::PolicyApply { .. }
            | Req::PolicyApplyContent { .. }
            | Req::BackupCreate { .. }
            | Req::DestAdd { .. }
            | Req::SyncApply { .. }
            | Req::Init { .. } => Presence::StepUp,
            _ => Presence::Session,
        }
    }

    /// What a step-up signature authorizes, in the custodian's words, for the prompt.
    pub fn summary(&self) -> String {
        match self {
            Req::SecretValue {
                reference,
                purpose: ValuePurpose::Reveal,
                ..
            } => format!("Show the value of {reference}"),
            Req::SecretValue {
                reference,
                purpose: ValuePurpose::Copy,
                ..
            } => format!("Copy the value of {reference}"),
            Req::ProfileRun {
                project,
                profile,
                environment,
            } => format!("Run {project}/{profile} ({environment}) with its values"),
            Req::SecretPut { reference, .. } => format!("Store a new value for {reference}"),
            Req::SecretFill { items, allow_all } => {
                let allow = match allow_all {
                    Some(env) => {
                        format!("Let agents use the {env} values of every project, and store")
                    }
                    None => "Store".into(),
                };
                format!(
                    "{allow} {} new value{}: {}",
                    items.len(),
                    if items.len() == 1 { "" } else { "s" },
                    some_of(items.iter().map(|i| i.reference.as_str()))
                )
            }
            Req::ClientIssue { clients, ttl_secs } => format!(
                "Renew the AEGIS session of {} for {}",
                some_of(clients.iter().map(String::as_str)),
                span(*ttl_secs)
            ),
            Req::ProjectAllow {
                project,
                environment,
                ..
            } if project == crate::grants::ALL_PROJECTS => {
                format!("Let agents use the {environment} values of every project")
            }
            Req::ProjectAllow {
                project,
                environment,
                namespaces,
            } => format!(
                "Let agents use the {environment} values of {project}{}",
                if namespaces.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", and share {} with it",
                        some_of(namespaces.iter().map(String::as_str))
                    )
                }
            ),
            Req::SecretRollback { reference, to } => format!("Restore version {to} of {reference}"),
            Req::SecretDelete { reference, .. } => format!("Delete {reference}"),
            Req::Import {
                file,
                namespace,
                environment,
                ..
            } => format!("Import {file} into {namespace}/{environment}"),
            Req::Link {
                reference,
                provider,
                external_id,
            } => format!("Link {reference} to {provider}:{external_id}"),
            Req::Share { namespace, project } => {
                format!("Share namespace {namespace} with {project}")
            }
            Req::ProviderAdd { name, .. } => format!("Add provider {name}"),
            Req::RequestApprove { id, ttl_secs } => {
                format!("Approve access request {id} for {}s", ttl_secs)
            }
            Req::ProfileApprove {
                project, profile, ..
            } => format!("Approve run profile {project}/{profile}"),
            Req::PolicyApply { path } => format!("Apply the policy file {path}"),
            Req::PolicyApplyContent { content } => format!(
                "Apply a new policy ({} lines, sha256 {})",
                content.lines().count(),
                &crate::fingerprint::sha256_hex(content.as_bytes())[..12]
            ),
            Req::BackupCreate { directory } => format!("Write a backup to {directory}"),
            Req::DestAdd {
                reference,
                provider,
                item,
            } => {
                format!("Deploy {reference} to {provider}:{item}")
            }
            Req::SyncApply {
                reference,
                provider,
                overwrite_conflicts,
            } => format!(
                "Push values to {}{}{}",
                provider
                    .as_deref()
                    .map(|p| format!("{p} destinations"))
                    .unwrap_or_else(|| "every destination".into()),
                reference
                    .as_deref()
                    .map(|r| format!(" of {r}"))
                    .unwrap_or_default(),
                if *overwrite_conflicts {
                    ", replacing values changed upstream"
                } else {
                    ""
                }
            ),
            Req::Init { .. } => "Initialize AEGIS".into(),
            other => format!(
                "{} (owner session)",
                serde_json::to_value(other)
                    .ok()
                    .and_then(|v| v["cmd"].as_str().map(str::to_string))
                    .unwrap_or_default()
            ),
        }
    }
}

/// The first few of a list, for a confirmation prompt that must stay readable. The
/// signature covers the whole request, not this text.
fn some_of<'a>(it: impl Iterator<Item = &'a str>) -> String {
    let all: Vec<&str> = it.collect();
    match all.len() {
        0..=4 => all.join(", "),
        n => format!("{} and {} more", all[..3].join(", "), n - 3),
    }
}

fn span(secs: i64) -> String {
    match secs {
        s if s >= 86400 && s % 86400 == 0 => format!("{} days", s / 86400),
        s if s >= 3600 && s % 3600 == 0 => format!("{} hours", s / 3600),
        s => format!("{} minutes", s / 60),
    }
}

fn decode_value(value_b64: &str) -> Result<crate::secret::SecretValue, String> {
    let bytes = zeroize::Zeroizing::new(
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            value_b64.as_bytes(),
        )
        .map_err(|_| "the value is not valid base64".to_string())?,
    );
    Ok(crate::secret::SecretValue::new(bytes.to_vec()))
}

fn scan_progress() -> &'static ScanProgress {
    static P: OnceLock<ScanProgress> = OnceLock::new();
    P.get_or_init(ScanProgress::default)
}
static SCANNING: AtomicBool = AtomicBool::new(false);

type R = Result<Value, String>;

fn to<T: serde::Serialize>(v: crate::Result<T>) -> R {
    let v = v.map_err(|e| match &e.hint {
        Some(h) => format!("{} ({h})", e.message),
        None => e.message,
    })?;
    serde_json::to_value(v).map_err(|_| "serialization error".to_string())
}

fn project_id(reg: &Registry, sel: &str) -> Result<i64, String> {
    ops::find_project(reg, sel).map_err(|e| e.message)
}

fn env_opt(e: &Option<String>) -> Option<&str> {
    e.as_deref().filter(|s| !s.is_empty())
}

fn abs(path: &str) -> Result<PathBuf, String> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("give an absolute path".into());
    }
    Ok(p.to_path_buf())
}

/// Read up to 1 MiB of a policy file chosen by the human.
fn read_small(p: &Path) -> Result<String, String> {
    let m = std::fs::metadata(p).map_err(|_| format!("cannot read {}", p.display()))?;
    if !m.is_file() || m.len() > 1024 * 1024 {
        return Err(format!("{} is not a regular file under 1 MiB", p.display()));
    }
    std::fs::read_to_string(p).map_err(|_| format!("cannot read {}", p.display()))
}

pub fn dispatch(home: &AegisHome, req: Req, via: Via) -> R {
    if let Req::Doctor {} = req {
        return to(Ok(ops::doctor(home)));
    }
    if !home.is_initialized() {
        return match req {
            Req::Init { backend } => {
                let b = match backend.as_deref() {
                    None | Some("") => None,
                    Some(s) => {
                        Some(KeyBackend::parse(s).ok_or("backend must be file or keychain")?)
                    }
                };
                to(admin::init(home, b, false, via))
            }
            Req::Overview {} => Ok(json!({"initialized": false})),
            _ => Err("AEGIS is not initialized yet".into()),
        };
    }
    if matches!(req, Req::Init { .. }) {
        return Err(format!(
            "AEGIS is already initialized at {}",
            home.root().display()
        ));
    }
    let mut reg = Registry::open(home).map_err(|e| e.message)?;
    let r = &reg;
    match req {
        Req::Doctor {} | Req::Init { .. } => unreachable!(),
        Req::Overview {} => {
            let mut v = to(ops::overview(r))?;
            v["initialized"] = json!(true);
            Ok(v)
        }
        Req::Roots {} => to(crate::discovery::list_roots(r)),
        Req::Projects {} => to(ops::projects(r)),
        Req::Project { project, environment } => {
            let id = project_id(r, &project)?;
            to(ops::project_detail(r, id, env_opt(&environment)))
        }
        Req::Search { query, kind } => {
            let q = crate::registry::search::SearchQuery {
                text: query,
                kind: kind.filter(|k| !k.is_empty()),
                limit: Some(100),
                ..Default::default()
            };
            to(r.search(&q))
        }
        Req::Secrets { provider } => to(crate::secrets::list(
            r,
            &crate::secrets::SecretFilter { provider, limit: Some(2000), ..Default::default() },
        )),
        Req::Describe { target } => {
            if target.contains("://") {
                let t = if target.starts_with("aegis://") {
                    crate::manifest::normalize_ref(&target).map_err(|e| e.message)?
                } else {
                    target
                };
                to(crate::secrets::describe(r, &t))
            } else {
                to(ops::describe_variable(r, &target, None))
            }
        }
        Req::Graph { focus } => to(crate::graph::export(r, focus.as_deref(), 800)),
        Req::Impact { reference } => to(crate::graph::impact(
            r,
            &crate::manifest::normalize_ref(&reference).map_err(|e| e.message)?,
        )),
        Req::Providers {} => to(crate::providers::list(r)),
        #[cfg(feature = "remote")]
        Req::Leases {} => to(crate::providers::leases::list(r, false)),
        #[cfg(not(feature = "remote"))]
        Req::Leases {} => Ok(json!([])),
        Req::Sessions {} => to(crate::session::list(r, true)),
        Req::Requests {} => to(crate::session::list_requests(r, None, None)),
        Req::Profiles {} => to(crate::profiles::list(r)),
        Req::Shares {} => to(crate::grants::list(r)),
        Req::Findings {} => to(ops::findings(r, None, 2000)),
        Req::Security {} => to(ops::security_report(r)),
        Req::Audit { action } => to(audit::query(
            r,
            &audit::AuditQuery { action: action.filter(|a| !a.is_empty()), limit: Some(300), ..Default::default() },
        )),
        Req::AuditVerify {} => to(audit::verify_chain(r)),
        Req::Policy {} => {
            let info = crate::policy::active_info(r).map_err(|e| e.message)?;
            let p = crate::policy::active(r).map_err(|e| e.message)?;
            Ok(json!({"applied": info, "policy": p}))
        }
        Req::ScanProgress {} => Ok(json!({
            "running": SCANNING.load(Ordering::SeqCst),
            "progress": scan_progress().view(),
        })),
        Req::Validate { project, environment } => {
            let id = project_id(r, &project)?;
            let path = ops::project_manifest(r, id).map_err(|e| e.message)?;
            to(ops::validate(r, &path, env_opt(&environment)))
        }
        Req::ImportPreview { file, namespace, environment, keys } => {
            let path = ops::indexed_dotenv(r, &file).map_err(|e| e.message)?;
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            let plan = admin::import_mapping(&path, vec![], Some(&namespace), Some(&environment), &keys.unwrap_or_default())
                .map_err(|e| e.message)?;
            to(admin::import_dotenv(r, &v, &path, &plan, true, via))
        }
        Req::ProfilePreview { project, profile, environment } => {
            let id = project_id(r, &project)?;
            let path = ops::project_manifest(r, id).map_err(|e| e.message)?;
            to(crate::profiles::snapshot(r, &path, &profile, env_opt(&environment), &audit::Actor::human().name))
        }
        Req::BackupVerify { path } => {
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            to(admin::verify_backup(r, &v, &abs(&path)?, via))
        }
        Req::RootAdd { path } => to(admin::add_root(r, &abs(&path)?, &[], false, via)),
        Req::RootRemove { path } => to(admin::remove_root(r, Path::new(&path), via).map(|_| json!({"removed": path}))),
        Req::Scan {} => {
            if SCANNING.swap(true, Ordering::SeqCst) {
                return Err("a scan is already running".into());
            }
            let p = scan_progress();
            p.reset();
            let out = admin::scan(home, &mut reg, false, None, Some(p), via);
            p.finish();
            SCANNING.store(false, Ordering::SeqCst);
            to(out)
        }
        Req::FindingTriage { id, status } => to(admin::triage_finding(r, id, &status, via)),
        Req::Import { file, namespace, environment, keys } => {
            let path = ops::indexed_dotenv(r, &file).map_err(|e| e.message)?;
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            let plan = admin::import_mapping(&path, vec![], Some(&namespace), Some(&environment), &keys.unwrap_or_default())
                .map_err(|e| e.message)?;
            to(admin::import_dotenv(r, &v, &path, &plan, false, via))
        }
        Req::Bind { project, worktree, key, reference, environment } => {
            let id = project_id(r, &project)?;
            let dir = ops::project_dir(r, id, worktree.as_deref()).map_err(|e| e.message)?;
            to(admin::bind(r, &dir, &key, &reference, Access::Runtime, env_opt(&environment), None, via))
        }
        Req::Link { reference, provider, external_id } => {
            to(admin::link(r, &reference, &provider, &external_id, via).map(|v| json!({"ref": v.reference, "provider": provider})))
        }
        Req::Share { namespace, project } => {
            to(admin::share(r, &namespace, &project, via).map(|_| json!({"namespace": namespace, "project": project})))
        }
        Req::Unshare { namespace, project } => {
            to(admin::unshare(r, &namespace, &project, via).map(|_| json!({"namespace": namespace, "project": project, "removed": true})))
        }
        Req::ProviderAdd { name, config } => {
            to(admin::add_provider(r, &name, &config, via)
                .map(|_| json!({"added": name, "kind": config.kind(), "capabilities": crate::providers::capabilities(config.kind())})))
        }
        Req::ProviderRemove { name } => to(admin::remove_provider(r, &name, via).map(|_| json!({"removed": name}))),
        Req::ProviderCheck { name } => to(admin::check_provider(r, &name).map(|n| json!({"provider": name, "ok": true, "items": n}))),
        Req::ProviderSync { name } => to(admin::sync_providers(r, name.as_deref(), via)),
        Req::LeasesRevoke {} => to(admin::revoke_leases(r, via).map(|(ok, failed)| json!({"revoked": ok, "failed": failed}))),
        Req::RequestApprove { id, ttl_secs } => to(admin::approve_request(r, &id, ttl_secs, via)),
        Req::RequestDeny { id } => to(admin::deny_request(r, &id, via)),
        Req::SessionRevoke { id } => to(admin::revoke_session(r, &id, via)),
        Req::ProfileApprove { project, profile, environment, sha256 } => {
            let id = project_id(r, &project)?;
            let path = ops::project_manifest(r, id).map_err(|e| e.message)?;
            let snap = crate::profiles::snapshot(r, &path, &profile, env_opt(&environment), &audit::Actor::human().name)
                .map_err(|e| e.message)?;
            // Approve exactly what the human reviewed: a manifest edited since then is refused.
            if snap.sha256 != sha256 {
                return Err("the profile changed since you reviewed it; review it again".into());
            }
            to(admin::approve_profile(r, &snap, via))
        }
        Req::ProfileRevoke { id } => to(admin::revoke_profile(r, &id, via).map(|_| json!({"revoked": id}))),
        Req::PolicyApply { path } => {
            let content = read_small(&abs(&path)?)?;
            to(admin::apply_policy(r, &content, via))
        }
        Req::PolicyApplyContent { content } => {
            if content.len() > 1024 * 1024 {
                return Err("the policy is larger than 1 MiB".into());
            }
            to(admin::apply_policy(r, &content, via))
        }
        Req::SecretHistory { reference } => to(crate::secrets::describe(r, &reference).map(|d| {
            json!({"ref": d.secret.reference, "type": d.secret.secret_type, "current_version": d.secret.current_version, "versions": d.versions})
        })),
        Req::SecretPut { reference, secret_type, value_b64, description } => {
            let ty = match secret_type.as_deref().filter(|t| !t.is_empty()) {
                Some(t) => Some(crate::secret_type::SecretType::parse(t).ok_or_else(|| format!("unknown type '{t}'"))?),
                None => None,
            };
            let value = decode_value(&value_b64)?;
            to(admin::put_secret(r, &Vault::unlock(home).map_err(|e| e.message)?, &reference, &value, ty, description.as_deref(), via)
                .map(|(view, version)| json!({"ref": view.reference, "version": version, "type": view.secret_type})))
        }
        Req::SecretFill { items, allow_all } => {
            if items.is_empty() || items.len() > MAX_FILL {
                return Err(format!("give between 1 and {MAX_FILL} values"));
            }
            // Decode and check every item first, so a bad one stores nothing.
            let mut values = vec![];
            for i in &items {
                let r = crate::manifest::normalize_ref(&i.reference).map_err(|e| e.message)?;
                let v = decode_value(&i.value_b64)?;
                if v.expose().is_empty() {
                    return Err(format!("the value for {r} is empty"));
                }
                values.push((r, v));
            }
            let vault = Vault::unlock(home).map_err(|e| e.message)?;
            // First, because it refuses an environment agents may not have.
            if let Some(env) = &allow_all {
                admin::allow_project(r, crate::grants::ALL_PROJECTS, env, &[], via).map_err(|e| e.message)?;
            }
            let mut stored = vec![];
            for (r, v) in &values {
                let (view, version) = admin::put_secret(&reg, &vault, r, v, None, None, via)
                    .map_err(|e| format!("{r}: {} ({} of {} values stored)", e.message, stored.len(), values.len()))?;
                stored.push(json!({"ref": view.reference, "version": version, "type": view.secret_type}));
            }
            Ok(json!({"stored": stored, "allowed_all": allow_all.is_some()}))
        }
        Req::ClientIssue { clients, ttl_secs } => to(admin::issue_clients(r, &clients, ttl_secs, via).map(|l| {
            l.into_iter()
                .map(|(i, renewed)| json!({"client": i.session.principal, "session": i.session.id, "expires_at": i.session.expires_at, "renewed": renewed, "token": i.token.as_str()}))
                .collect::<Vec<_>>()
        })),
        Req::ProjectAllow { project, environment, namespaces } => {
            to(admin::allow_project(r, &project, &environment, &namespaces, via)
                .map(|_| json!({"project": project, "environment": crate::registry::model::normalize_env(&environment), "shared": namespaces})))
        }
        Req::ProjectDisallow { project, environment } => {
            to(admin::disallow_project(r, &project, env_opt(&environment), via).map(|n| json!({"project": project, "revoked": n})))
        }
        Req::ProjectGrants {} => to(crate::grants::allowed_projects(r)),
        Req::SecretRollback { reference, to: n } => {
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            to(admin::rollback_secret(r, &v, &reference, n, via).map(|(view, version)| json!({"ref": view.reference, "version": version, "restored": n})))
        }
        Req::SecretDelete { reference, force } => {
            let s = crate::secrets::get(r, &reference).map_err(|e| e.message)?;
            let v = if s.provider == crate::secrets::VAULT_PROVIDER { Some(Vault::unlock(home).map_err(|e| e.message)?) } else { None };
            to(admin::delete_secret(r, v.as_ref(), &reference, force, via).map(|d| json!({"ref": s.reference, "deleted": true, "dependents": d})))
        }
        Req::SecretValue { reference, version, purpose } => {
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            let value = admin::read_secret_for_owner(r, &v, &reference, version, purpose, via).map_err(|e| e.message)?;
            Ok(json!({"ref": crate::manifest::normalize_ref(&reference).unwrap_or(reference), "value_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, value.expose())}))
        }
        Req::ProfileRun { project, profile, environment } => {
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            admin::run_profile_for_owner(r, &v, &project, &profile, &environment, via).map_err(|e| e.message)
        }
        Req::Destinations { reference, provider } => to(crate::destinations::list(r, reference.as_deref(), provider.as_deref())),
        Req::DestAdd { reference, provider, item } => to(admin::add_destination(r, &reference, &provider, &item, via)),
        Req::DestRemove { provider, item } => to(admin::remove_destination(r, &provider, &item, via)),
        Req::SyncPlan { reference, provider } => {
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            to(admin::sync_plan(r, &v, reference.as_deref(), provider.as_deref()))
        }
        Req::SyncApply { reference, provider, overwrite_conflicts } => {
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            to(admin::sync_apply(r, &v, reference.as_deref(), provider.as_deref(), overwrite_conflicts, via))
        }
        Req::BackupCreate { directory } => {
            let dir = abs(&directory)?;
            if !dir.is_dir() {
                return Err(format!("{} is not a directory", dir.display()));
            }
            let stamp = crate::paths::now_rfc3339().replace([':', '-'], "").replace('T', "-");
            let out = dir.join(format!("aegis-{}.age", stamp.trim_end_matches('Z')));
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            to(admin::backup(home, r, &v, &out, &[], via).map(|m| json!({"path": out.display().to_string(), "manifest": m})))
        }
    }
}
