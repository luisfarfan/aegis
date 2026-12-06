//! The typed IPC surface of Studio. See main.rs for the invariants.

use aegis_core::admin::{self, Via};
use aegis_core::discovery::ScanProgress;
use aegis_core::paths::AegisHome;
use aegis_core::providers::ProviderConfig;
use aegis_core::registry::Registry;
use aegis_core::registry::model::Access;
use aegis_core::vault::{KeyBackend, Vault};
use aegis_core::{audit, ops};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

const VIA: Via = Via::Studio;

/// Every request Studio can make. `deny_unknown_fields` + the tag make anything else a
/// deserialization error before any code runs.
#[derive(Debug, Deserialize)]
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
    PolicyApply {
        path: String,
    },
    // --- backup
    BackupCreate {
        directory: String,
    },
}

fn scan_progress() -> &'static ScanProgress {
    static P: OnceLock<ScanProgress> = OnceLock::new();
    P.get_or_init(ScanProgress::default)
}
static SCANNING: AtomicBool = AtomicBool::new(false);

type R = Result<Value, String>;

fn to<T: serde::Serialize>(v: aegis_core::Result<T>) -> R {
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

pub fn dispatch(home: &AegisHome, req: Req) -> R {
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
                to(admin::init(home, b, false, VIA))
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
        Req::Roots {} => to(aegis_core::discovery::list_roots(r)),
        Req::Projects {} => to(ops::projects(r)),
        Req::Project { project, environment } => {
            let id = project_id(r, &project)?;
            to(ops::project_detail(r, id, env_opt(&environment)))
        }
        Req::Search { query, kind } => {
            let q = aegis_core::registry::search::SearchQuery {
                text: query,
                kind: kind.filter(|k| !k.is_empty()),
                limit: Some(100),
                ..Default::default()
            };
            to(r.search(&q))
        }
        Req::Secrets { provider } => to(aegis_core::secrets::list(
            r,
            &aegis_core::secrets::SecretFilter { provider, limit: Some(2000), ..Default::default() },
        )),
        Req::Describe { target } => {
            if target.contains("://") {
                let t = if target.starts_with("aegis://") {
                    aegis_core::manifest::normalize_ref(&target).map_err(|e| e.message)?
                } else {
                    target
                };
                to(aegis_core::secrets::describe(r, &t))
            } else {
                to(ops::describe_variable(r, &target, None))
            }
        }
        Req::Graph { focus } => to(aegis_core::graph::export(r, focus.as_deref(), 800)),
        Req::Impact { reference } => to(aegis_core::graph::impact(
            r,
            &aegis_core::manifest::normalize_ref(&reference).map_err(|e| e.message)?,
        )),
        Req::Providers {} => to(aegis_core::providers::list(r)),
        Req::Leases {} => to(aegis_core::providers::leases::list(r, false)),
        Req::Sessions {} => to(aegis_core::session::list(r, true)),
        Req::Requests {} => to(aegis_core::session::list_requests(r, None, None)),
        Req::Profiles {} => to(aegis_core::profiles::list(r)),
        Req::Shares {} => to(aegis_core::grants::list(r)),
        Req::Findings {} => to(ops::findings(r, None, 2000)),
        Req::Security {} => to(ops::security_report(r)),
        Req::Audit { action } => to(audit::query(
            r,
            &audit::AuditQuery { action: action.filter(|a| !a.is_empty()), limit: Some(300), ..Default::default() },
        )),
        Req::AuditVerify {} => to(audit::verify_chain(r)),
        Req::Policy {} => {
            let info = aegis_core::policy::active_info(r).map_err(|e| e.message)?;
            let p = aegis_core::policy::active(r).map_err(|e| e.message)?;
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
            to(admin::import_dotenv(r, &v, &path, &plan, true, VIA))
        }
        Req::ProfilePreview { project, profile, environment } => {
            let id = project_id(r, &project)?;
            let path = ops::project_manifest(r, id).map_err(|e| e.message)?;
            to(aegis_core::profiles::snapshot(r, &path, &profile, env_opt(&environment), &audit::Actor::human().name))
        }
        Req::BackupVerify { path } => {
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            to(admin::verify_backup(r, &v, &abs(&path)?, VIA))
        }
        Req::RootAdd { path } => to(admin::add_root(r, &abs(&path)?, &[], false, VIA)),
        Req::RootRemove { path } => to(admin::remove_root(r, Path::new(&path), VIA).map(|_| json!({"removed": path}))),
        Req::Scan {} => {
            if SCANNING.swap(true, Ordering::SeqCst) {
                return Err("a scan is already running".into());
            }
            let p = scan_progress();
            p.reset();
            let out = admin::scan(home, &mut reg, false, None, Some(p), VIA);
            p.finish();
            SCANNING.store(false, Ordering::SeqCst);
            to(out)
        }
        Req::FindingTriage { id, status } => to(admin::triage_finding(r, id, &status, VIA)),
        Req::Import { file, namespace, environment, keys } => {
            let path = ops::indexed_dotenv(r, &file).map_err(|e| e.message)?;
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            let plan = admin::import_mapping(&path, vec![], Some(&namespace), Some(&environment), &keys.unwrap_or_default())
                .map_err(|e| e.message)?;
            to(admin::import_dotenv(r, &v, &path, &plan, false, VIA))
        }
        Req::Bind { project, worktree, key, reference, environment } => {
            let id = project_id(r, &project)?;
            let dir = ops::project_dir(r, id, worktree.as_deref()).map_err(|e| e.message)?;
            to(admin::bind(r, &dir, &key, &reference, Access::Runtime, env_opt(&environment), None, VIA))
        }
        Req::Link { reference, provider, external_id } => {
            to(admin::link(r, &reference, &provider, &external_id, VIA).map(|v| json!({"ref": v.reference, "provider": provider})))
        }
        Req::Share { namespace, project } => {
            to(admin::share(r, &namespace, &project, VIA).map(|_| json!({"namespace": namespace, "project": project})))
        }
        Req::Unshare { namespace, project } => {
            to(admin::unshare(r, &namespace, &project, VIA).map(|_| json!({"namespace": namespace, "project": project, "removed": true})))
        }
        Req::ProviderAdd { name, config } => {
            to(admin::add_provider(r, &name, &config, VIA)
                .map(|_| json!({"added": name, "kind": config.kind(), "capabilities": aegis_core::providers::capabilities(config.kind())})))
        }
        Req::ProviderRemove { name } => to(admin::remove_provider(r, &name, VIA).map(|_| json!({"removed": name}))),
        Req::ProviderCheck { name } => to(admin::check_provider(r, &name).map(|n| json!({"provider": name, "ok": true, "items": n}))),
        Req::ProviderSync { name } => to(admin::sync_providers(r, name.as_deref(), VIA)),
        Req::LeasesRevoke {} => to(admin::revoke_leases(r, VIA).map(|(ok, failed)| json!({"revoked": ok, "failed": failed}))),
        Req::RequestApprove { id, ttl_secs } => to(admin::approve_request(r, &id, ttl_secs, VIA)),
        Req::RequestDeny { id } => to(admin::deny_request(r, &id, VIA)),
        Req::SessionRevoke { id } => to(admin::revoke_session(r, &id, VIA)),
        Req::ProfileApprove { project, profile, environment, sha256 } => {
            let id = project_id(r, &project)?;
            let path = ops::project_manifest(r, id).map_err(|e| e.message)?;
            let snap = aegis_core::profiles::snapshot(r, &path, &profile, env_opt(&environment), &audit::Actor::human().name)
                .map_err(|e| e.message)?;
            // Approve exactly what the human reviewed: a manifest edited since then is refused.
            if snap.sha256 != sha256 {
                return Err("the profile changed since you reviewed it; review it again".into());
            }
            to(admin::approve_profile(r, &snap, VIA))
        }
        Req::ProfileRevoke { id } => to(admin::revoke_profile(r, &id, VIA).map(|_| json!({"revoked": id}))),
        Req::PolicyApply { path } => {
            let content = read_small(&abs(&path)?)?;
            to(admin::apply_policy(r, &content, VIA))
        }
        Req::BackupCreate { directory } => {
            let dir = abs(&directory)?;
            if !dir.is_dir() {
                return Err(format!("{} is not a directory", dir.display()));
            }
            let stamp = aegis_core::paths::now_rfc3339().replace([':', '-'], "").replace('T', "-");
            let out = dir.join(format!("aegis-{}.age", stamp.trim_end_matches('Z')));
            let v = Vault::unlock(home).map_err(|e| e.message)?;
            to(admin::backup(home, r, &v, &out, &[], VIA).map(|m| json!({"path": out.display().to_string(), "manifest": m})))
        }
    }
}

#[tauri::command]
pub async fn api(req: Req) -> R {
    tauri::async_runtime::spawn_blocking(move || {
        let home = AegisHome::resolve(None).map_err(|e| e.message)?;
        dispatch(&home, req)
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

#[cfg(test)]
mod tests;
