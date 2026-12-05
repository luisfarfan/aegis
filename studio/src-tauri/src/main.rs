//! AEGIS Studio backend: one `api` command that dispatches an allowlisted set of read-only
//! queries (plus revoke/deny, which only reduce access) to `aegis-core`. No command returns
//! a secret value; there is no reveal (ADR 0008).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use aegis_core::audit::{self, Actor};
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use serde_json::{json, Value};
use std::collections::HashMap;

type Args = HashMap<String, Option<String>>;

fn arg<'a>(a: &'a Args, k: &str) -> Option<&'a str> {
    a.get(k).and_then(|v| v.as_deref()).filter(|s| !s.is_empty())
}

fn req<'a>(a: &'a Args, k: &str) -> Result<&'a str, String> {
    arg(a, k).ok_or_else(|| format!("missing argument {k}"))
}

fn to<T: serde::Serialize>(v: aegis_core::Result<T>) -> Result<Value, String> {
    let v = v.map_err(|e| e.message)?;
    serde_json::to_value(v).map_err(|_| "serialization error".to_string())
}

fn dispatch(cmd: &str, a: &Args) -> Result<Value, String> {
    let home = AegisHome::resolve(None).map_err(|e| e.message)?;
    if cmd == "doctor" {
        return to(Ok(aegis_core::ops::doctor(&home)));
    }
    if !home.is_initialized() {
        return Err("AEGIS is not initialized: run `aegis init` in a terminal".into());
    }
    let reg = Registry::open(&home).map_err(|e| e.message)?;
    let r = &reg;
    match cmd {
        "overview" => to(aegis_core::ops::overview(r)),
        "projects" => to(aegis_core::ops::projects(r)),
        "project" => {
            let id = aegis_core::ops::find_project(r, req(a, "project")?).map_err(|e| e.message)?;
            to(aegis_core::ops::project_detail(r, id, arg(a, "environment")))
        }
        "search" => {
            let q = aegis_core::registry::search::SearchQuery { text: req(a, "query")?.to_string(), kind: arg(a, "kind").map(Into::into), limit: Some(100), ..Default::default() };
            to(r.search(&q))
        }
        "secrets" => to(aegis_core::secrets::list(r, &aegis_core::secrets::SecretFilter { limit: Some(1000), ..Default::default() })),
        "describe" => {
            let t = req(a, "target")?;
            if t.contains("://") {
                let t = if t.starts_with("aegis://") { aegis_core::manifest::normalize_ref(t).map_err(|e| e.message)? } else { t.to_string() };
                to(aegis_core::secrets::describe(r, &t))
            } else {
                to(aegis_core::ops::describe_variable(r, t, None))
            }
        }
        "graph" => to(aegis_core::graph::export(r, arg(a, "focus"), 800)),
        "impact" => to(aegis_core::graph::impact(r, &aegis_core::manifest::normalize_ref(req(a, "ref")?).map_err(|e| e.message)?)),
        "providers" => to(aegis_core::providers::list(r)),
        "sessions" => to(aegis_core::session::list(r, true)),
        "requests" => to(aegis_core::session::list_requests(r, None, None)),
        "findings" => to(aegis_core::ops::findings(r, None, 500)),
        "security" => to(aegis_core::ops::security_report(r)),
        "audit" => to(audit::query(r, &audit::AuditQuery { limit: Some(200), ..Default::default() })),
        "audit_verify" => to(audit::verify_chain(r)),
        "policy" => {
            let info = aegis_core::policy::active_info(r).map_err(|e| e.message)?;
            let p = aegis_core::policy::active(r).map_err(|e| e.message)?;
            Ok(json!({"applied": info, "policy": p}))
        }
        "revoke_session" => {
            let id = req(a, "id")?;
            let s = aegis_core::session::revoke(r, id).map_err(|e| e.message)?;
            let _ = audit::record(r, &Actor::human(), "session.revoke", Some(id), "ok", json!({"via": "studio"}));
            to(Ok(s))
        }
        "deny_request" => {
            let id = req(a, "id")?;
            let d = aegis_core::session::decide(r, id, false, &Actor::human().name).map_err(|e| e.message)?;
            let _ = audit::record(r, &Actor::human(), "access.deny", Some(id), "ok", json!({"via": "studio"}));
            to(Ok(d))
        }
        _ => Err("unknown command".into()),
    }
}

#[tauri::command]
async fn api(cmd: String, args: Option<Args>) -> Result<Value, String> {
    let args = args.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || dispatch(&cmd, &args)).await.map_err(|_| "internal error".to_string())?
}

fn main() {
    aegis_core::paths::set_no_core_dumps();
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![api])
        .run(tauri::generate_context!())
        .expect("failed to start AEGIS Studio");
}
