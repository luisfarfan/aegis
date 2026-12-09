//! The typed IPC surface of Studio. See main.rs for the invariants.
//!
//! Two modes (ADR 0019):
//! * **local**: the vault belongs to this user; requests run in-process.
//! * **owner**: separate-user installation; the vault belongs to the custodian and Studio
//!   talks to its owner plane. A Touch ID confirmation opens a 10-minute session, and every
//!   request that returns a value or widens access asks for one more, bound to that request.

use aegis_core::admin::Via;
use aegis_core::owner_api::ValuePurpose;
use aegis_core::owner_client::{self, OwnerClient};
use aegis_core::paths::AegisHome;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Mutex;

pub use aegis_core::owner_api::Req;

type R = Result<Value, String>;

pub enum Mode {
    Local(AegisHome),
    Owner(PathBuf),
}

/// `AEGIS_OWNER_SOCKET` set → owner; this user's own initialized home → local; the default
/// owner socket present → owner; otherwise local (onboarding creates the home).
pub fn detect() -> Result<Mode, String> {
    if std::env::var_os("AEGIS_OWNER_SOCKET").is_some_and(|v| !v.is_empty()) {
        return Ok(Mode::Owner(owner_client::owner_socket()));
    }
    let home = AegisHome::resolve(None).map_err(|e| e.message)?;
    if home.db_path().exists() {
        return Ok(Mode::Local(home));
    }
    let sock = owner_client::owner_socket();
    if sock.exists() {
        return Ok(Mode::Owner(sock));
    }
    Ok(Mode::Local(home))
}

/// Local mode: run the request against this user's own `AEGIS_HOME`.
pub fn dispatch(home: &AegisHome, req: Req) -> R {
    aegis_core::owner_api::dispatch(home, req, Via::Studio)
}

static OWNER: Mutex<Option<OwnerClient>> = Mutex::new(None);

fn sign(message: &str, summary: &str) -> Result<String, String> {
    let helper = owner_client::presence_helper(std::env::current_exe().ok().as_deref())
        .ok_or("the presence helper (aegis-presence) is not installed")?;
    owner_client::helper_sign(&helper, &owner_client::key_file()?, message, summary)
}

fn owner_request(socket: PathBuf, req: Req) -> R {
    let mut guard = OWNER.lock().map_err(|_| "internal error".to_string())?;
    let client = guard.get_or_insert_with(|| OwnerClient::new(socket));
    client.request(req, &sign)
}

/// Run `req` in whichever mode applies.
pub fn run(req: Req) -> R {
    match detect()? {
        Mode::Local(home) => dispatch(&home, req),
        Mode::Owner(socket) => owner_request(socket, req),
    }
}

#[tauri::command]
pub async fn api(req: Req) -> R {
    // A copy never passes through the webview: that is `copy_secret`'s job. Only an explicit
    // reveal (the human asked to see the value, audited as secret.reveal) returns one here.
    if matches!(
        req,
        Req::SecretValue {
            purpose: ValuePurpose::Copy,
            ..
        }
    ) {
        return Err("copy with copy_secret: a copied value never reaches the webview".into());
    }
    // A profile's values are for the process that runs its command (`aegis owner run`),
    // never for the webview.
    if matches!(req, Req::ProfileRun { .. }) {
        return Err(
            "run profiles with `aegis owner run`: their values never reach the webview".into(),
        );
    }
    tauri::async_runtime::spawn_blocking(move || run(req))
        .await
        .map_err(|_| "internal error".to_string())?
}

/// Which mode Studio runs in, for the header and onboarding.
#[tauri::command]
pub async fn studio_mode() -> R {
    tauri::async_runtime::spawn_blocking(|| {
        Ok(match detect()? {
            Mode::Local(_) => json!({"mode": "local"}),
            Mode::Owner(socket) => {
                let logged_in = OWNER
                    .lock()
                    .map(|g| g.as_ref().is_some_and(|c| c.logged_in()))
                    .unwrap_or(false);
                json!({"mode": "owner", "socket": socket.display().to_string(), "session": logged_in})
            }
        })
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

/// Put a value on the clipboard without it ever reaching the webview: concealed from
/// clipboard history and cleared after `clear_after` seconds (1–300) if still there.
#[tauri::command]
pub async fn copy_secret(reference: String, version: Option<u32>, clear_after: Option<u64>) -> R {
    let secs = clear_after.unwrap_or(30).clamp(1, 300);
    tauri::async_runtime::spawn_blocking(move || {
        let req = Req::SecretValue {
            reference: reference.clone(),
            version,
            purpose: ValuePurpose::Copy,
        };
        let mut v = run(req)?;
        let b64 = zeroize::Zeroizing::new(match v["value_b64"].take() {
            Value::String(s) => s,
            _ => return Err("no value".into()),
        });
        let bytes = zeroize::Zeroizing::new(
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64.as_bytes())
                .map_err(|_| "invalid value".to_string())?,
        );
        drop(b64);
        let value = aegis_core::secret::SecretValue::new(bytes.to_vec());
        drop(bytes);
        let copied = aegis_core::clipboard::copy(&value, std::time::Duration::from_secs(secs))
            .map_err(|e| e.message)?;
        drop(value);
        std::thread::spawn(move || {
            let _ = copied.wait_and_clear(|| false);
        });
        Ok(json!({"ref": v_ref(&reference), "copied": true, "clear_after": secs}))
    })
    .await
    .map_err(|_| "internal error".to_string())?
}

fn v_ref(r: &str) -> String {
    aegis_core::manifest::normalize_ref(r).unwrap_or_else(|_| r.to_string())
}

#[cfg(test)]
mod tests;
