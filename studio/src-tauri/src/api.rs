//! The typed IPC surface of Studio. See main.rs for the invariants.

use aegis_core::admin::Via;
use aegis_core::paths::AegisHome;
use serde_json::Value;

pub use aegis_core::owner_api::Req;

type R = Result<Value, String>;

/// Local mode: run the request against this user's own `AEGIS_HOME`.
pub fn dispatch(home: &AegisHome, req: Req) -> R {
    aegis_core::owner_api::dispatch(home, req, Via::Studio)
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
