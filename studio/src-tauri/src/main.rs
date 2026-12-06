//! AEGIS Studio backend: one Tauri command, `api`, taking a typed request (`Req`). Every
//! variant maps to a function of `aegis-core`; Studio adds no business logic of its own.
//! Unknown commands and unknown fields fail to deserialize, so the IPC surface is exactly
//! the enum below.
//!
//! Invariants (ADR 0008, ADR 0017):
//! * No response carries a secret value, a session token or a provider credential.
//! * Operations that widen access go through `aegis_core::admin`, which refuses them in an
//!   agent environment and records them in the audit log with `via: studio`.
//! * Files are imported only if a scan indexed them under an authorized directory.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;

fn main() {
    aegis_core::paths::set_no_core_dumps();
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![api::api])
        .run(tauri::generate_context!())
        .expect("failed to start AEGIS Studio");
}
