fn main() {
    // An app ACL manifest: the `api` command is reachable only where a capability grants
    // `allow-api` (capabilities/default.json), like any plugin command.
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&["api", "studio_mode", "copy_secret"]),
    ))
    .expect("failed to run tauri-build");
}
