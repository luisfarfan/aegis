//! Certification of the real Tauri IPC path: requests go through `Webview::on_message`,
//! the capability ACL (`allow-api` for the `main` window, local origin only), serde
//! deserialization of `Req` and the `api` command, exactly as in the desktop app. Only the
//! window system is mocked.

use serde_json::{Value, json};
use std::fs;
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};

const CANARY: &str = "AEGIS-CANARY-studioipc000001";

fn app() -> tauri::App<MockRuntime> {
    mock_builder()
        .invoke_handler(tauri::generate_handler![
            super::api,
            super::studio_mode,
            super::copy_secret
        ])
        .build(tauri::generate_context!(test = true))
        .expect("mock app")
}

fn request(body: Value, url: &str) -> InvokeRequest {
    command("api", body, url)
}

fn command(cmd: &str, body: Value, url: &str) -> InvokeRequest {
    InvokeRequest {
        cmd: cmd.into(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: url.parse().unwrap(),
        body: InvokeBody::Json(body),
        headers: Default::default(),
        invoke_key: INVOKE_KEY.into(),
    }
}

const LOCAL: &str = "tauri://localhost";

fn call(w: &WebviewWindow<MockRuntime>, req: Value) -> Result<Value, String> {
    match get_ipc_response(w, request(json!({ "req": req }), LOCAL)) {
        Ok(b) => Ok(b.deserialize::<Value>().unwrap()),
        Err(e) => Err(e
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| e.to_string())),
    }
}

fn ok(w: &WebviewWindow<MockRuntime>, req: Value) -> Value {
    let what = req.to_string();
    let v = call(w, req).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(!v.to_string().contains(CANARY), "{what} returned a value");
    v
}

#[test]
fn ipc_surface_acl_and_operational_flows() {
    let lab = tempfile::Builder::new()
        .prefix("astudio")
        .tempdir_in("/tmp")
        .unwrap();
    // SAFETY: the only test in this binary; set before any app thread starts.
    unsafe {
        std::env::set_var("AEGIS_HOME", lab.path().join("home"));
        std::env::remove_var("AEGIS_OWNER_SOCKET");
        for k in aegis_core::runtime::AGENT_MARKERS {
            std::env::remove_var(k);
        }
    }
    let code = lab.path().join("code");
    fs::create_dir_all(code.join("shop/api")).unwrap();
    fs::write(
        code.join("shop/api/package.json"),
        "{\"name\":\"shop-api\"}",
    )
    .unwrap();
    fs::write(
        code.join("shop/api/.env.development"),
        format!("STRIPE_SECRET_KEY=sk_live_{CANARY}\nPORT=8080\n"),
    )
    .unwrap();

    let app = app();
    let main = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .unwrap();
    let other = WebviewWindowBuilder::new(&app, "other", Default::default())
        .build()
        .unwrap();

    // --- the surface: ACL, unknown commands and fields
    let denied = get_ipc_response(&other, request(json!({"req": {"cmd": "doctor"}}), LOCAL));
    assert!(
        denied.is_err(),
        "a window without the capability cannot call api"
    );
    let remote = get_ipc_response(
        &main,
        request(
            json!({"req": {"cmd": "doctor"}}),
            "https://example.invalid/",
        ),
    );
    assert!(remote.is_err(), "a remote origin cannot call api");
    assert!(call(&main, json!({"cmd": "exec", "argv": ["sh", "-c", "id"]})).is_err());
    assert!(
        call(&main, json!({"cmd": "search", "query": "x", "shell": "id"})).is_err(),
        "unknown field"
    );
    for extra in [
        json!({"cmd": "overview", "argv": ["sh"]}),
        json!({"cmd": "scan", "root": "/"}),
        json!({"cmd": "leases_revoke", "all": true}),
    ] {
        assert!(
            call(&main, extra.clone()).is_err(),
            "unknown field on {extra}"
        );
    }
    assert!(
        call(
            &main,
            json!({"cmd": "secret_value", "reference": "aegis://shop/development/x"})
        )
        .is_err()
    );

    // --- onboarding: empty state, then secure init
    let o = ok(&main, json!({"cmd": "overview"}));
    assert_eq!(o["initialized"], false);
    assert!(call(&main, json!({"cmd": "projects"})).is_err());
    let i = ok(&main, json!({"cmd": "init", "backend": "file"}));
    assert_eq!(i["backend"], "file");
    assert!(
        call(&main, json!({"cmd": "init", "backend": "file"})).is_err(),
        "init twice"
    );
    let d = ok(&main, json!({"cmd": "doctor"}));
    assert!(
        d.as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "agent_isolation")
    );

    // --- authorized directories and discovery with progress
    assert!(call(&main, json!({"cmd": "root_add", "path": "relative/dir"})).is_err());
    assert!(
        call(&main, json!({"cmd": "root_add", "path": "/"})).is_err(),
        "/ is refused"
    );
    ok(
        &main,
        json!({"cmd": "root_add", "path": code.to_str().unwrap()}),
    );
    let s = ok(&main, json!({"cmd": "scan"}));
    assert!(s["files_seen"].as_u64().unwrap() >= 2);
    let p = ok(&main, json!({"cmd": "scan_progress"}));
    assert_eq!(p["running"], false);
    assert_eq!(p["progress"]["phase"], "done");
    assert_eq!(p["progress"]["files_done"], s["files_seen"]);

    // --- search and findings review
    let hits = ok(&main, json!({"cmd": "search", "query": "STRIPE"}));
    assert!(!hits.as_array().unwrap().is_empty());
    let f = ok(&main, json!({"cmd": "findings"}));
    let fid = f.as_array().unwrap().first().expect("a finding")["id"]
        .as_i64()
        .unwrap();
    let t = ok(
        &main,
        json!({"cmd": "finding_triage", "id": fid, "status": "accepted"}),
    );
    assert_eq!(t["status"], "accepted");
    assert!(
        call(
            &main,
            json!({"cmd": "finding_triage", "id": fid, "status": "hidden"})
        )
        .is_err()
    );

    // --- controlled import: only indexed dotenv files; preview first
    let env_file = fs::canonicalize(code.join("shop/api/.env.development")).unwrap();
    let outside = lab.path().join("outside.env");
    fs::write(&outside, format!("X={CANARY}\n")).unwrap();
    let e = call(&main, json!({"cmd": "import_preview", "file": outside.to_str().unwrap(), "namespace": "shop", "environment": "development"})).unwrap_err();
    assert!(e.contains("only dotenv files found by a scan"), "{e}");
    let prev = ok(
        &main,
        json!({"cmd": "import_preview", "file": env_file.to_str().unwrap(), "namespace": "shop", "environment": "development", "keys": ["STRIPE_SECRET_KEY"]}),
    );
    assert_eq!(prev.as_array().unwrap().len(), 1);
    let none = ok(&main, json!({"cmd": "secrets", "provider": null}));
    assert!(
        none.as_array()
            .unwrap()
            .iter()
            .all(|x| x["ref"] != "aegis://shop/development/stripe-secret-key"),
        "preview writes nothing"
    );
    ok(
        &main,
        json!({"cmd": "import", "file": env_file.to_str().unwrap(), "namespace": "shop", "environment": "development", "keys": ["STRIPE_SECRET_KEY"]}),
    );
    let desc = ok(
        &main,
        json!({"cmd": "describe", "target": "aegis://shop/development/stripe-secret-key"}),
    );
    assert!(desc.to_string().contains("stripe-secret-key"));

    // --- refs: bind into the project's aegis.yaml, then validate
    let projects = ok(&main, json!({"cmd": "projects"}));
    let shop = projects
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "shop-api")
        .expect("project")
        .clone();
    let pid = shop["id"].to_string();
    ok(
        &main,
        json!({"cmd": "bind", "project": pid, "key": "STRIPE_SECRET_KEY", "reference": "aegis://shop/development/stripe-secret-key"}),
    );
    assert!(code.join("shop/api/aegis.yaml").is_file());
    ok(&main, json!({"cmd": "scan"}));
    let v = ok(
        &main,
        json!({"cmd": "validate", "project": pid, "environment": "development"}),
    );
    assert!(v.get("ok").is_some());

    // --- providers: typed config; a bad URL is refused by the core
    let bad = call(
        &main,
        json!({"cmd": "provider_add", "name": "bao", "config": {"kind": "openbao", "address": "http://10.0.0.1:8200"}}),
    );
    assert!(bad.is_err(), "plain http to a non-loopback address");
    let wrong_shape = call(
        &main,
        json!({"cmd": "provider_add", "name": "x", "config": {"kind": "shell", "command": "id"}}),
    );
    assert!(wrong_shape.is_err(), "unknown provider kind");
    ok(
        &main,
        json!({"cmd": "provider_add", "name": "legacy", "config": {"kind": "dotenv", "path": env_file.to_str().unwrap()}}),
    );
    let synced = ok(&main, json!({"cmd": "provider_sync", "name": "legacy"}));
    assert_eq!(synced[0]["ok"], true);

    // --- backup and verification
    let bdir = lab.path().join("backups");
    fs::create_dir_all(&bdir).unwrap();
    let b = ok(
        &main,
        json!({"cmd": "backup_create", "directory": bdir.to_str().unwrap()}),
    );
    let bpath = b["path"].as_str().unwrap().to_string();
    let c = ok(&main, json!({"cmd": "backup_verify", "path": bpath}));
    assert_eq!(c["readable_vault_files"], c["vault_files"]);

    // --- the audit trail names Studio; the chain verifies; no value anywhere
    let a = ok(&main, json!({"cmd": "audit", "action": null}));
    for action in [
        "init",
        "roots.add",
        "inventory.scan",
        "finding.triage",
        "secret.import",
        "manifest.bind",
        "provider.add",
        "backup.create",
    ] {
        assert!(
            a.as_array()
                .unwrap()
                .iter()
                .any(|e| e["action"] == action && e["details"]["via"] == "studio"),
            "{action} via studio"
        );
    }
    ok(&main, json!({"cmd": "audit_verify"}));
    for read in [
        "overview",
        "projects",
        "findings",
        "security",
        "providers",
        "sessions",
        "requests",
        "profiles",
        "shares",
        "policy",
        "roots",
        "leases",
        "destinations",
    ] {
        ok(&main, json!({"cmd": read}));
    }
    ok(&main, json!({"cmd": "graph", "focus": null}));
    ok(
        &main,
        json!({"cmd": "project", "project": pid, "environment": null}),
    );

    // --- the owner may intentionally reveal a value (and only that request returns one)
    let mode = get_ipc_response(&main, command("studio_mode", json!({}), LOCAL))
        .unwrap()
        .deserialize::<Value>()
        .unwrap();
    assert_eq!(mode["mode"], "local");
    let shown = call(
        &main,
        json!({"cmd": "secret_value", "reference": "aegis://shop/development/stripe-secret-key", "version": null, "purpose": "reveal"}),
    )
    .unwrap();
    let raw = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        shown["value_b64"].as_str().unwrap(),
    )
    .unwrap();
    assert!(String::from_utf8(raw).unwrap().contains(CANARY));
    // a copy is never answered through the webview IPC
    let e = call(
        &main,
        json!({"cmd": "secret_value", "reference": "aegis://shop/development/stripe-secret-key", "version": null, "purpose": "copy"}),
    )
    .unwrap_err();
    assert!(e.contains("copy_secret"), "{e}");

    // --- in an agent environment, widening operations are refused through the IPC too
    unsafe { std::env::set_var("CLAUDECODE", "1") };
    let e = call(
        &main,
        json!({"cmd": "secret_value", "reference": "aegis://shop/development/stripe-secret-key", "version": null, "purpose": "reveal"}),
    )
    .unwrap_err();
    assert!(e.contains("human"), "{e}");
    let e = get_ipc_response(
        &main,
        command(
            "copy_secret",
            json!({"reference": "aegis://shop/development/stripe-secret-key"}),
            LOCAL,
        ),
    )
    .unwrap_err();
    assert!(e.to_string().contains("human"), "{e:?}");
    let e = call(&main, json!({"cmd": "import", "file": env_file.to_str().unwrap(), "namespace": "shop", "environment": "development"})).unwrap_err();
    assert!(e.contains("human"), "{e}");
    assert!(
        call(
            &main,
            json!({"cmd": "share", "namespace": "shop", "project": "other"})
        )
        .is_err()
    );
    unsafe { std::env::remove_var("CLAUDECODE") };
}
