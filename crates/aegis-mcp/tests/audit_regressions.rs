//! Regression tests for the 1.1.0 adversarial audit of the MCP server
//! (docs/audit/1.1.0-findings.md, rows M5–M11). Each reproduces an attack an independent
//! reviewer demonstrated and asserts that it no longer works.
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use aegis_core::registry::model::PrincipalKind;
use aegis_core::secret::SecretValue;
use aegis_core::session::{self, Scope};
use aegis_core::vault::{KeyBackend, Vault};
use aegis_mcp::{LATEST, META_VERSION, Server};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const DEV_REF: &str = "aegis://acme/development/llm/api-key";
const PROD_REF: &str = "aegis://acme/production/db/password";
const OTHER_NS: &str = "aegis://hr/development/payroll/token";

const POLICY: &str = r#"
version: 1
default: deny
rules:
  - id: agent-dev
    effect: allow
    principals: [{kind: agent, name: "claude-*"}]
    operations: [inventory.read, secret.describe, access.request, service.invoke]
    environments: [development]
  - id: no-prod-for-agents
    effect: deny
    principals: [{kind: agent}]
    operations: ["*"]
    environments: [production]
"#;

struct T {
    d: tempfile::TempDir,
    home: AegisHome,
}

fn setup() -> T {
    let d = tempfile::Builder::new()
        .prefix("amcpreg")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(d.path().join("h"));
    Vault::init(&home, KeyBackend::File).unwrap();
    let v = Vault::unlock(&home).unwrap();
    let reg = Registry::open(&home).unwrap();
    for (r, val) in [
        (DEV_REF, "syn-dev-1"),
        (PROD_REF, "syn-prod-1"),
        (OTHER_NS, "syn-hr-1"),
    ] {
        aegis_core::secrets::put_value(
            &reg,
            &v,
            r,
            &SecretValue::from_str_value(val),
            "test",
            None,
        )
        .unwrap();
    }
    aegis_core::policy::apply(&reg, POLICY, "admin").unwrap();
    // a production service, and a dev service in another namespace
    for (name, env, cred, host) in [
        (
            "billing",
            "production",
            PROD_REF,
            "https://billing-internal.corpzeta.example",
        ),
        (
            "payroll",
            "development",
            OTHER_NS,
            "https://payroll.example",
        ),
    ] {
        let m: aegis_core::services::ServiceManifest = serde_json::from_value(json!({
            "version": 1, "name": name, "base_url": host, "environment": env,
            "credential": {"ref": cred, "scheme": "bearer"},
            "operations": {"refund_all": {"method": "POST", "path": "/v1/refund"}}
        }))
        .unwrap();
        aegis_core::services::apply(&reg, &m).unwrap();
    }
    let root = d.path().join("code");
    for p in ["proj-a", "proj-b"] {
        std::fs::create_dir_all(root.join(p)).unwrap();
        std::fs::write(
            root.join(p).join("aegis.yaml"),
            format!("version: 1\nproject: {p}\nenvironment: development\nconfiguration:\n  LLM_KEY:\n    ref: {DEV_REF}\n"),
        )
        .unwrap();
    }
    let mut reg = Registry::open(&home).unwrap();
    aegis_core::discovery::add_root(&reg, &root, &[], false).unwrap();
    aegis_core::ops::scan(&home, &mut reg, false, None, None).unwrap();
    reg.rebuild_search_index().unwrap();
    T { d, home }
}

fn token(t: &T, scope: Scope) -> String {
    let reg = Registry::open(&t.home).unwrap();
    session::create(
        &reg,
        PrincipalKind::Agent,
        "claude-scoped",
        3600,
        scope,
        "admin",
        None,
    )
    .unwrap()
    .token
    .to_string()
}

fn scoped_a() -> Scope {
    Scope {
        projects: vec!["proj-a".into()],
        environments: vec!["development".into()],
        ..Default::default()
    }
}

fn call(s: &mut Server, tool: &str, args: Value) -> Value {
    let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": args, "_meta": {META_VERSION: LATEST}}});
    let out = s.handle_line(&msg.to_string()).unwrap();
    out["result"]["structuredContent"].clone()
}

#[test]
fn m5_a_symlinked_manifest_is_never_read() {
    let t = setup();
    let mut s = Server::new(t.home.clone(), Some(Zeroizing::new(token(&t, scoped_a()))));
    let id = t.home.keys_dir().join("identity.txt");
    let content = std::fs::read_to_string(&id).unwrap();
    let key_line = content
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY"))
        .unwrap()
        .to_string();
    let m = t.d.path().join("code/proj-a/aegis.yaml");
    std::fs::remove_file(&m).unwrap();
    std::os::unix::fs::symlink(&id, &m).unwrap();
    let r = call(
        &mut s,
        "secrets_validate_env",
        json!({"project": "proj-a", "environment": "development"}),
    );
    assert!(!r.to_string().contains("AGE-SECRET-KEY"), "{r}");
    assert!(r.to_string().contains("symbolic link"), "{r}");
    // the custodian-side path the gateway uses
    let p = aegis_mcp::execute_tool(
        t.home.clone(),
        t.home.socket_path(),
        &token(&t, scoped_a()),
        "secrets_validate_env",
        json!({"project": "proj-a", "environment": "development"}),
    );
    let text = format!("{p:?}");
    assert!(!text.contains(&key_line[..30]), "{text}");
    // a regular file with foreign content is parsed, but its content is never quoted
    std::fs::remove_file(&m).unwrap();
    std::fs::write(&m, "custodian-private-note-q7w8e9r0\n").unwrap();
    let r = call(
        &mut s,
        "secrets_validate_env",
        json!({"project": "proj-a", "environment": "development"}),
    );
    assert!(!r.to_string().contains("q7w8e9r0"), "{r}");
}

#[test]
fn m5b_the_output_guard_scans_long_payloads() {
    // a single serialized line longer than 4096 characters used to skip the detectors
    let filler = "x".repeat(6000);
    let (v, err) = aegis_mcp::guard_output(
        json!({"a": filler, "b": "AEGIS-CANARY-longline7Qx9"}),
        false,
    );
    assert!(err, "{v}");
    assert!(!v.to_string().contains("CANARY"));
    let (v, err) = aegis_mcp::guard_output(
        json!({"k": "AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQ"}),
        false,
    );
    assert!(err && !v.to_string().contains("AGE-SECRET"), "{v}");
}

#[test]
fn m6_validate_does_not_probe_out_of_scope_refs_or_services() {
    let t = setup();
    let mut s = Server::new(t.home.clone(), Some(Zeroizing::new(token(&t, scoped_a()))));
    let m = t.d.path().join("code/proj-a/aegis.yaml");
    std::fs::write(
        &m,
        format!(
            "version: 1\nproject: proj-a\nenvironment: development\nconfiguration:\n  P1:\n    ref: {PROD_REF}\n  P2:\n    ref: {OTHER_NS}\n  P3:\n    ref: aegis://hr/development/payroll/nonexistent\n  P4:\n    ref: {OTHER_NS}\n    access: brokered\n    service: payroll\n  P6:\n    ref: {DEV_REF}\n    access: brokered\n    service: no-such-svc\n"
        ),
    )
    .unwrap();
    let r = call(
        &mut s,
        "secrets_validate_env",
        json!({"project": "proj-a", "environment": "development"}),
    );
    let raw = r.to_string();
    assert!(
        !raw.contains(OTHER_NS) && !raw.contains("payroll/nonexistent"),
        "{raw}"
    );
    for code in [
        "broken_ref",
        "no_value",
        "write_only",
        "unknown_service",
        "service_mismatch",
    ] {
        assert!(!raw.contains(code), "{code} leaks existence: {raw}");
    }
    // an existing and a missing out-of-scope ref get the same issue
    let issue = |k: &str| {
        r["issues"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["key"] == k)
            .cloned()
            .unwrap()
    };
    assert_eq!(issue("P2")["code"], issue("P3")["code"]);
    assert_eq!(issue("P2")["code"], "hidden_by_policy");
    // origins are relative, never custodian paths
    assert!(!raw.contains(&t.d.path().display().to_string()), "{raw}");
}

#[test]
fn m7_search_results_reveal_nothing_about_hidden_objects() {
    let t = setup();
    let mut s = Server::new(t.home.clone(), Some(Zeroizing::new(token(&t, scoped_a()))));
    let a = call(&mut s, "secrets_search", json!({"query": "corpzeta"}));
    let b = call(&mut s, "secrets_search", json!({"query": "corpzetx"}));
    assert_eq!(a, b, "a hidden object changes the answer");
    assert!(a.get("hidden_by_policy").is_none());
    for q in ["cor", "corq", "corp"] {
        let r = call(
            &mut s,
            "secrets_search",
            json!({"query": q, "kind": "service"}),
        );
        assert_eq!(r["results"], json!([]), "{q}: {r}");
    }
}

#[test]
fn m8_project_lookups_do_not_tell_existing_from_missing() {
    let t = setup();
    let mut s = Server::new(t.home.clone(), Some(Zeroizing::new(token(&t, scoped_a()))));
    let errs = |s: &mut Server, p: &str| {
        let a = call(s, "secrets_dependencies", json!({"project": p}));
        let b = call(
            s,
            "secrets_validate_env",
            json!({"project": p, "environment": "development"}),
        );
        (
            a["error"].as_str().unwrap_or("").replace(p, "<p>"),
            b["error"].as_str().unwrap_or("").replace(p, "<p>"),
        )
    };
    let existing = errs(&mut s, "proj-b");
    assert!(!existing.0.is_empty());
    for p in ["proj-nope", "3", "99"] {
        assert_eq!(errs(&mut s, p), existing, "{p}");
    }
}

#[test]
fn m9_access_requests_use_the_targets_own_environment() {
    let t = setup();
    let mut s = Server::new(
        t.home.clone(),
        Some(Zeroizing::new(token(&t, Scope::default()))),
    );
    let base = |svc: &str, op: &str| json!({"target_kind": "service", "target": svc, "operation": "service.invoke", "service_operation": op, "environment": "development", "reason": "x"});
    let r1 = call(&mut s, "secrets_request_access", base("billing", "guess"));
    let r2 = call(&mut s, "secrets_request_access", base("nosuch", "guess"));
    let r3 = call(
        &mut s,
        "secrets_request_access",
        base("billing", "refund_all"),
    );
    let norm = |v: &Value, n: &str| v["error"].as_str().unwrap_or("").replace(n, "<s>");
    assert_eq!(norm(&r1, "billing"), norm(&r2, "nosuch"), "{r1} / {r2}");
    assert!(r3.get("request").is_none(), "{r3}");
    assert!(!r3.to_string().contains("POST"), "{r3}");
    // a production secret cannot be requested under a development label
    let r4 = call(
        &mut s,
        "secrets_request_access",
        json!({"target_kind": "secret", "target": PROD_REF, "operation": "runtime.inject", "environment": "development", "reason": "x"}),
    );
    assert!(r4.get("request").is_none(), "{r4}");
    let reg = Registry::open(&t.home).unwrap();
    assert!(session::list_requests(&reg, None, None).unwrap().is_empty());
}
