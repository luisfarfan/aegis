//! MCP protocol conformance (both eras) and security tests (THREAT_MODEL T13–T18).

use aegis_core::paths::AegisHome;
use aegis_core::providers::testkit;
use aegis_core::registry::Registry;
use aegis_core::registry::model::PrincipalKind;
use aegis_core::secret::SecretValue;
use aegis_core::session::{self, Scope};
use aegis_core::vault::{KeyBackend, Vault};
use aegis_mcp::{LATEST, META_VERSION, Server};
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::Zeroizing;

const CANARY_DEV: &str = "AEGIS-CANARY-mcpDev5Qw8Lp";
const CANARY_PROD: &str = "AEGIS-CANARY-mcpProd3Zt6Vn";
const DEV_REF: &str = "aegis://acme/development/llm/api-key";
const PROD_REF: &str = "aegis://acme/production/db/password";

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
    _d: tempfile::TempDir,
    home: AegisHome,
    token: String,
}

fn setup() -> T {
    let d = tempfile::Builder::new()
        .prefix("amcp")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(d.path().join("h"));
    Vault::init(&home, KeyBackend::File).unwrap();
    let v = Vault::unlock(&home).unwrap();
    let reg = Registry::open(&home).unwrap();
    aegis_core::secrets::put_value(
        &reg,
        &v,
        DEV_REF,
        &SecretValue::from_str_value(CANARY_DEV),
        "test",
        None,
    )
    .unwrap();
    aegis_core::secrets::put_value(
        &reg,
        &v,
        PROD_REF,
        &SecretValue::from_str_value(CANARY_PROD),
        "test",
        None,
    )
    .unwrap();
    aegis_core::policy::apply(&reg, POLICY, "admin").unwrap();
    reg.rebuild_search_index().unwrap();
    let s = session::create(
        &reg,
        PrincipalKind::Agent,
        "claude-code",
        3600,
        Scope::default(),
        "admin",
        None,
    )
    .unwrap();
    T {
        _d: d,
        home,
        token: s.token.to_string(),
    }
}

fn server(t: &T) -> Server {
    Server::new(t.home.clone(), Some(Zeroizing::new(t.token.clone())))
}

fn send(s: &mut Server, v: Value) -> Value {
    let out = s.handle_line(&v.to_string()).expect("response");
    let raw = out.to_string();
    assert!(
        !raw.contains(CANARY_DEV) && !raw.contains(CANARY_PROD),
        "canary leaked: {raw}"
    );
    out
}

fn modern(method: &str, params: Value) -> Value {
    let mut p = params;
    p["_meta"] = json!({META_VERSION: LATEST});
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": p})
}

fn call(s: &mut Server, tool: &str, args: Value) -> Value {
    let r = send(
        s,
        modern("tools/call", json!({"name": tool, "arguments": args})),
    );
    r["result"].clone()
}

#[test]
fn legacy_handshake() {
    let t = setup();
    let mut s = server(&t);
    let r = send(
        &mut s,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    );
    assert_eq!(
        r["error"]["code"], -32600,
        "tools/list before initialize must fail"
    );
    let r = send(
        &mut s,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
    );
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(r["result"]["serverInfo"]["name"], "aegis");
    assert!(r["result"]["capabilities"]["tools"].is_object());
    assert!(
        s.handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none()
    );
    let r = send(
        &mut s,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );
    assert_eq!(r["result"]["tools"].as_array().unwrap().len(), 9);
    assert!(r["result"].get("resultType").is_none());
    let r = send(&mut s, json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}));
    assert_eq!(r["result"], json!({}));
    // unknown client version → server proposes its own
    let mut s2 = server(&t);
    let r = send(
        &mut s2,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}),
    );
    assert_eq!(r["result"]["protocolVersion"], "2025-11-25");
}

#[test]
fn modern_stateless_protocol() {
    let t = setup();
    let mut s = server(&t);
    let r = send(
        &mut s,
        json!({"jsonrpc": "2.0", "id": "d", "method": "server/discover", "params": {}}),
    );
    assert_eq!(r["result"]["resultType"], "complete");
    assert!(
        r["result"]["supportedVersions"]
            .as_array()
            .unwrap()
            .contains(&json!(LATEST))
    );
    assert_eq!(
        r["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "aegis"
    );
    let r = send(&mut s, modern("tools/list", json!({})));
    assert_eq!(r["result"]["resultType"], "complete");
    assert!(r["result"]["ttlMs"].is_number());
    assert_eq!(r["result"]["cacheScope"], "public");
    let r = send(
        &mut s,
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {"_meta": {META_VERSION: "1900-01-01"}}}),
    );
    assert_eq!(r["error"]["code"], -32022);
    assert_eq!(r["error"]["data"]["requested"], "1900-01-01");
    let r = send(&mut s, modern("resources/list", json!({})));
    assert_eq!(r["error"]["code"], -32601);
    let r = send(
        &mut s,
        modern("tools/call", json!({"name": "get_secret", "arguments": {}})),
    );
    assert_eq!(r["error"]["code"], -32602);
}

#[test]
fn malformed_messages() {
    let t = setup();
    let mut s = server(&t);
    assert_eq!(s.handle_line("{not json").unwrap()["error"]["code"], -32700);
    assert_eq!(s.handle_line("[1,2]").unwrap()["error"]["code"], -32600);
    assert_eq!(
        s.handle_line(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)
            .unwrap()["error"]["code"],
        -32600
    );
}

#[test]
fn no_value_or_exec_tools_and_strict_schemas() {
    let t = setup();
    let mut s = server(&t);
    let r = send(&mut s, modern("tools/list", json!({})));
    for tool in r["result"]["tools"].as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        for bad in [
            "get_secret",
            "read",
            "reveal",
            "value",
            "exec",
            "run",
            "shell",
            "command",
        ] {
            assert!(!name.contains(bad), "forbidden tool name {name}");
        }
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false, "{name}");
        assert!(tool["annotations"].is_object());
    }
}

#[test]
fn search_is_metadata_only_and_policy_filtered() {
    let t = setup();
    let mut s = server(&t);
    let r = call(&mut s, "secrets_search", json!({"query": "acme"}));
    assert_eq!(r["isError"], false, "{r}");
    let txt = r["structuredContent"].to_string();
    assert!(txt.contains(DEV_REF), "{txt}");
    assert!(!txt.contains(PROD_REF), "production must be hidden: {txt}");
    // no count of what was filtered: a count is an existence oracle
    assert!(r["structuredContent"].get("hidden_by_policy").is_none());
    assert_eq!(r["content"][0]["type"], "text");
}

#[test]
fn describe_respects_policy() {
    let t = setup();
    let mut s = server(&t);
    let r = call(&mut s, "secrets_describe", json!({"ref": DEV_REF}));
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["ref"], DEV_REF);
    assert!(r["structuredContent"].get("value").is_none());
    let r = call(&mut s, "secrets_describe", json!({"ref": PROD_REF}));
    assert_eq!(r["isError"], true);
    assert!(
        r["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .starts_with("denied")
    );
}

#[test]
fn invalid_arguments_rejected() {
    let t = setup();
    let mut s = server(&t);
    let r = call(
        &mut s,
        "secrets_describe",
        json!({"ref": DEV_REF, "include_value": true}),
    );
    assert_eq!(r["isError"], true);
    assert!(
        r["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("invalid arguments")
    );
    let r = call(&mut s, "secrets_search", json!({}));
    assert_eq!(r["isError"], true);
}

#[test]
fn unauthenticated_and_revoked_sessions_denied() {
    let t = setup();
    let mut s = Server::new(t.home.clone(), None);
    let r = call(&mut s, "secrets_search", json!({"query": "acme"}));
    assert_eq!(r["isError"], true);
    assert!(
        r["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("no AEGIS session")
    );
    let mut s = Server::new(
        t.home.clone(),
        Some(Zeroizing::new("aegis_st_forged".into())),
    );
    assert_eq!(
        call(&mut s, "secrets_search", json!({"query": "acme"}))["isError"],
        true
    );
    let reg = Registry::open(&t.home).unwrap();
    let sess = session::authenticate(&reg, &t.token).unwrap();
    session::revoke(&reg, &sess.id).unwrap();
    let mut s = server(&t);
    assert_eq!(
        call(&mut s, "secrets_search", json!({"query": "acme"}))["isError"],
        true
    );
}

#[test]
fn scoped_session_sees_less() {
    let t = setup();
    let reg = Registry::open(&t.home).unwrap();
    let scoped = session::create(
        &reg,
        PrincipalKind::Agent,
        "claude-code",
        3600,
        Scope {
            environments: vec!["staging".into()],
            ..Default::default()
        },
        "admin",
        None,
    )
    .unwrap();
    let mut s = Server::new(
        t.home.clone(),
        Some(Zeroizing::new(scoped.token.to_string())),
    );
    let r = call(&mut s, "secrets_describe", json!({"ref": DEV_REF}));
    assert_eq!(r["isError"], true);
}

#[test]
fn output_guard_withholds_credentials() {
    let (v, err) = aegis_mcp::guard_output(json!({"note": format!("leak {CANARY_DEV}")}), false);
    assert!(err);
    assert!(!v.to_string().contains(CANARY_DEV));
    let (v, err) = aegis_mcp::guard_output(json!({"k": "AKIAIOSFODNN7EXAMPLE"}), false);
    assert!(err, "{v}");
    let (_, err) = aegis_mcp::guard_output(json!({"big": "x".repeat(300_000)}), false);
    assert!(err);
    let (v, err) = aegis_mcp::guard_output(json!({"ok": "DATABASE_URL"}), false);
    assert!(!err && v["ok"] == "DATABASE_URL");
}

#[test]
fn access_request_flow() {
    let t = setup();
    let reg = Registry::open(&t.home).unwrap();
    let m: aegis_core::services::ServiceManifest = serde_json::from_value(json!({
        "version": 1, "name": "llm", "base_url": "https://api.example.com", "environment": "development",
        "credential": {"ref": DEV_REF, "scheme": "bearer"},
        "operations": {"models": {"method": "GET", "path": "/v1/models"}}
    }))
    .unwrap();
    aegis_core::services::apply(&reg, &m).unwrap();
    let mut s = server(&t);
    let r = call(
        &mut s,
        "secrets_request_access",
        json!({"target_kind": "service", "target": "llm", "operation": "service.invoke", "environment": "development", "reason": "summarize docs"}),
    );
    assert_eq!(
        r["isError"], true,
        "a service request must name the operation: {r}"
    );
    let r = call(
        &mut s,
        "secrets_request_access",
        json!({"target_kind": "service", "target": "llm", "operation": "service.invoke", "service_operation": "nope", "environment": "development", "reason": "x"}),
    );
    assert_eq!(r["isError"], true, "unknown operation: {r}");
    let r = call(
        &mut s,
        "secrets_request_access",
        json!({"target_kind": "service", "target": "llm", "operation": "service.invoke", "service_operation": "models", "environment": "development", "reason": "summarize docs"}),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["request"]["method"], "GET");
    let id = r["structuredContent"]["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = call(&mut s, "secrets_access_status", json!({"request_id": id}));
    assert_eq!(r["structuredContent"]["request"]["status"], "pending");
    let r = call(
        &mut s,
        "secrets_request_access",
        json!({"target_kind": "secret", "target": DEV_REF, "operation": "secret.read", "reason": "x"}),
    );
    assert_eq!(r["isError"], true, "secret.read is not requestable");
    let r = call(
        &mut s,
        "secrets_request_access",
        json!({"target_kind": "secret", "target": PROD_REF, "operation": "runtime.inject", "reason": "x"}),
    );
    assert_eq!(r["isError"], true, "production denied by policy");
}

#[test]
fn invoke_goes_through_gateway_and_never_returns_credential() {
    let t = setup();
    let mock = testkit::start(|r| {
        testkit::Response::json(
            200,
            json!({"echo_auth": r.header("authorization"), "path": r.path}),
        )
    });
    let reg = Registry::open(&t.home).unwrap();
    let m: aegis_core::services::ServiceManifest = serde_json::from_value(json!({
        "version": 1, "name": "llm", "base_url": mock.url(), "environment": "development",
        "allow_private_network": true, "allow_insecure_http": true,
        "credential": {"ref": DEV_REF, "scheme": "bearer"},
        "operations": {"models": {"method": "GET", "path": "/v1/models"}}
    }))
    .unwrap();
    aegis_core::services::apply(&reg, &m).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();
    let gw = aegis_gateway::server::Gateway::new(aegis_gateway::server::GatewayConfig {
        home: t.home.clone(),
        allow_weak_isolation: true,
        allowed_uids: vec![],
        max_connections: 4,
        shared_socket: false,
    })
    .unwrap();
    let sock = t.home.socket_path();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let s2 = sock.clone();
    rt.spawn(async move {
        gw.serve(&s2, async {
            let _ = rx.await;
        })
        .await
        .unwrap()
    });
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut s = server(&t);
    let r = call(&mut s, "services_list", json!({}));
    assert_eq!(r["structuredContent"]["services"][0]["name"], "llm", "{r}");
    let r = call(
        &mut s,
        "services_invoke",
        json!({"service": "llm", "operation": "models"}),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["status"], 200);
    assert_eq!(
        mock.requests()[0].header("authorization"),
        Some(format!("Bearer {CANARY_DEV}").as_str())
    );
    let _ = tx.send(());
    // audit: MCP calls recorded, no canary anywhere in the chain
    let events = aegis_core::audit::query(&reg, &Default::default()).unwrap();
    assert!(events.iter().any(|e| e.action == "mcp.services_invoke"));
    assert!(events.iter().any(|e| e.action == "service.invoke"));
    let dump = serde_json::to_string(&events).unwrap();
    assert!(!dump.contains(CANARY_DEV));
}

/// Connect mode (ADR 0014): the MCP process never opens AEGIS_HOME; the gateway executes the
/// tools with `aegis_mcp::execute_tool`, and `require_isolation` stops local-mode servers.
#[test]
fn connect_mode_forwards_tools_and_require_isolation_stops_local_mode() {
    let t = setup();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let sock = t.home.socket_path();
    let (home, s3) = (t.home.clone(), sock.clone());
    let gw = aegis_gateway::server::Gateway::new(aegis_gateway::server::GatewayConfig {
        home: t.home.clone(),
        allow_weak_isolation: true,
        allowed_uids: vec![],
        max_connections: 4,
        shared_socket: false,
    })
    .unwrap()
    .with_tool_handler(std::sync::Arc::new(move |token, tool, args| {
        aegis_mcp::execute_tool(home.clone(), s3.clone(), token, tool, args)
    }));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let s2 = sock.clone();
    rt.spawn(async move {
        gw.serve(&s2, async {
            let _ = rx.await;
        })
        .await
        .unwrap()
    });
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut remote = Server::connect(sock.clone(), Some(Zeroizing::new(t.token.clone())));
    let r = call(&mut remote, "secrets_search", json!({"query": "llm"}));
    assert_eq!(r["isError"], false, "{r}");
    assert!(r.to_string().contains(DEV_REF), "{r}");
    let r = call(&mut remote, "secrets_describe", json!({"ref": PROD_REF}));
    assert_eq!(
        r["isError"], true,
        "production stays denied through the gateway: {r}"
    );
    let r = send(
        &mut remote,
        modern(
            "tools/call",
            json!({"name": "no_such_tool", "arguments": {}}),
        ),
    );
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Unknown tool")
    );
    let mut bad = Server::connect(sock.clone(), Some(Zeroizing::new("aegis_s_bogus".into())));
    assert_eq!(
        call(&mut bad, "secrets_search", json!({"query": "llm"}))["isError"],
        true
    );

    // with require_isolation, a local-mode server (same user, opens AEGIS_HOME) refuses
    let reg = Registry::open(&t.home).unwrap();
    aegis_core::policy::apply(&reg, &format!("require_isolation: true\n{POLICY}"), "admin")
        .unwrap();
    let mut local = server(&t);
    let r = call(&mut local, "secrets_search", json!({"query": "llm"}));
    assert_eq!(r["isError"], true);
    assert!(r.to_string().contains("separate-user"), "{r}");
    // and the gateway refuses this caller too, because it has the gateway's own UID
    let r = call(&mut remote, "secrets_search", json!({"query": "llm"}));
    assert_eq!(r["isError"], true);
    assert!(r.to_string().contains("separate-user"), "{r}");
    let _ = tx.send(());
}

/// Per-object filtering (1.1.0 §8): a session scoped to one project must not learn about
/// other projects through a shared reference, and literal manifest values never leave.
fn two_project_lab() -> (T, String) {
    let t = setup();
    let root = t._d.path().join("code");
    for (p, extra) in [
        (
            "proj-a",
            "  FEATURE_SALT: { value: \"literal-salt-9f8e7d\" }\n",
        ),
        ("proj-b", ""),
    ] {
        std::fs::create_dir_all(root.join(p)).unwrap();
        std::fs::write(
            root.join(p).join("aegis.yaml"),
            format!(
                "version: 1\nproject: {p}\nenvironment: development\nconfiguration:\n  LLM_KEY:\n    ref: {DEV_REF}\n  PORT: {{ value: 8080, type: port }}\n{extra}"
            ),
        )
        .unwrap();
    }
    let mut reg = Registry::open(&t.home).unwrap();
    aegis_core::discovery::add_root(&reg, &root, &[], false).unwrap();
    aegis_core::ops::scan(&t.home, &mut reg, false, None, None).unwrap();
    // both projects use the acme namespace; a human shared it with them (ADR 0016)
    for p in ["proj-a", "proj-b"] {
        aegis_core::grants::share(&reg, "acme", p, "admin").unwrap();
    }
    let s = session::create(
        &reg,
        PrincipalKind::Agent,
        "claude-scoped",
        3600,
        Scope {
            projects: vec!["proj-a".into()],
            environments: vec!["development".into()],
            ..Default::default()
        },
        "admin",
        None,
    )
    .unwrap();
    (t, s.token.to_string())
}

#[test]
fn shared_references_do_not_reveal_out_of_scope_projects() {
    let (t, token) = two_project_lab();
    let mut s = Server::new(t.home.clone(), Some(Zeroizing::new(token)));
    let r = call(&mut s, "secrets_describe", json!({"ref": DEV_REF}));
    assert_eq!(
        r["isError"], false,
        "a ref used by an in-scope project is describable: {r}"
    );
    let raw = r.to_string();
    assert!(raw.contains("proj-a"), "{raw}");
    assert!(
        !raw.contains("proj-b"),
        "describe leaked an out-of-scope project: {raw}"
    );
    let r = call(&mut s, "secrets_dependencies", json!({"ref": DEV_REF}));
    assert_eq!(r["isError"], false, "{r}");
    assert!(
        !r.to_string().contains("proj-b"),
        "dependencies leaked: {r}"
    );
    let r = call(&mut s, "secrets_dependencies", json!({"project": "proj-b"}));
    assert_eq!(r["isError"], true, "{r}");
    let r = call(
        &mut s,
        "secrets_validate_env",
        json!({"project": "proj-b", "environment": "development"}),
    );
    assert_eq!(r["isError"], true, "{r}");
    let r = call(&mut s, "secrets_search", json!({"query": "LLM_KEY"}));
    assert!(!r.to_string().contains("proj-b"), "search leaked: {r}");
}

#[test]
fn literal_manifest_values_are_not_returned() {
    let (t, token) = two_project_lab();
    let mut s = Server::new(t.home.clone(), Some(Zeroizing::new(token)));
    let r = call(
        &mut s,
        "secrets_validate_env",
        json!({"project": "proj-a", "environment": "development"}),
    );
    assert_eq!(r["isError"], false, "{r}");
    let raw = r.to_string();
    assert!(raw.contains("FEATURE_SALT"), "{raw}");
    assert!(
        !raw.contains("literal-salt-9f8e7d"),
        "literal value returned: {raw}"
    );
}

#[test]
fn an_agent_prepares_a_secret_without_its_value() {
    let t = setup();
    let mut s = server(&t);
    let new = "aegis://acme/development/stripe/api-key";
    let ask = |target: &str| json!({"target_kind": "secret", "target": target, "operation": "secret.write", "reason": "the checkout tests"});
    let r = call(&mut s, "secrets_request_access", ask(new));
    assert_eq!(r["isError"], false, "{r}");
    let c = &r["structuredContent"];
    assert_eq!(c["request"]["status"], "pending");
    assert!(
        c["next"].as_str().unwrap().contains("aegis owner fill"),
        "{c}"
    );
    let id = c["request"]["id"].as_str().unwrap().to_string();
    // production, and a value smuggled in the call, are refused
    let r = call(
        &mut s,
        "secrets_request_access",
        ask("aegis://acme/production/stripe/api-key"),
    );
    assert_eq!(r["isError"], true, "{r}");
    let mut with_value = ask(new);
    with_value["value"] = json!("synthetic");
    let r = call(&mut s, "secrets_request_access", with_value);
    assert_eq!(r["isError"], true, "{r}");
    // the owner stores the value; the agent sees it is there
    for k in aegis_core::runtime::AGENT_MARKERS {
        // SAFETY: only this test binary's own environment.
        unsafe { std::env::remove_var(k) };
    }
    let reg = Registry::open(&t.home).unwrap();
    let v = Vault::unlock(&t.home).unwrap();
    aegis_core::admin::put_secret(
        &reg,
        &v,
        new,
        &SecretValue::from_str_value(CANARY_DEV),
        None,
        None,
        aegis_core::admin::Via::Cli,
    )
    .unwrap();
    let r = call(&mut s, "secrets_access_status", json!({"request_id": id}));
    assert_eq!(
        r["structuredContent"]["request"]["status"], "approved",
        "{r}"
    );
}

#[test]
fn requests_that_no_approval_could_help_are_refused_with_the_way_out() {
    let t = setup();
    let mut s = server(&t);
    let inject = json!({"target_kind": "secret", "target": DEV_REF, "operation": "runtime.inject", "reason": "tests"});
    let r = call(&mut s, "secrets_request_access", inject.clone());
    assert_eq!(r["isError"], true, "{r}");
    assert!(r.to_string().contains("aegis owner allow"), "{r}");
    let reg = Registry::open(&t.home).unwrap();
    assert!(session::list_requests(&reg, None, None).unwrap().is_empty());
    // with a rule that asks for approval, the request is real; the rule may name a project
    aegis_core::policy::apply(
        &reg,
        &format!("{POLICY}  - id: inject\n    effect: allow\n    principals: [{{kind: agent}}]\n    operations: [runtime.inject]\n    environments: [development]\n    projects: [acme]\n    require_approval: true\n"),
        "admin",
    )
    .unwrap();
    let r = call(&mut s, "secrets_request_access", inject);
    assert_eq!(r["isError"], false, "{r}");
}

#[test]
fn a_renewed_token_file_is_used_without_a_restart() {
    use std::os::unix::fs::PermissionsExt;
    let t = setup();
    let reg = Registry::open(&t.home).unwrap();
    let file = t._d.path().join("claude-code.token");
    let write = |token: &str| {
        std::fs::write(&file, token).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    let mut s = Server::new(t.home.clone(), None).with_token_file(file.clone());
    let status = |s: &mut Server| call(s, "secrets_access_status", json!({}));
    let r = status(&mut s);
    assert!(r.to_string().contains("aegis client add"), "{r}");
    let (first, _) = session::issue_client(&reg, "claude-code", 3600, "admin").unwrap();
    write(&first.token);
    assert_eq!(status(&mut s)["isError"], false);
    reg.conn()
        .execute("UPDATE sessions SET expires_at='2000-01-01T00:00:00Z'", [])
        .unwrap();
    let r = status(&mut s);
    assert!(r.to_string().contains("aegis client renew"), "{r}");
    let (second, _) = session::issue_client(&reg, "claude-code", 3600, "admin").unwrap();
    write(&second.token);
    let r = status(&mut s);
    assert_eq!(r["isError"], false, "{r}");
    // a file others can read is not used
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(status(&mut s).to_string().contains("chmod 600"));
}
