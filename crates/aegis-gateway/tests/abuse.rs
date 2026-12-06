//! Gateway abuse tests (THREAT_MODEL T19–T29). All traffic goes to an in-process mock on
//! loopback; the canary credential must never reach the agent.

use aegis_core::paths::AegisHome;
use aegis_core::providers::testkit::{self, Recorded, Response};
use aegis_core::registry::Registry;
use aegis_core::registry::model::PrincipalKind;
use aegis_core::secret::SecretValue;
use aegis_core::services::ServiceManifest;
use aegis_core::session::{self, Scope};
use aegis_core::vault::{KeyBackend, Vault};
use aegis_gateway::client;
use aegis_gateway::server::{Gateway, GatewayConfig};
use aegis_gateway::{InvokeRequest, InvokeResponse, PlaneRequest, PlaneResponse};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

const CANARY: &str = "AEGIS-CANARY-gw7Hq2LmZx9Pk";
const REF: &str = "aegis://acme/development/mock/token";

const POLICY: &str = r#"
version: 1
default: deny
rules:
  - id: agents-invoke-mock
    effect: allow
    principals: [{kind: agent, name: "test-*"}]
    operations: [service.invoke, inventory.read]
    environments: [development]
    services: ["mock", "mock-*"]
"#;

struct Env {
    _dir: tempfile::TempDir,
    home: AegisHome,
    socket: PathBuf,
    token: String,
    mock: testkit::MockServer,
    rt: tokio::runtime::Runtime,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

fn echo(r: &Recorded) -> Response {
    match r.path.as_str() {
        p if p.starts_with("/redirect") => Response {
            status: 302,
            headers: vec![(
                "location".into(),
                "http://169.254.169.254/latest/meta-data".into(),
            )],
            body: vec![],
        },
        p if p.starts_with("/big") => Response {
            status: 200,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: vec![b'x'; 64 * 1024],
        },
        p if p.starts_with("/leak-headers") => Response {
            status: 200,
            headers: vec![
                ("content-type".into(), "text/plain".into()),
                ("x-request-id".into(), format!("id-{CANARY}")),
                ("set-cookie".into(), "session=abc".into()),
                ("www-authenticate".into(), "Bearer".into()),
            ],
            body: b"ok".to_vec(),
        },
        _ => Response::json(
            200,
            serde_json::json!({
                "path": r.path,
                "method": r.method,
                "auth": r.header("authorization"),
                "auth_b64": r.header("authorization").map(|a| { use base64::Engine; base64::engine::general_purpose::STANDARD.encode(a) }),
                "host": r.header("host"),
                "body": String::from_utf8_lossy(&r.body),
            }),
        ),
    }
}

fn manifest(name: &str, base_url: &str, private: bool, extra: &str) -> ServiceManifest {
    let rpm = if name == "mock-limited" { 3 } else { 600 };
    let y = format!(
        r#"
version: 1
name: {name}
base_url: "{base_url}"
environment: development
allow_private_network: {private}
allow_insecure_http: true
credential: {{ ref: "{REF}", scheme: bearer }}
limits: {{ requests_per_minute: {rpm}, max_request_bytes: 1024, max_response_bytes: 16384 }}
operations:
  get_item:
    method: GET
    path: /items/{{id}}
    params: {{ id: "^[a-z0-9-]{{1,32}}$" }}
    query: [limit]
    headers: [x-trace]
  create:
    method: POST
    path: /items
    body: json
  redirect: {{ method: GET, path: /redirect }}
  big: {{ method: GET, path: /big }}
  leak_headers: {{ method: GET, path: /leak-headers }}
{extra}"#
    );
    serde_norway::from_str(&y).unwrap()
}

fn setup() -> Env {
    let dir = tempfile::Builder::new()
        .prefix("agw")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(dir.path().join("h"));
    Vault::init(&home, KeyBackend::File).unwrap();
    let vault = Vault::unlock(&home).unwrap();
    let reg = Registry::open(&home).unwrap();
    aegis_core::secrets::put_value(
        &reg,
        &vault,
        REF,
        &SecretValue::from_str_value(CANARY),
        "test",
        None,
    )
    .unwrap();
    aegis_core::policy::apply(&reg, POLICY, "admin").unwrap();
    let mock = testkit::start(echo);
    aegis_core::services::apply(&reg, &manifest("mock", &mock.url(), true, "")).unwrap();
    aegis_core::services::apply(&reg, &manifest("mock-public-only", &mock.url(), false, ""))
        .unwrap();
    aegis_core::services::apply(&reg, &manifest("mock-limited", &mock.url(), true, "")).unwrap();
    let issued = session::create(
        &reg,
        PrincipalKind::Agent,
        "test-agent",
        3600,
        Scope::default(),
        "admin",
        None,
    )
    .unwrap();
    let token = issued.token.to_string();
    let socket = home.socket_path();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let gw = Gateway::new(GatewayConfig {
        home: home.clone(),
        allow_weak_isolation: true,
        allowed_uids: vec![],
        max_connections: 16,
        shared_socket: false,
    })
    .unwrap()
    .with_tool_handler(std::sync::Arc::new(|token, tool, args| {
        Ok(serde_json::json!({"tool": tool, "args": args, "token_len": token.len()}))
    }));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let sock = socket.clone();
    rt.spawn(async move {
        gw.serve(&sock, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Env {
        _dir: dir,
        home,
        socket,
        token,
        mock,
        rt,
        stop: Some(tx),
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        if let Some(t) = self.stop.take() {
            let _ = t.send(());
        }
        let _ = &self.rt;
    }
}

impl Env {
    fn req(&self, op: &str) -> InvokeRequest {
        InvokeRequest {
            session_token: self.token.clone(),
            service: "mock".into(),
            operation: op.into(),
            ..Default::default()
        }
    }
    fn call(&self, r: &InvokeRequest) -> InvokeResponse {
        let resp = client::invoke(&self.socket, r, Duration::from_secs(20)).unwrap();
        let raw = serde_json::to_string(&resp).unwrap();
        assert!(!raw.contains(CANARY), "canary leaked to the agent: {raw}");
        assert!(!raw.contains("gw7Hq2LmZx9Pk"));
        resp
    }
}

fn code(r: &InvokeResponse) -> &str {
    r.error.as_ref().map(|e| e.code.as_str()).unwrap_or("")
}

#[test]
fn brokered_call_attaches_credential_and_scrubs_reflection() {
    let e = setup();
    let mut r = e.req("get_item");
    r.path_params = BTreeMap::from([("id".into(), "abc-1".into())]);
    r.query = BTreeMap::from([("limit".into(), "5".into())]);
    r.headers = BTreeMap::from([("X-Trace".into(), "t1".into())]);
    let resp = e.call(&r);
    assert!(resp.ok, "{resp:?}");
    assert_eq!(resp.status, Some(200));
    let j = resp.json.unwrap();
    assert_eq!(j["path"], "/items/abc-1?limit=5");
    // The upstream received the real credential...
    let seen = e.mock.requests();
    assert_eq!(
        seen.last().unwrap().header("authorization"),
        Some(format!("Bearer {CANARY}").as_str())
    );
    assert_eq!(seen.last().unwrap().header("x-trace"), Some("t1"));
    // ...but the reflected value (raw and base64) was scrubbed for the agent.
    assert!(j["auth"].as_str().unwrap().contains("[REDACTED:aegis]"));
    assert!(resp.redactions >= 1);
}

#[test]
fn path_traversal_and_injection_rejected() {
    let e = setup();
    for bad in [
        "../admin",
        "..",
        "a/b",
        "a%2fb",
        "x y",
        "abc\r\nHost: evil",
        "ABC",
        "a?b=c",
        "a#b",
    ] {
        let mut r = e.req("get_item");
        r.path_params = BTreeMap::from([("id".into(), bad.into())]);
        let resp = e.call(&r);
        assert!(
            !resp.ok && code(&resp) == "invalid_request",
            "{bad}: {resp:?}"
        );
    }
    let mut r = e.req("get_item");
    r.path_params = BTreeMap::from([("id".into(), "ok".into()), ("other".into(), "x".into())]);
    assert_eq!(code(&e.call(&r)), "invalid_request");
    assert!(
        e.mock.requests().is_empty(),
        "no request may reach upstream"
    );
}

#[test]
fn header_and_query_allowlists_enforced() {
    let e = setup();
    for (k, v) in [
        ("Host", "evil.example"),
        ("Authorization", "Bearer x"),
        ("Transfer-Encoding", "chunked"),
        ("X-Forwarded-For", "1.2.3.4"),
        ("X-Other", "1"),
    ] {
        let mut r = e.req("get_item");
        r.path_params = BTreeMap::from([("id".into(), "a".into())]);
        r.headers = BTreeMap::from([(k.into(), v.into())]);
        assert_eq!(code(&e.call(&r)), "invalid_request", "{k}");
    }
    let mut r = e.req("get_item");
    r.path_params = BTreeMap::from([("id".into(), "a".into())]);
    r.headers = BTreeMap::from([("x-trace".into(), "a\r\nX-Injected: 1".into())]);
    assert_eq!(code(&e.call(&r)), "invalid_request");
    let mut r = e.req("get_item");
    r.path_params = BTreeMap::from([("id".into(), "a".into())]);
    r.query = BTreeMap::from([("url".into(), "http://169.254.169.254/".into())]);
    assert_eq!(code(&e.call(&r)), "invalid_request");
    assert!(e.mock.requests().is_empty());
}

#[test]
fn undeclared_operation_and_unknown_service_denied() {
    let e = setup();
    assert_eq!(code(&e.call(&e.req("delete_everything"))), "not_found");
    // an unknown service is answered like one outside the session's reach (no enumeration)
    let mut r = e.req("get_item");
    r.service = "unknown".into();
    let resp = e.call(&r);
    assert_eq!(code(&resp), "denied");
    assert_eq!(
        resp.error.unwrap().message,
        "service 'unknown' is not available to this session"
    );
    let mut r = e.req("get_item");
    r.service = "../etc".into();
    assert_eq!(code(&e.call(&r)), "invalid_request");
}

#[test]
fn private_destination_blocked_without_test_flag() {
    let e = setup();
    let mut r = e.req("get_item");
    r.service = "mock-public-only".into();
    r.path_params = BTreeMap::from([("id".into(), "a".into())]);
    let resp = e.call(&r);
    assert_eq!(code(&resp), "denied", "{resp:?}");
    assert!(e.mock.requests().is_empty());
}

#[test]
fn redirects_not_followed_and_location_dropped() {
    let e = setup();
    let resp = e.call(&e.req("redirect"));
    assert_eq!(resp.status, Some(302));
    assert!(!resp.ok);
    assert!(!resp.headers.contains_key("location"));
    assert_eq!(e.mock.requests().len(), 1);
}

#[test]
fn response_headers_filtered_and_scrubbed() {
    let e = setup();
    let resp = e.call(&e.req("leak_headers"));
    assert!(resp.ok);
    assert!(!resp.headers.contains_key("set-cookie"));
    assert!(!resp.headers.contains_key("www-authenticate"));
    assert!(resp.headers["x-request-id"].contains("[REDACTED:aegis]"));
}

#[test]
fn size_limits_enforced() {
    let e = setup();
    let mut r = e.req("create");
    r.body = Some(serde_json::json!({"data": "x".repeat(4096)}));
    assert_eq!(code(&e.call(&r)), "too_large");
    assert_eq!(code(&e.call(&e.req("big"))), "too_large");
    let mut r = e.req("redirect");
    r.body = Some(serde_json::json!({}));
    assert_eq!(code(&e.call(&r)), "invalid_request");
}

#[test]
fn invalid_expired_and_revoked_sessions_denied() {
    let e = setup();
    let mut r = e.req("redirect");
    r.session_token = "aegis_st_forged".into();
    assert_eq!(code(&e.call(&r)), "denied");
    let reg = Registry::open(&e.home).unwrap();
    let s = session::authenticate(&reg, &e.token).unwrap();
    session::revoke(&reg, &s.id).unwrap();
    assert_eq!(code(&e.call(&e.req("redirect"))), "denied");
    let expired = session::create(
        &reg,
        PrincipalKind::Agent,
        "test-agent",
        3600,
        Scope::default(),
        "admin",
        None,
    )
    .unwrap();
    rusqlite::Connection::open(e.home.db_path())
        .unwrap()
        .execute(
            "UPDATE sessions SET expires_at='2020-01-01T00:00:00Z' WHERE id=?1",
            [&expired.session.id],
        )
        .unwrap();
    let mut r = e.req("redirect");
    r.session_token = expired.token.to_string();
    assert_eq!(code(&e.call(&r)), "denied");
    // a principal not covered by policy
    let other = session::create(
        &reg,
        PrincipalKind::Agent,
        "rogue",
        3600,
        Scope::default(),
        "admin",
        None,
    )
    .unwrap();
    let mut r = e.req("redirect");
    r.session_token = other.token.to_string();
    assert_eq!(code(&e.call(&r)), "denied");
    assert!(e.mock.requests().is_empty());
}

#[test]
fn session_scope_restricts_services() {
    let e = setup();
    let reg = Registry::open(&e.home).unwrap();
    let scoped = session::create(
        &reg,
        PrincipalKind::Agent,
        "test-agent",
        3600,
        Scope {
            services: vec!["other".into()],
            ..Default::default()
        },
        "admin",
        None,
    )
    .unwrap();
    let mut r = e.req("redirect");
    r.session_token = scoped.token.to_string();
    assert_eq!(code(&e.call(&r)), "denied");
}

#[test]
fn rate_limit_applies_per_session() {
    let e = setup();
    let mut last = None;
    for _ in 0..5 {
        let mut r = e.req("redirect");
        r.service = "mock-limited".into();
        last = Some(e.call(&r));
    }
    assert_eq!(code(last.as_ref().unwrap()), "rate_limited");
    assert!(e.mock.requests().len() <= 3);
}

#[test]
fn malformed_and_unknown_field_requests_rejected() {
    use std::io::{BufRead, BufReader, Write};
    let e = setup();
    for payload in [
        "not json\n",
        "{\"session_token\":\"x\",\"service\":\"mock\",\"operation\":\"redirect\",\"url\":\"http://evil\"}\n",
        "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
    ] {
        let mut s = std::os::unix::net::UnixStream::connect(&e.socket).unwrap();
        s.write_all(payload.as_bytes()).unwrap();
        let mut out = String::new();
        BufReader::new(s).read_line(&mut out).unwrap();
        let r: InvokeResponse = serde_json::from_str(&out).unwrap();
        assert_eq!(code(&r), "invalid_request", "{payload}");
    }
}

#[test]
fn socket_is_private_and_audit_has_no_secret() {
    use std::os::unix::fs::PermissionsExt;
    let e = setup();
    let mode = std::fs::metadata(&e.socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let mut r = e.req("get_item");
    r.path_params = BTreeMap::from([("id".into(), "abc".into())]);
    e.call(&r);
    let reg = Registry::open(&e.home).unwrap();
    let events = aegis_core::audit::query(&reg, &Default::default()).unwrap();
    assert!(events.iter().any(|ev| ev.action == "service.invoke"));
    let dump = serde_json::to_string(&events).unwrap();
    assert!(!dump.contains(CANARY));
    assert!(aegis_core::audit::verify_chain(&reg).is_ok());
}

#[test]
fn running_gateway_follows_a_key_rotation() {
    // Regression (1.1.0 audit, P0 rotation): a gateway started before `key rotate` +
    // `key retire` kept the old identity in memory and could no longer read credentials.
    let e = setup();
    let mut r = e.req("get_item");
    r.path_params = BTreeMap::from([("id".into(), "abc-1".into())]);
    assert!(e.call(&r).ok);
    let mut v = Vault::unlock(&e.home).unwrap();
    v.rotate().unwrap();
    v.retire_old_identities().unwrap();
    let resp = e.call(&r);
    assert!(resp.ok, "{resp:?}");
    assert_eq!(
        e.mock.requests().last().unwrap().header("authorization"),
        Some(format!("Bearer {CANARY}").as_str())
    );
}

// ------------------------------------------------------------------ agent plane (ADR 0014)

impl Env {
    fn plane(&self, r: &PlaneRequest) -> PlaneResponse {
        let resp = client::plane(&self.socket, r, Duration::from_secs(20)).unwrap();
        let raw = serde_json::to_string(&resp).unwrap();
        assert!(!raw.contains(CANARY), "canary leaked to the agent: {raw}");
        resp
    }
    fn tool(&self, name: &str) -> PlaneResponse {
        self.plane(&PlaneRequest::Tool {
            session_token: self.token.clone(),
            tool: name.into(),
            arguments: serde_json::json!({"query": "x"}),
        })
    }
    fn run(&self) -> PlaneResponse {
        self.plane(&PlaneRequest::Run {
            session_token: self.token.clone(),
            project: "acme".into(),
            profile: "test".into(),
            environment: "development".into(),
            argv: vec![],
        })
    }
}

fn plane_code(r: &PlaneResponse) -> &str {
    r.error.as_ref().map(|e| e.code.as_str()).unwrap_or("")
}

#[test]
fn hello_reports_same_user_and_the_session() {
    let e = setup();
    let r = e.plane(&PlaneRequest::Hello {
        session_token: Some(e.token.clone()),
    });
    assert!(r.ok);
    let h = r.result.unwrap();
    assert_eq!(
        h["isolation"], "same-user",
        "a caller with the gateway's UID is never isolated"
    );
    assert_eq!(h["gateway_uid"], h["peer_uid"]);
    assert_eq!(h["session"]["valid"], true);
    assert_eq!(h["session"]["principal"], "test-agent");
    assert_eq!(h["require_isolation"], false);
    let r = e.plane(&PlaneRequest::Hello {
        session_token: Some("aegis_s_bogus".into()),
    });
    assert_eq!(r.result.unwrap()["session"]["valid"], false);
}

#[test]
fn tool_calls_reach_the_handler_and_unapproved_runs_are_denied() {
    let e = setup();
    let r = e.tool("secrets_search");
    assert!(r.ok, "{r:?}");
    assert_eq!(r.result.unwrap()["tool"], "secrets_search");
    let r = e.run();
    assert!(!r.ok);
    assert_eq!(plane_code(&r), "denied");
    assert!(r.error.unwrap().message.contains("not approved"));
    // an invalid token never reaches a profile lookup
    let r = e.plane(&PlaneRequest::Run {
        session_token: "aegis_s_bogus".into(),
        project: "acme".into(),
        profile: "test".into(),
        environment: "development".into(),
        argv: vec![],
    });
    assert!(!r.ok);
}

#[test]
fn malformed_plane_requests_are_rejected() {
    let e = setup();
    for raw in [
        r#"{"kind":"admin","op":"session.create"}"#,
        r#"{"kind":"tool","session_token":"t","tool":"x","arguments":{},"extra":1}"#,
        r#"{"kind":"run"}"#,
    ] {
        use std::io::{BufRead, BufReader, Write};
        let mut s = std::os::unix::net::UnixStream::connect(&e.socket).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        s.write_all(b"\n").unwrap();
        let mut out = String::new();
        BufReader::new(s).read_line(&mut out).unwrap();
        let r: PlaneResponse = serde_json::from_str(&out).unwrap();
        assert!(!r.ok);
        assert_eq!(plane_code(&r), "invalid_request", "{raw}");
    }
}

#[test]
fn require_isolation_refuses_every_same_user_request() {
    let e = setup();
    let reg = Registry::open(&e.home).unwrap();
    aegis_core::policy::apply(&reg, &format!("require_isolation: true\n{POLICY}"), "admin")
        .unwrap();
    let r = e.call(&InvokeRequest {
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    });
    assert_eq!(code(&r), "denied", "{r:?}");
    assert!(r.error.unwrap().message.contains("separate-user"));
    let r = e.tool("secrets_search");
    assert_eq!(plane_code(&r), "denied");
    let r = e.run();
    assert_eq!(plane_code(&r), "denied");
    assert!(r.error.unwrap().message.contains("separate-user"));
    // the diagnostic still answers
    let r = e.plane(&PlaneRequest::Hello {
        session_token: None,
    });
    assert_eq!(r.result.unwrap()["require_isolation"], true);
}

#[test]
fn a_shared_socket_needs_a_directory_only_the_gateway_can_write() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new()
        .prefix("agws")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(dir.path().join("h"));
    Vault::init(&home, KeyBackend::File).unwrap();
    Registry::open(&home).unwrap();
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let gw = Gateway::new(GatewayConfig {
        home: home.clone(),
        allow_weak_isolation: false,
        allowed_uids: vec![65534],
        max_connections: 4,
        shared_socket: true,
    })
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(gw.serve(&open.join("gw.sock"), async {}));
    assert!(r.unwrap_err().message.contains("writable only by it"));
    // 0755, owned by us: accepted, and the socket itself is reachable by other users
    let ok = dir.path().join("ok");
    std::fs::create_dir(&ok).unwrap();
    std::fs::set_permissions(&ok, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sock = ok.join("gw.sock");
    let sock2 = sock.clone();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let rt2 = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()
        .unwrap();
    rt2.spawn(async move {
        gw.serve(&sock2, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o666);
    let _ = tx.send(());
}

#[test]
fn brokered_calls_over_the_agent_plane_keep_the_callers_identity() {
    // services_invoke from a connected MCP server is executed by the gateway with the
    // caller's UID, not handed to the tool handler (which would reconnect as the gateway's
    // own user and lose the caller's isolation).
    let e = setup();
    let r = e.plane(&PlaneRequest::Tool {
        session_token: e.token.clone(),
        tool: "services_invoke".into(),
        arguments: serde_json::json!({"service": "mock", "operation": "get_item", "path_params": {"id": "a1"}}),
    });
    assert!(r.ok, "{r:?}");
    let v = r.result.unwrap();
    assert_eq!(v["status"], 200, "{v}");
    assert!(
        v.get("tool").is_none(),
        "must not go through the tool handler"
    );
    let r = e.plane(&PlaneRequest::Tool {
        session_token: e.token.clone(),
        tool: "services_invoke".into(),
        arguments: serde_json::json!({"service": "mock", "operation": "get_item", "smuggled": 1}),
    });
    assert_eq!(plane_code(&r), "tool_error");
}

// ------------------------------------------------------------------ 1.1.0 §7 gateway

fn apply_service(e: &Env, yaml: &str) {
    let reg = Registry::open(&e.home).unwrap();
    let m: ServiceManifest = serde_norway::from_str(yaml).unwrap();
    aegis_core::services::apply(&reg, &m).unwrap();
}

#[test]
fn invalid_requests_never_read_the_credential() {
    // The credential reference does not exist: a request that violates the contract must
    // fail on the contract, before any credential (or provider) read.
    let e = setup();
    apply_service(
        &e,
        &format!(
            "version: 1\nname: mock-nocred\nbase_url: \"{}\"\nenvironment: development\nallow_private_network: true\nallow_insecure_http: true\ncredential: {{ ref: \"aegis://acme/development/missing/token\", scheme: bearer }}\noperations:\n  get_item: {{ method: GET, path: \"/items/{{id}}\", params: {{ id: \"^[a-z0-9-]{{1,32}}$\" }} }}\n",
            e.mock.url()
        ),
    );
    let bad = |op: &str, params: &[(&str, &str)]| InvokeRequest {
        service: "mock-nocred".into(),
        path_params: params
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..e.req(op)
    };
    for r in [
        bad("get_item", &[("id", "../etc")]),
        bad("get_item", &[]),
        bad("nope", &[]),
        InvokeRequest {
            query: [("x".to_string(), "1".to_string())].into(),
            ..bad("get_item", &[("id", "a1")])
        },
    ] {
        let resp = e.call(&r);
        assert!(
            matches!(code(&resp), "invalid_request" | "not_found"),
            "{resp:?}"
        );
        assert!(
            !resp.error.unwrap().message.contains("missing/token"),
            "the credential lookup ran before validation"
        );
    }
    // a valid request reaches the credential lookup (and fails there)
    let resp = e.call(&bad("get_item", &[("id", "a1")]));
    assert_eq!(code(&resp), "not_found", "{resp:?}");
}

#[test]
fn service_policy_can_allow_reads_and_not_writes() {
    let e = setup();
    let reg = Registry::open(&e.home).unwrap();
    aegis_core::policy::apply(
        &reg,
        r#"version: 1
rules:
  - id: read-only
    effect: allow
    principals: [{kind: agent, name: "test-*"}]
    operations: [service.invoke]
    services: [mock]
    methods: [GET]
    environments: [development]
"#,
        "admin",
    )
    .unwrap();
    let r = e.call(&InvokeRequest {
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    });
    assert!(r.ok, "{r:?}");
    let r = e.call(&InvokeRequest {
        body: Some(serde_json::json!({"a": 1})),
        ..e.req("create")
    });
    assert_eq!(
        code(&r),
        "denied",
        "POST must not be covered by a GET-only rule: {r:?}"
    );
}

#[test]
fn approvals_are_per_operation_and_bound_to_the_manifest() {
    let e = setup();
    let reg = Registry::open(&e.home).unwrap();
    aegis_core::policy::apply(
        &reg,
        &POLICY.replace(
            "services: [\"mock\", \"mock-*\"]",
            "services: [\"mock\", \"mock-*\"]\n    require_approval: true",
        ),
        "admin",
    )
    .unwrap();
    let s = session::authenticate(&reg, &e.token).unwrap();
    let get = InvokeRequest {
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    };
    assert_eq!(code(&e.call(&get)), "denied");
    let ar = session::request_access_for(
        &reg,
        &s,
        "service",
        "mock",
        "service.invoke",
        Some("get_item"),
        Some("development"),
        None,
    )
    .unwrap();
    session::decide(&reg, &ar.id, true, "admin").unwrap();
    assert!(e.call(&get).ok);
    // the approval does not cover another operation
    let create = InvokeRequest {
        body: Some(serde_json::json!({"a": 1})),
        ..e.req("create")
    };
    assert_eq!(code(&e.call(&create)), "denied");
    // re-applying a changed contract invalidates the approval
    aegis_core::services::apply(
        &reg,
        &manifest(
            "mock",
            &e.mock.url(),
            true,
            "  extra: { method: GET, path: /extra }\n",
        ),
    )
    .unwrap();
    assert_eq!(code(&e.call(&get)), "denied");
}

#[test]
fn a_session_revoked_mid_call_gets_nothing_back() {
    let e = setup();
    let slow = testkit::start(|_| {
        std::thread::sleep(Duration::from_millis(800));
        Response::json(200, serde_json::json!({"late": true}))
    });
    apply_service(
        &e,
        &manifest("mock-slow", &slow.url(), true, "").pipe_yaml(),
    );
    let (home, token) = (e.home.clone(), e.token.clone());
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        let reg = Registry::open(&home).unwrap();
        let s = session::authenticate(&reg, &token).unwrap();
        session::revoke(&reg, &s.id).unwrap();
    });
    let r = e.call(&InvokeRequest {
        service: "mock-slow".into(),
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    });
    t.join().unwrap();
    assert_eq!(code(&r), "denied", "{r:?}");
    assert!(r.json.is_none() && r.body.is_none());
    assert_eq!(slow.requests().len(), 1, "the call itself was in flight");
}

#[test]
fn the_deadline_includes_waiting_for_a_concurrency_slot() {
    let e = setup();
    let slow = testkit::start(|_| {
        std::thread::sleep(Duration::from_millis(900));
        Response::json(200, serde_json::json!({"ok": true}))
    });
    let mut m = manifest("mock-one", &slow.url(), true, "");
    m.limits.concurrency = 1;
    m.limits.timeout_ms = 1300;
    let y = m.pipe_yaml();
    apply_service(&e, &y);
    let req = InvokeRequest {
        service: "mock-one".into(),
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    };
    let (sock, r2) = (e.socket.clone(), req.clone());
    let first =
        std::thread::spawn(move || client::invoke(&sock, &r2, Duration::from_secs(20)).unwrap());
    std::thread::sleep(Duration::from_millis(100));
    let second = e.call(&req);
    let first = first.join().unwrap();
    assert!(first.ok, "{first:?}");
    // waited ~800 ms for the slot, then 900 ms upstream: over the 1300 ms budget
    assert_eq!(code(&second), "timeout", "{second:?}");
}

#[test]
fn fragmented_and_encoded_reflections_are_scrubbed() {
    use std::io::{Read, Write};
    let e = setup();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let enc_b64 = {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode(CANARY)
            };
            let pct = CANARY.replace('-', "%2D");
            let parts: Vec<String> = vec![
                "{\"a\":\"AEGIS-CANARY-gw7".into(),
                format!("Hq2LmZx9Pk\",\"b\":\"{enc_b64}\",\"c\":\"{pct}\",\"d\":\""),
                format!(
                    "{}\",\"e\":\"\\u0041EGIS-CANARY-gw7Hq2LmZx9Pk\",\"f\":\"{}\"}}",
                    hex_of(CANARY),
                    hex_of(CANARY).to_uppercase()
                ),
            ];
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n");
            for p in parts {
                let _ = s.write_all(format!("{:x}\r\n{p}\r\n", p.len()).as_bytes());
                let _ = s.flush();
                std::thread::sleep(Duration::from_millis(30));
            }
            let _ = s.write_all(b"0\r\n\r\n");
        }
    });
    apply_service(&e, &manifest("mock-frag", &url, true, "").pipe_yaml());
    let r = e.call(&InvokeRequest {
        service: "mock-frag".into(),
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    });
    assert!(r.ok, "{r:?}");
    assert!(r.redactions >= 4, "{r:?}");
}

fn hex_of(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

trait PipeYaml {
    fn pipe_yaml(&self) -> String;
}
impl PipeYaml for ServiceManifest {
    fn pipe_yaml(&self) -> String {
        serde_norway::to_string(self).unwrap()
    }
}

// ------------------------------------------------ 1.1.0 adversarial audit (rows G9–G14)

fn b64(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// The credential is not recoverable from any base64 run in `text` (decoded at every offset).
fn no_base64_canary(text: &str) {
    use base64::Engine;
    for tok in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))) {
        for start in 0..4.min(tok.len()) {
            let t = tok[start..].trim_end_matches('=');
            let t = &t[..t.len() - t.len() % 4];
            if let Ok(d) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(t) {
                assert!(
                    !String::from_utf8_lossy(&d).contains("gw7Hq2LmZx9Pk"),
                    "credential recoverable from base64 in {text}"
                );
            }
        }
    }
}

#[test]
fn g9_a_reflected_basic_auth_header_is_scrubbed() {
    let e = setup();
    for (name, user) in [("mock-basic", Some("api")), ("mock-basic-nouser", None)] {
        let mut m = manifest(name, &e.mock.url(), true, "");
        m.credential.scheme = aegis_core::services::Scheme::Basic;
        m.credential.username = user.map(str::to_string);
        apply_service(&e, &m.pipe_yaml());
        let r = e.call(&InvokeRequest {
            service: name.into(),
            path_params: [("id".to_string(), "a1".to_string())].into(),
            ..e.req("get_item")
        });
        assert!(r.ok, "{r:?}");
        assert!(r.redactions > 0, "{r:?}");
        let raw = serde_json::to_string(&r).unwrap();
        assert!(!raw.contains(&b64(&format!("{}:{CANARY}", user.unwrap_or("")))));
        no_base64_canary(&raw);
    }
}

#[test]
fn g10_escaped_reflections_outside_parsed_json_are_withheld() {
    let e = setup();
    let srv = testkit::start(|r| {
        let (ct, body) = match r.path.as_str() {
            "/plain" => (
                "text/plain",
                format!("{{\"echo\":\"\\u0041{}\"}}", &CANARY[1..]),
            ),
            "/ndjson" => (
                "application/json",
                format!("{{\"a\":1}}\n{{\"echo\":\"\\u0041{}\"}}\n", &CANARY[1..]),
            ),
            _ => ("text/html", format!("<p>&amp;#65;{}</p>", &CANARY[1..])),
        };
        Response {
            status: 200,
            headers: vec![("content-type".into(), ct.into())],
            body: body.into_bytes(),
        }
    });
    let extra = "  plain: { method: GET, path: /plain }\n  ndjson: { method: GET, path: /ndjson }\n  html: { method: GET, path: /html }\n";
    apply_service(
        &e,
        &manifest("mock-esc", &srv.url(), true, extra).pipe_yaml(),
    );
    for op in ["plain", "ndjson", "html"] {
        let r = e.call(&InvokeRequest {
            service: "mock-esc".into(),
            ..e.req(op)
        });
        assert_eq!(code(&r), "withheld", "{op}: {r:?}");
        assert!(r.body.is_none() && r.json.is_none());
    }
}

#[test]
fn g11_compressed_or_partial_responses_cannot_carry_the_credential() {
    let e = setup();
    // agents cannot ask for compression or ranges
    let reg = Registry::open(&e.home).unwrap();
    for h in ["accept-encoding", "range"] {
        let mut m = manifest("mock-gz", &e.mock.url(), true, "");
        m.operations.get_mut("get_item").unwrap().headers = vec![h.into()];
        assert!(
            aegis_core::services::apply(&reg, &m).is_err(),
            "{h} accepted"
        );
    }
    // an upstream that compresses anyway is refused
    let srv = testkit::start(|_| Response {
        status: 200,
        headers: vec![
            ("content-type".into(), "application/json".into()),
            ("content-encoding".into(), "gzip".into()),
        ],
        body: vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0],
    });
    apply_service(&e, &manifest("mock-gz2", &srv.url(), true, "").pipe_yaml());
    let r = e.call(&InvokeRequest {
        service: "mock-gz2".into(),
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    });
    assert_eq!(code(&r), "withheld", "{r:?}");
}

#[test]
fn g12_a_lower_concurrency_limit_applies_without_a_restart() {
    let e = setup();
    let slow = testkit::start(|_| {
        std::thread::sleep(Duration::from_millis(700));
        Response::json(200, serde_json::json!({"ok": true}))
    });
    let mut m = manifest("mock-conc", &slow.url(), true, "");
    m.limits.concurrency = 4;
    m.limits.timeout_ms = 1100;
    apply_service(&e, &m.pipe_yaml());
    let req = InvokeRequest {
        service: "mock-conc".into(),
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    };
    assert!(e.call(&req).ok);
    m.limits.concurrency = 1;
    apply_service(&e, &m.pipe_yaml());
    let handles: Vec<_> = (0..3)
        .map(|_| {
            let (sock, r) = (e.socket.clone(), req.clone());
            std::thread::spawn(move || client::invoke(&sock, &r, Duration::from_secs(20)).unwrap())
        })
        .collect();
    let codes: Vec<String> = handles
        .into_iter()
        .map(|h| code(&h.join().unwrap()).to_string())
        .collect();
    assert!(codes.iter().any(|c| c == "timeout"), "{codes:?}");
}

#[test]
fn g13_a_policy_tightened_mid_call_discards_the_response() {
    let e = setup();
    let slow = testkit::start(|_| {
        std::thread::sleep(Duration::from_millis(800));
        Response::json(200, serde_json::json!({"late": true}))
    });
    apply_service(
        &e,
        &manifest("mock-slow2", &slow.url(), true, "").pipe_yaml(),
    );
    let home = e.home.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        let reg = Registry::open(&home).unwrap();
        aegis_core::policy::apply(
            &reg,
            &POLICY.replace("\"mock-*\"", "\"mock-other\""),
            "admin",
        )
        .unwrap();
    });
    let r = e.call(&InvokeRequest {
        service: "mock-slow2".into(),
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    });
    t.join().unwrap();
    assert_eq!(code(&r), "denied", "{r:?}");
    assert!(r.json.is_none() && r.body.is_none());
    assert_eq!(slow.requests().len(), 1, "the call itself was in flight");
}

#[test]
fn g14_services_outside_the_scope_cannot_be_mapped() {
    let e = setup();
    let reg = Registry::open(&e.home).unwrap();
    let token = session::create(
        &reg,
        PrincipalKind::Agent,
        "test-scoped",
        3600,
        Scope {
            services: vec!["other".into()],
            ..Default::default()
        },
        "admin",
        None,
    )
    .unwrap()
    .token
    .to_string();
    let msg = |service: &str, op: &str| {
        let r = e.call(&InvokeRequest {
            session_token: token.clone(),
            service: service.into(),
            operation: op.into(),
            ..Default::default()
        });
        r.error.unwrap().message.replace(service, "<s>")
    };
    let a = msg("mock", "nope");
    assert_eq!(
        a,
        msg("mock", "get_item"),
        "missing parameters are reported"
    );
    assert_eq!(a, msg("does-not-exist", "get_item"));
    assert!(e.mock.requests().is_empty());
}

#[test]
fn g14b_an_environment_scoped_session_still_reaches_its_services() {
    // the uniform "not available" pre-check looks at the service dimension only
    let e = setup();
    let reg = Registry::open(&e.home).unwrap();
    let token = session::create(
        &reg,
        PrincipalKind::Agent,
        "test-env",
        3600,
        Scope {
            environments: vec!["development".into()],
            services: vec!["mock".into()],
            ..Default::default()
        },
        "admin",
        None,
    )
    .unwrap()
    .token
    .to_string();
    let r = e.call(&InvokeRequest {
        session_token: token,
        path_params: [("id".to_string(), "a1".to_string())].into(),
        ..e.req("get_item")
    });
    assert!(r.ok, "{r:?}");
}

#[test]
fn reused_registry_connections_see_every_later_change() {
    // The gateway reuses registry connections (opening one costs ~0.6 ms). Nothing above
    // SQLite may be cached: a policy change and a revocation made by another process apply
    // to the very next call.
    let e = setup();
    let mut r = e.req("get_item");
    r.path_params = BTreeMap::from([("id".into(), "abc-1".into())]);
    for _ in 0..5 {
        assert!(e.call(&r).ok);
    }
    let reg = Registry::open(&e.home).unwrap();
    aegis_core::policy::apply(
        &reg,
        &POLICY.replace("effect: allow", "effect: deny"),
        "admin",
    )
    .unwrap();
    assert_eq!(
        code(&e.call(&r)),
        "denied",
        "a tightened policy applies at once"
    );
    aegis_core::policy::apply(&reg, POLICY, "admin").unwrap();
    assert!(e.call(&r).ok);
    let s = session::authenticate(&reg, &e.token).unwrap();
    session::revoke(&reg, &s.id).unwrap();
    assert_eq!(code(&e.call(&r)), "denied", "a revocation applies at once");
    drop(reg);
    let reg = Registry::open(&e.home).unwrap();
    assert!(aegis_core::audit::verify_chain(&reg).unwrap().valid);
}
