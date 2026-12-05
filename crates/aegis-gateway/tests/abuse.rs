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
use aegis_gateway::{InvokeRequest, InvokeResponse};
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
    })
    .unwrap();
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
    let mut r = e.req("get_item");
    r.service = "unknown".into();
    assert_eq!(code(&e.call(&r)), "not_found");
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
