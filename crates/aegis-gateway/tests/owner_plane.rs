//! The owner plane (ADR 0019) end to end: a real gateway, a real socket, the presence key
//! simulated with a software P-256 key that signs exactly like the Secure Enclave helper.

use aegis_core::owner::testkey::TestKey;
use aegis_core::owner::{self, KeyKind};
use aegis_core::owner_api::{Req, ValuePurpose};
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use aegis_core::registry::model::PrincipalKind;
use aegis_core::secret::SecretValue;
use aegis_core::session::{self, Scope};
use aegis_core::vault::{KeyBackend, Vault};
use aegis_gateway::client::{self, OwnerClient};
use aegis_gateway::owner::{OwnerRequest, Signed};
use aegis_gateway::server::{Gateway, GatewayConfig};
use base64::Engine;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CANARY: &str = "AEGIS-CANARY-owner5Tz8Qw";
const REF: &str = "aegis://acme/production/payments/key";

struct Env {
    _dir: tempfile::TempDir,
    home: AegisHome,
    owner_socket: PathBuf,
    key: TestKey,
    agent_token: String,
    _rt: tokio::runtime::Runtime,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for Env {
    fn drop(&mut self) {
        if let Some(t) = self.stop.take() {
            let _ = t.send(());
        }
    }
}

fn env() -> Env {
    // The custodian's gateway runs under launchd/systemd, never inside an agent session;
    // these tests may be run from one.
    for k in aegis_core::runtime::AGENT_MARKERS {
        // SAFETY: only this test binary's own environment; every test clears the same set.
        unsafe { std::env::remove_var(k) };
    }
    let dir = tempfile::Builder::new()
        .prefix("aown")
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
    let key = TestKey::new();
    owner::enroll(&reg, &key.public_b64(), KeyKind::Software, Some("test")).unwrap();
    let agent_token = session::create(
        &reg,
        PrincipalKind::Agent,
        "agent",
        3600,
        Scope::default(),
        "admin",
        None,
    )
    .unwrap()
    .token
    .to_string();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let owner_socket = dir.path().join("run/owner.sock");
    let gw = Gateway::new(GatewayConfig {
        home: home.clone(),
        allow_weak_isolation: true,
        allowed_uids: vec![],
        max_connections: 16,
        shared_socket: false,
    })
    .unwrap()
    .with_owner_plane(owner_socket.clone(), vec![]);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let sock = home.socket_path();
    rt.spawn(async move {
        gw.serve(&sock, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    for _ in 0..200 {
        if owner_socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Env {
        _dir: dir,
        home,
        owner_socket,
        key,
        agent_token,
        _rt: rt,
        stop: Some(tx),
    }
}

fn audit_actions(home: &AegisHome) -> Vec<(String, String)> {
    let reg = Registry::open(home).unwrap();
    aegis_core::audit::query(
        &reg,
        &aegis_core::audit::AuditQuery {
            limit: Some(500),
            ..Default::default()
        },
    )
    .unwrap()
    .into_iter()
    .map(|e| (e.action, e.outcome))
    .collect()
}

#[test]
fn owner_reads_and_reveals_with_presence() {
    let e = env();
    let prompts = Arc::new(Mutex::new(vec![]));
    let p2 = prompts.clone();
    let sign = |m: &str, s: &str| -> Result<String, String> {
        p2.lock().unwrap().push(s.to_string());
        Ok(e.key.sign(m))
    };
    let mut c = OwnerClient::new(&e.owner_socket);
    assert_eq!(c.hello().unwrap()["presence_keys"][0], "software");
    c.login(&sign).unwrap();
    // A read needs only the session: no extra prompt.
    let secrets = c.call(Req::Secrets { provider: None }, &sign).unwrap();
    assert!(secrets.to_string().contains("payments/key"));
    assert!(!secrets.to_string().contains(CANARY));
    assert_eq!(prompts.lock().unwrap().len(), 1);
    // Reveal needs a step-up whose prompt names the ref.
    let v = c
        .call(
            Req::SecretValue {
                reference: REF.into(),
                version: None,
                purpose: ValuePurpose::Reveal,
            },
            &sign,
        )
        .unwrap();
    let got = base64::engine::general_purpose::STANDARD
        .decode(v["value_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(got, CANARY.as_bytes());
    assert_eq!(
        prompts.lock().unwrap()[1],
        format!("Show the value of {REF}")
    );
    // Store a new value, then roll back, each with its own presence.
    let put = Req::SecretPut {
        reference: REF.into(),
        secret_type: None,
        value_b64: base64::engine::general_purpose::STANDARD.encode(format!("{CANARY}-v2")),
        description: None,
    };
    assert_eq!(c.call(put, &sign).unwrap()["version"], 2);
    assert_eq!(
        c.call(
            Req::SecretRollback {
                reference: REF.into(),
                to: 1
            },
            &sign
        )
        .unwrap()["version"],
        3
    );
    assert_eq!(prompts.lock().unwrap().len(), 4);
    c.logout();
    assert!(c.call(Req::Secrets { provider: None }, &sign).is_err());
    let actions = audit_actions(&e.home);
    for want in [
        "secret.reveal",
        "secret.write",
        "secret.rollback",
        "owner.presence",
    ] {
        assert!(
            actions.iter().any(|(a, o)| a == want && o == "ok"),
            "missing {want}"
        );
    }
    // Nothing on disk outside the vault holds the value.
    let db = std::fs::read(e.home.db_path()).unwrap();
    assert!(!db.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));
}

#[test]
fn step_up_cannot_be_skipped_replayed_or_reused() {
    let e = env();
    let sign = |m: &str, _: &str| -> Result<String, String> { Ok(e.key.sign(m)) };
    let mut c = OwnerClient::new(&e.owner_socket);
    c.login(&sign).unwrap();
    let token = {
        // A second login to get a raw token for hand-made requests.
        let ch: owner::Challenge = serde_json::from_value(
            client::owner(
                &e.owner_socket,
                &OwnerRequest::Challenge {
                    purpose: owner::Purpose::Session,
                    token: None,
                    req: None,
                },
                Duration::from_secs(5),
            )
            .unwrap()
            .result
            .unwrap(),
        )
        .unwrap();
        let r = client::owner(
            &e.owner_socket,
            &OwnerRequest::Login {
                nonce: ch.nonce,
                signature: e.key.sign(&ch.message),
            },
            Duration::from_secs(5),
        )
        .unwrap();
        r.result.unwrap()["token"].as_str().unwrap().to_string()
    };
    let reveal = Req::SecretValue {
        reference: REF.into(),
        version: None,
        purpose: ValuePurpose::Reveal,
    };
    let send =
        |req: OwnerRequest| client::owner(&e.owner_socket, &req, Duration::from_secs(5)).unwrap();
    // No presence: refused, and nothing is returned.
    let r = send(OwnerRequest::Api {
        token: token.clone(),
        req: reveal.clone(),
        presence: None,
    });
    assert!(!r.ok);
    assert_eq!(r.error.unwrap().code, "presence_required");
    // A step-up signed for a harmless request does not authorize a reveal.
    let other = Req::SecretValue {
        reference: "aegis://acme/production/other".into(),
        version: None,
        purpose: ValuePurpose::Reveal,
    };
    let ch: owner::Challenge = serde_json::from_value(
        send(OwnerRequest::Challenge {
            purpose: owner::Purpose::StepUp,
            token: Some(token.clone()),
            req: Some(other),
        })
        .result
        .unwrap(),
    )
    .unwrap();
    let signed = Signed {
        nonce: ch.nonce.clone(),
        signature: e.key.sign(&ch.message),
    };
    let r = send(OwnerRequest::Api {
        token: token.clone(),
        req: reveal.clone(),
        presence: Some(signed.clone()),
    });
    assert!(!r.ok, "a signature bound to another request must not work");
    // A valid step-up works once only.
    let ch: owner::Challenge = serde_json::from_value(
        send(OwnerRequest::Challenge {
            purpose: owner::Purpose::StepUp,
            token: Some(token.clone()),
            req: Some(reveal.clone()),
        })
        .result
        .unwrap(),
    )
    .unwrap();
    let signed = Signed {
        nonce: ch.nonce,
        signature: e.key.sign(&ch.message),
    };
    assert!(
        send(OwnerRequest::Api {
            token: token.clone(),
            req: reveal.clone(),
            presence: Some(signed.clone())
        })
        .ok
    );
    let r = send(OwnerRequest::Api {
        token: token.clone(),
        req: reveal.clone(),
        presence: Some(signed),
    });
    assert!(!r.ok, "replay refused");
    assert!(!format!("{r:?}").contains(CANARY));
    // A step-up challenge needs a session.
    let r = send(OwnerRequest::Challenge {
        purpose: owner::Purpose::StepUp,
        token: None,
        req: Some(reveal),
    });
    assert!(!r.ok);
}

#[test]
fn agent_tokens_and_unenrolled_keys_get_nothing() {
    let e = env();
    // An agent session token is not an owner session.
    let r = client::owner(
        &e.owner_socket,
        &OwnerRequest::Api {
            token: e.agent_token.clone(),
            req: Req::Secrets { provider: None },
            presence: None,
        },
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(!r.ok);
    // A key that is not enrolled cannot open a session.
    let stranger = TestKey::new();
    let mut c = OwnerClient::new(&e.owner_socket);
    assert!(c.login(&|m: &str, _: &str| Ok(stranger.sign(m))).is_err());
    // A signer the human refuses (Touch ID cancelled) opens nothing.
    assert!(
        c.login(&|_: &str, _: &str| Err("cancelled".into()))
            .is_err()
    );
    assert!(!c.logged_in());
    // Garbage is refused without echoing it.
    use std::io::{BufRead, Write};
    let mut s = std::os::unix::net::UnixStream::connect(&e.owner_socket).unwrap();
    s.write_all(format!("{{\"kind\":\"api\",\"token\":\"{CANARY}\"\n").as_bytes())
        .unwrap();
    let mut out = String::new();
    std::io::BufReader::new(s).read_line(&mut out).unwrap();
    assert!(out.contains("invalid_request") && !out.contains(CANARY));
    // The agent plane does not accept owner requests (its own `hello` is a different,
    // unauthenticated diagnostic, so try a login and an api call).
    for req in [
        OwnerRequest::Login {
            nonce: "00".into(),
            signature: "AA==".into(),
        },
        OwnerRequest::Api {
            token: e.agent_token.clone(),
            req: Req::Secrets { provider: None },
            presence: None,
        },
    ] {
        let r: Result<aegis_gateway::PlaneResponse, _> =
            client::owner(&e.home.socket_path(), &req, Duration::from_secs(5));
        assert!(r.map(|r| !r.ok).unwrap_or(true));
    }
    let denied = audit_actions(&e.home)
        .into_iter()
        .filter(|(a, o)| a == "owner.presence" && o == "denied")
        .count();
    assert!(denied >= 1);
}

/// `aegis owner run`: an approved profile's values reach the owner's process after a
/// presence signature that names the profile, and only while the approval stands.
#[test]
fn owner_runs_an_approved_profile_with_presence() {
    let e = env();
    let root = e.home.root().parent().unwrap().join("root");
    std::fs::create_dir_all(root.join("acme")).unwrap();
    let manifest = root.join("acme/aegis.yaml");
    std::fs::write(
        &manifest,
        format!(
            "version: 1\nproject: acme\nenvironment: production\nconfiguration:\n  PAY_KEY:\n    ref: {REF}\nprofiles:\n  serve:\n    command: [./serve.sh]\n    keys: [PAY_KEY]\n    allow_agents: true\n"
        ),
    )
    .unwrap();
    let mut reg = Registry::open(&e.home).unwrap();
    aegis_core::discovery::add_root(&reg, &root, &[], false).unwrap();
    aegis_core::ops::scan(&e.home, &mut reg, false, None, None).unwrap();

    let prompts = Arc::new(Mutex::new(vec![]));
    let p2 = prompts.clone();
    let sign = |m: &str, s: &str| -> Result<String, String> {
        p2.lock().unwrap().push(s.to_string());
        Ok(e.key.sign(m))
    };
    let run = || Req::ProfileRun {
        project: "acme".into(),
        profile: "serve".into(),
        environment: "production".into(),
    };
    let mut c = OwnerClient::new(&e.owner_socket);
    c.login(&sign).unwrap();

    // Not approved yet: nothing comes back.
    let err = c.call(run(), &sign).unwrap_err();
    assert!(err.contains("not approved"), "{err}");

    let approved =
        aegis_core::profiles::approve(&reg, &manifest, "serve", Some("production"), "human")
            .unwrap();
    let v = c.call(run(), &sign).unwrap();
    assert_eq!(v["vars"]["PAY_KEY"], CANARY);
    assert_eq!(v["command"][0], "./serve.sh");
    assert_eq!(
        std::fs::canonicalize(v["directory"].as_str().unwrap()).unwrap(),
        std::fs::canonicalize(root.join("acme")).unwrap()
    );
    assert!(
        prompts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p == "Run acme/serve (production) with its values"),
        "{:?}",
        prompts.lock().unwrap()
    );
    assert!(
        audit_actions(&e.home)
            .iter()
            .any(|(a, o)| a == "runtime.inject" && o == "ok")
    );

    // A step-up is required: a bare session call is refused.
    let send =
        |req: OwnerRequest| client::owner(&e.owner_socket, &req, Duration::from_secs(5)).unwrap();
    let ch: owner::Challenge = serde_json::from_value(
        send(OwnerRequest::Challenge {
            purpose: owner::Purpose::Session,
            token: None,
            req: None,
        })
        .result
        .unwrap(),
    )
    .unwrap();
    let token = send(OwnerRequest::Login {
        nonce: ch.nonce,
        signature: e.key.sign(&ch.message),
    })
    .result
    .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let r = send(OwnerRequest::Api {
        token,
        req: run(),
        presence: None,
    });
    assert!(!r.ok);
    assert_eq!(r.error.unwrap().code, "presence_required");

    // Revoked: refused again.
    aegis_core::profiles::revoke(&reg, &approved.id).unwrap();
    let err = c.call(run(), &sign).unwrap_err();
    assert!(err.contains("not approved"), "{err}");

    // An agent token on the owner plane gets nothing.
    let r = send(OwnerRequest::Api {
        token: e.agent_token.clone(),
        req: run(),
        presence: None,
    });
    assert!(!r.ok);
    assert!(!format!("{r:?}").contains(CANARY));
}

/// The whole path of ADR 0024: the owner allows a project once, agents get its development
/// values and nothing else, and renewing the client's session changes nothing but the token.
#[test]
fn agents_of_an_allowed_project_get_its_development_values() {
    use aegis_gateway::{PlaneRequest, PlaneResponse};
    let e = env();
    let prompts = Arc::new(Mutex::new(vec![]));
    let p2 = prompts.clone();
    let sign = |m: &str, s: &str| -> Result<String, String> {
        p2.lock().unwrap().push(s.to_string());
        Ok(e.key.sign(m))
    };
    let mut c = OwnerClient::new(&e.owner_socket);
    c.login(&sign).unwrap();
    let issue = || {
        let v = c
            .call(
                Req::ClientIssue {
                    clients: vec!["claude-code".into(), "codex".into()],
                    ttl_secs: 7 * 86400,
                },
                &sign,
            )
            .unwrap();
        assert_eq!(v.as_array().unwrap().len(), 2);
        (v[0]["token"].as_str().unwrap().to_string(), v[0].clone())
    };
    let (token, first) = issue();
    let dev = "aegis://acme/development/llm/key";
    let run = |token: &str, project: &str, env: &str, refs: &[&str]| -> PlaneResponse {
        client::plane(
            &e.home.socket_path(),
            &PlaneRequest::RunProject {
                session_token: token.into(),
                project: project.into(),
                environment: env.into(),
                refs: refs.iter().map(|r| r.to_string()).collect(),
            },
            Duration::from_secs(20),
        )
        .unwrap()
    };
    let why = |r: PlaneResponse| {
        assert!(!r.ok && r.result.is_none());
        r.error.unwrap().message
    };
    let m = why(run(&token, "acme", "development", &[dev]));
    assert!(m.contains("aegis owner allow acme"), "{m}");
    let allow = |env: &str| {
        c.call(
            Req::ProjectAllow {
                project: "acme".into(),
                environment: env.into(),
                namespaces: vec!["shared".into()],
            },
            &sign,
        )
    };
    assert!(allow("production").is_err());
    allow("development").unwrap();
    let v = run(&token, "acme", "development", &[dev]).result.unwrap();
    assert_eq!(v["missing"], serde_json::json!([dev]));
    assert_eq!(v["values_b64"], serde_json::json!({}));
    // one confirmation for several values
    let before = prompts.lock().unwrap().len();
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let item = |r: &str, v: &str| aegis_core::owner_api::FillItem {
        reference: r.into(),
        value_b64: b64(v),
    };
    let shared = "aegis://shared/development/key";
    let bad = c.call(
        Req::SecretFill {
            items: vec![item(dev, "synthetic-dev"), item(shared, "")],
            allow_all: None,
        },
        &sign,
    );
    assert!(bad.unwrap_err().contains("empty"));
    c.call(
        Req::SecretFill {
            items: vec![item(dev, "synthetic-dev"), item(shared, "synthetic-shared")],
            allow_all: None,
        },
        &sign,
    )
    .unwrap();
    assert_eq!(prompts.lock().unwrap().len(), before + 2);
    let r = run(&token, "acme", "development", &[dev, shared]);
    assert!(r.ok, "{r:?}");
    let v = r.result.unwrap();
    assert_eq!(v["values_b64"][dev], b64("synthetic-dev"));
    assert_eq!(v["values_b64"][shared], b64("synthetic-shared"));
    // production stays out, whatever the request calls itself
    why(run(&token, "acme", "development", &[dev, REF]));
    why(run(&token, "acme", "production", &[REF]));
    why(run(&token, "other", "development", &[dev]));
    why(run("aegis_st_forged", "acme", "development", &[dev]));
    // the agent's token opens nothing on the owner plane
    let r = client::owner(
        &e.owner_socket,
        &OwnerRequest::Api {
            token: token.clone(),
            req: Req::ProjectGrants {},
            presence: None,
        },
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(!r.ok);
    // renewed: same session, new token, the old one is dead
    let (token2, second) = issue();
    assert_eq!(first["session"], second["session"]);
    assert_eq!(second["renewed"], true);
    let m = why(run(&token, "acme", "development", &[dev]));
    assert!(m.contains("aegis client renew"), "{m}");
    assert!(run(&token2, "acme", "development", &[dev]).ok);
    c.call(
        Req::ProjectDisallow {
            project: "acme".into(),
            environment: None,
        },
        &sign,
    )
    .unwrap();
    why(run(&token2, "acme", "development", &[dev]));
    let prompts = prompts.lock().unwrap().join("\n");
    for p in [
        "Renew the AEGIS session of claude-code, codex for 7 days",
        "Let agents use the development values of acme, and share shared with it",
        "Store 2 new values: aegis://acme/development/llm/key, aegis://shared/development/key",
    ] {
        assert!(prompts.contains(p), "{prompts}");
    }
    let reg = Registry::open(&e.home).unwrap();
    let log = aegis_core::audit::query(
        &reg,
        &aegis_core::audit::AuditQuery {
            limit: Some(500),
            ..Default::default()
        },
    )
    .unwrap();
    let log = serde_json::to_string(&log).unwrap();
    for never in ["synthetic-dev", "synthetic-shared", CANARY, &token, &token2] {
        assert!(!log.contains(never) && !prompts.contains(never));
    }
    assert!(log.contains("project.allow") && log.contains("session.renew"));
}

/// Isolation is the policy's to require, for this path as for every other.
#[test]
fn project_runs_honour_require_isolation() {
    let e = env();
    let reg = Registry::open(&e.home).unwrap();
    aegis_core::grants::allow_project(&reg, "acme", "development", "human").unwrap();
    aegis_core::policy::apply(
        &reg,
        "version: 1\nrequire_isolation: true\nrules: []\n",
        "human",
    )
    .unwrap();
    let r = client::plane(
        &e.home.socket_path(),
        &aegis_gateway::PlaneRequest::RunProject {
            session_token: e.agent_token.clone(),
            project: "acme".into(),
            environment: "development".into(),
            refs: vec![],
        },
        Duration::from_secs(20),
    )
    .unwrap();
    assert!(r.error.unwrap().message.contains("isolation"));
    assert!(
        audit_actions(&e.home)
            .iter()
            .any(|(a, o)| a == "runtime.inject" && o == "denied")
    );
}
