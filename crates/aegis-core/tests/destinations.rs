//! Destinations and sync (ADR 0021) end to end against stateful local equivalents of SSM,
//! Secrets Manager, GitHub Actions and Cloudflare Workers: one source of truth, honest
//! states for write-only providers, conflicts never overwritten silently, values only on
//! the wire to the destination.
use aegis_core::admin::{self, Via};
use aegis_core::destinations::{self, State};
use aegis_core::paths::AegisHome;
use aegis_core::providers::testkit::{Recorded, Response, start};
use aegis_core::providers::{self, ProviderConfig};
use aegis_core::registry::Registry;
use aegis_core::secret::SecretValue;
use aegis_core::vault::{KeyBackend, Vault};
use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const V1: &str = "AEGIS-CANARY-dest-value-0001";
const V2: &str = "AEGIS-CANARY-dest-value-0002";

type Store = Arc<Mutex<HashMap<String, String>>>;

fn body(r: &Recorded) -> Value {
    serde_json::from_slice(&r.body).unwrap_or(Value::Null)
}

/// SSM + Secrets Manager (JSON 1.1 over `x-amz-target`), GitHub and Cloudflare (REST), all
/// in one in-memory store keyed by item. GitHub values are kept sealed, as GitHub does.
fn mock(store: Store, gh_key: crypto_box::SecretKey) -> aegis_core::providers::testkit::MockServer {
    let gh_pub = base64::engine::general_purpose::STANDARD.encode(gh_key.public_key().as_bytes());
    start(move |r| {
        let mut s = store.lock().unwrap();
        let target = r.header("x-amz-target").unwrap_or("").to_string();
        let b = body(r);
        let not_found = |t: &str| Response::json(400, json!({"__type": t, "message": "not found"}));
        match target.as_str() {
            "AmazonSSM.GetParameter" => {
                let n = b["Name"].as_str().unwrap().to_string();
                match s.get(&format!("ssm:{n}")) {
                    Some(v) => Response::json(
                        200,
                        json!({"Parameter": {"Name": n, "Type": "SecureString", "Value": v, "Version": s.get(&format!("ssmv:{n}")).unwrap().parse::<i64>().unwrap()}}),
                    ),
                    None => not_found("ParameterNotFound"),
                }
            }
            "AmazonSSM.PutParameter" => {
                assert_eq!(b["Type"], "SecureString");
                assert_eq!(b["Overwrite"], true);
                let n = b["Name"].as_str().unwrap().to_string();
                let ver = s
                    .get(&format!("ssmv:{n}"))
                    .map(|v| v.parse::<i64>().unwrap())
                    .unwrap_or(0)
                    + 1;
                s.insert(format!("ssm:{n}"), b["Value"].as_str().unwrap().into());
                s.insert(format!("ssmv:{n}"), ver.to_string());
                Response::json(200, json!({"Version": ver, "Tier": "Standard"}))
            }
            "secretsmanager.GetSecretValue" => {
                let n = b["SecretId"].as_str().unwrap().to_string();
                match s.get(&format!("sm:{n}")) {
                    Some(v) => Response::json(200, json!({"Name": n, "SecretString": v})),
                    None => not_found("ResourceNotFoundException"),
                }
            }
            "secretsmanager.PutSecretValue" => {
                let n = b["SecretId"].as_str().unwrap().to_string();
                if !s.contains_key(&format!("sm:{n}")) {
                    return not_found("ResourceNotFoundException");
                }
                s.insert(
                    format!("sm:{n}"),
                    b["SecretString"].as_str().unwrap().into(),
                );
                Response::json(200, json!({"Name": n, "VersionId": "v"}))
            }
            "secretsmanager.CreateSecret" => {
                let n = b["Name"].as_str().unwrap().to_string();
                s.insert(
                    format!("sm:{n}"),
                    b["SecretString"].as_str().unwrap().into(),
                );
                Response::json(200, json!({"Name": n, "VersionId": "v"}))
            }
            "" => {
                let p = r.path.clone();
                if p.ends_with("/actions/secrets/public-key") {
                    assert!(r.header("authorization").unwrap().starts_with("Bearer "));
                    return Response::json(200, json!({"key_id": "kid-1", "key": gh_pub}));
                }
                if let Some(name) = p.strip_prefix("/repos/acme/web/actions/secrets/") {
                    let k = format!("gh:{name}");
                    return match r.method.as_str() {
                        "GET" => match s.get(&k) {
                            Some(_) => Response::json(
                                200,
                                json!({"name": name, "updated_at": "2026-12-01T00:00:00Z"}),
                            ),
                            None => Response::json(404, json!({})),
                        },
                        "PUT" => {
                            assert_eq!(b["key_id"], "kid-1");
                            let created = !s.contains_key(&k);
                            s.insert(k, b["encrypted_value"].as_str().unwrap().into());
                            Response::json(if created { 201 } else { 204 }, json!({}))
                        }
                        _ => Response::json(405, json!({})),
                    };
                }
                if let Some(rest) = p.strip_prefix("/accounts/acct1/workers/scripts/edge/secrets") {
                    return match (r.method.as_str(), rest.trim_start_matches('/')) {
                        ("GET", name) => match s.get(&format!("cf:{name}")) {
                            Some(_) => Response::json(
                                200,
                                json!({"success": true, "result": {"name": name, "type": "secret_text"}}),
                            ),
                            None => Response::json(404, json!({"success": false})),
                        },
                        ("PUT", "") => {
                            assert_eq!(b["type"], "secret_text");
                            s.insert(
                                format!("cf:{}", b["name"].as_str().unwrap()),
                                b["text"].as_str().unwrap().into(),
                            );
                            Response::json(200, json!({"success": true}))
                        }
                        _ => Response::json(405, json!({})),
                    };
                }
                Response::json(404, json!({}))
            }
            _ => Response::json(400, json!({"__type": "UnknownOperation"})),
        }
    })
}

#[test]
fn sync_pushes_from_one_source_and_reports_honest_states() {
    for k in aegis_core::runtime::AGENT_MARKERS {
        // SAFETY: the only test of this binary, before any thread is spawned.
        unsafe { std::env::remove_var(k) };
    }
    unsafe {
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIDTESTTESTTEST");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "test-secret-access-key");
        std::env::set_var("AWS_CONFIG_FILE", "/dev/null");
        std::env::set_var("AWS_SHARED_CREDENTIALS_FILE", "/dev/null");
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");
        std::env::set_var("LAB_GH_TOKEN", "gh-test-token");
        std::env::set_var("LAB_CF_TOKEN", "cf-test-token");
    }
    let store: Store = Arc::default();
    let gh_key = crypto_box::SecretKey::generate(&mut crypto_box::aead::OsRng);
    let srv = mock(store.clone(), gh_key.clone());

    let d = tempfile::Builder::new()
        .prefix("adest")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(d.path().join("home"));
    admin::init(&home, Some(KeyBackend::File), true, Via::Cli).unwrap();
    let reg = Registry::open(&home).unwrap();
    let v = Vault::unlock(&home).unwrap();
    let fp = v.fingerprinter().unwrap();
    let r = "aegis://web/production/stripe-key";
    admin::put_secret(
        &reg,
        &v,
        r,
        &SecretValue::from_str_value(V1),
        None,
        None,
        Via::Cli,
    )
    .unwrap();
    admin::put_secret(
        &reg,
        &v,
        "aegis://web/development/stripe-key",
        &SecretValue::from_str_value("dev-value"),
        None,
        None,
        Via::Cli,
    )
    .unwrap();

    let url = srv.url();
    providers::add(
        &reg,
        "ssm",
        &ProviderConfig::AwsSsm {
            profile: None,
            region: "us-east-1".into(),
            path_prefix: "/web/".into(),
            endpoint_url: Some(url.clone()),
        },
    )
    .unwrap();
    providers::add(
        &reg,
        "sm",
        &ProviderConfig::AwsSecretsManager {
            profile: None,
            region: "us-east-1".into(),
            name_prefix: Some("web/".into()),
            endpoint_url: Some(url.clone()),
        },
    )
    .unwrap();
    providers::add(&reg, "gh", &serde_json::from_value(json!({"kind": "github", "owner": "acme", "repo": "web", "api_base": url, "token_env": "LAB_GH_TOKEN"})).unwrap()).unwrap();
    providers::add(&reg, "cf", &serde_json::from_value(json!({"kind": "cloudflare", "account_id": "acct1", "api_base": url, "token_env": "LAB_CF_TOKEN"})).unwrap()).unwrap();
    providers::add(
        &reg,
        "env",
        &ProviderConfig::Dotenv {
            path: d.path().join(".env").display().to_string(),
        },
    )
    .unwrap();

    // --- declaring destinations: environments match, one ref per item, never a source
    for (p, item) in [
        ("ssm", "/web/prod/stripe-key"),
        ("sm", "web/prod/stripe-key"),
        ("gh", "actions/secrets/STRIPE_KEY"),
        ("cf", "edge/secrets/STRIPE_KEY"),
    ] {
        destinations::add(&reg, r, p, item, "human").unwrap();
    }
    let e = destinations::add(
        &reg,
        "aegis://web/development/stripe-key",
        "ssm",
        "/web/prod/other",
        "human",
    )
    .unwrap_err();
    assert!(e.message.contains("production"), "{}", e.message);
    let e = destinations::add(
        &reg,
        "aegis://web/development/stripe-key",
        "gh",
        "actions/secrets/STRIPE_KEY",
        "human",
    )
    .unwrap_err();
    assert!(
        e.message.contains("already the destination"),
        "{}",
        e.message
    );
    assert!(
        destinations::add(&reg, r, "env", "X", "human").is_err(),
        "dotenv is not a destination"
    );
    // GitHub names are case-insensitive: another spelling is the same item
    let e = destinations::add(
        &reg,
        "aegis://web/development/stripe-key",
        "gh",
        "actions/secrets/stripe_key",
        "human",
    )
    .unwrap_err();
    assert!(e.message.contains("STRIPE_KEY"), "{}", e.message);
    assert!(
        destinations::add(&reg, r, "gh", "actions/secrets/GITHUB_X", "human").is_err(),
        "GITHUB_ names are reserved"
    );
    assert!(
        destinations::add(&reg, r, "ssm", "/web/prod/../dev/x", "human").is_err(),
        "no .. segments"
    );
    // a destination cannot become a source
    let e = providers::link(
        &reg,
        "aegis://web/production/other-key",
        "ssm",
        "/web/prod/stripe-key",
    )
    .unwrap_err();
    assert!(e.message.contains("destination of"), "{}", e.message);
    store
        .lock()
        .unwrap()
        .insert("ssm:/web/dev/linked".into(), "linked-value".into());
    store
        .lock()
        .unwrap()
        .insert("ssmv:/web/dev/linked".into(), "1".into());
    aegis_core::secrets::link_remote(
        &reg,
        "aegis://web/development/linked",
        "ssm",
        "/web/dev/linked",
        true,
    )
    .unwrap();
    let e = destinations::add(
        &reg,
        "aegis://web/development/stripe-key",
        "ssm",
        "/web/dev/linked",
        "human",
    )
    .unwrap_err();
    assert!(e.message.contains("source"), "{}", e.message);

    // --- first plan: everything missing; apply pushes everywhere
    let mut src = destinations::source(&reg, &v);
    let states = |src: &mut Box<destinations::Source>| -> Vec<(String, State)> {
        destinations::plan(&reg, src.as_mut(), &fp, Some(r), None)
            .unwrap()
            .into_iter()
            .map(|p| (p.destination.provider, p.state))
            .collect()
    };
    assert!(
        states(&mut src).iter().all(|(_, s)| *s == State::Missing),
        "{:?}",
        states(&mut src)
    );
    let out = destinations::apply(&reg, src.as_mut(), &fp, Some(r), None, false).unwrap();
    assert!(out.iter().all(|o| o.outcome == "pushed"), "{out:?}");
    {
        let s = store.lock().unwrap();
        assert_eq!(s["ssm:/web/prod/stripe-key"], V1);
        assert_eq!(s["sm:web/prod/stripe-key"], V1);
        assert_eq!(s["cf:STRIPE_KEY"], V1);
        // GitHub got a sealed box only its key can open
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(&s["gh:STRIPE_KEY"])
            .unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains(V1));
        assert_eq!(gh_key.unseal(&sealed).unwrap(), V1.as_bytes());
    }
    let st: HashMap<_, _> = states(&mut src).into_iter().collect();
    assert_eq!(
        (st["ssm"], st["sm"], st["gh"], st["cf"]),
        (State::InSync, State::InSync, State::Unknown, State::Unknown)
    );
    let d0 = destinations::get(&reg, "ssm", "/web/prod/stripe-key").unwrap();
    assert_eq!((d0.status.as_str(), d0.pushed_version), ("pushed", Some(1)));

    // --- the source changes: every destination drifts; apply brings them back
    admin::put_secret(
        &reg,
        &v,
        r,
        &SecretValue::from_str_value(V2),
        None,
        None,
        Via::Cli,
    )
    .unwrap();
    assert!(
        states(&mut src).iter().all(|(_, s)| *s == State::Drift),
        "{:?}",
        states(&mut src)
    );
    destinations::apply(&reg, src.as_mut(), &fp, Some(r), None, false).unwrap();
    assert_eq!(store.lock().unwrap()["ssm:/web/prod/stripe-key"], V2);
    assert_eq!(
        destinations::get(&reg, "ssm", "/web/prod/stripe-key")
            .unwrap()
            .pushed_version,
        Some(2)
    );

    // --- someone edits SSM by hand: conflict, not overwritten unless the human says so
    store
        .lock()
        .unwrap()
        .insert("ssm:/web/prod/stripe-key".into(), "hand-edited".into());
    let st: HashMap<_, _> = states(&mut src).into_iter().collect();
    assert_eq!(st["ssm"], State::Conflict);
    let out = destinations::apply(&reg, src.as_mut(), &fp, Some(r), Some("ssm"), false).unwrap();
    assert_eq!(out[0].outcome, "skipped");
    assert!(out[0].detail.contains("--overwrite-conflicts"));
    assert_eq!(
        store.lock().unwrap()["ssm:/web/prod/stripe-key"],
        "hand-edited"
    );
    let out = destinations::apply(&reg, src.as_mut(), &fp, Some(r), Some("ssm"), true).unwrap();
    assert_eq!(out[0].outcome, "pushed");
    assert_eq!(store.lock().unwrap()["ssm:/web/prod/stripe-key"], V2);

    // --- a pre-existing write-only item AEGIS never pushed is a conflict too
    store.lock().unwrap().insert("gh:OTHER".into(), "x".into());
    destinations::add(
        &reg,
        "aegis://web/production/stripe-key",
        "gh",
        "actions/secrets/OTHER",
        "human",
    )
    .unwrap();
    let p = destinations::plan(&reg, src.as_mut(), &fp, None, Some("gh")).unwrap();
    assert_eq!(
        p.iter()
            .find(|x| x.destination.item.ends_with("OTHER"))
            .unwrap()
            .state,
        State::Conflict
    );

    // --- removal stops tracking; the destination keeps its value
    destinations::remove(&reg, "cf", "edge/secrets/STRIPE_KEY").unwrap();
    assert!(store.lock().unwrap().contains_key("cf:STRIPE_KEY"));

    // --- no value outside the vault blobs and the mock's store
    drop(src);
    let plan_json = serde_json::to_string(
        &destinations::plan(
            &reg,
            destinations::source(&reg, &v).as_mut(),
            &fp,
            None,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!plan_json.contains(V1) && !plan_json.contains(V2));
    for f in walk(&home.root().to_path_buf()) {
        if f.starts_with(home.vault_dir()) {
            continue;
        }
        let bytes = std::fs::read(&f).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains(V1) && !text.contains(V2),
            "value in {}",
            f.display()
        );
    }
}

fn walk(p: &std::path::PathBuf) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let q = e.path();
            if q.is_dir() {
                out.extend(walk(&q));
            } else {
                out.push(q);
            }
        }
    }
    out
}
