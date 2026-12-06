//! Authorization matrix (1.1.0 §5, ADR 0012): positive and negative cases for agent access by
//! principal, session scope, verified project, environment, exact reference, service and
//! approved run profile. Every case uses synthetic values in a temporary AEGIS_HOME.
use aegis_core::discovery;
use aegis_core::paths::AegisHome;
use aegis_core::policy::{self, Policy, Request};
use aegis_core::profiles;
use aegis_core::registry::Registry;
use aegis_core::registry::model::PrincipalKind;
use aegis_core::secret::SecretValue;
use aegis_core::services::ServiceManifest;
use aegis_core::session::{self, Scope, Session};
use aegis_core::vault::{KeyBackend, Vault};
use std::fs;
use std::path::PathBuf;

const DB: &str = "aegis://payments/development/postgres/url";
const STRIPE: &str = "aegis://payments/development/stripe/secret-key";
const PROD_DB: &str = "aegis://payments/production/postgres/url";

const MANIFEST: &str = r#"version: 1
project: payments-api
environment: development
environments: [development, production]
configuration:
  DATABASE_URL:
    ref: aegis://payments/development/postgres/url
  STRIPE_SECRET_KEY:
    ref: aegis://payments/development/stripe/secret-key
  PORT: { value: 8080, type: port }
profiles:
  test:
    environment: development
    command: [true]
    allow_agents: true
    keys: [PORT, DATABASE_URL]
  human-only:
    environment: development
    command: [true]
  unpinned:
    environment: development
    allow_agents: true
"#;

const POLICY: &str = r#"version: 1
default: deny
rules:
  - id: agents-inventory
    effect: allow
    principals: [{kind: agent}]
    operations: [inventory.read, secret.describe, access.request]
  - id: agents-run
    effect: allow
    principals: [{kind: agent}]
    operations: [runtime.inject]
    projects: [payments-api]
    environments: [development]
  - id: never-stripe
    effect: deny
    principals: [{kind: agent, name: "untrusted-*"}]
    operations: ["*"]
    secrets: ["aegis://payments/*/stripe/*"]
  - id: no-production
    effect: deny
    principals: [{kind: agent}]
    operations: ["*"]
    environments: [production]
"#;

struct Lab {
    _d: tempfile::TempDir,
    home: AegisHome,
    manifest: PathBuf,
}

impl Lab {
    fn reg(&self) -> Registry {
        Registry::open(&self.home).unwrap()
    }
}

fn lab_with(manifest: &str) -> Lab {
    let d = tempfile::Builder::new()
        .prefix("aauthz")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(d.path().join("home"));
    Vault::init(&home, KeyBackend::File).unwrap();
    let root = d.path().join("root");
    fs::create_dir_all(root.join("payments")).unwrap();
    let mpath = root.join("payments/aegis.yaml");
    fs::write(&mpath, manifest).unwrap();
    let mut reg = Registry::open(&home).unwrap();
    discovery::add_root(&reg, &root, &[], false).unwrap();
    aegis_core::ops::scan(&home, &mut reg, false, None, None).unwrap();
    let v = Vault::unlock(&home).unwrap();
    for (r, val) in [
        (DB, "postgres://synthetic-dev"),
        (STRIPE, "tok-synthetic-dev"),
        (PROD_DB, "postgres://synthetic-prod"),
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
    policy::apply(&reg, POLICY, "tester").unwrap();
    // project payments-api uses the payments namespace (ADR 0016)
    aegis_core::grants::share(&reg, "payments", "payments-api", "tester").unwrap();
    Lab {
        _d: d,
        home,
        manifest: mpath,
    }
}

fn lab() -> Lab {
    lab_with(MANIFEST)
}

fn agent(reg: &Registry, name: &str, scope: Scope) -> Session {
    session::create(reg, PrincipalKind::Agent, name, 3600, scope, "tester", None)
        .unwrap()
        .session
}

fn open_scope() -> Scope {
    Scope::default()
}

fn run(
    reg: &Registry,
    s: &Session,
    profile: &str,
    env: &str,
) -> Result<profiles::ApprovedProfile, String> {
    profiles::authorize_agent_run(reg, s, "payments-api", profile, env, &[]).map_err(|e| e.message)
}

// ------------------------------------------------------------------ approved run profiles

#[test]
fn approved_profile_authorizes_only_its_snapshot() {
    let l = lab();
    let reg = l.reg();
    let p = profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap();
    assert_eq!(p.project, "payments-api");
    assert_eq!(p.environment, "development");
    let refs: Vec<_> = p
        .mapping
        .iter()
        .filter_map(|m| m.reference.clone())
        .collect();
    assert_eq!(refs, vec![DB.to_string()], "keys: restricts the snapshot");
    let s = agent(&reg, "claude-a", open_scope());
    let ok = run(&reg, &s, "test", "development").unwrap();
    assert_eq!(ok.sha256, p.sha256);
    // the short environment alias resolves to the same approval
    assert!(run(&reg, &s, "test", "dev").is_ok());
}

#[test]
fn unapproved_or_revoked_profiles_are_denied() {
    let l = lab();
    let reg = l.reg();
    let s = agent(&reg, "claude-a", open_scope());
    assert!(
        run(&reg, &s, "test", "development")
            .unwrap_err()
            .contains("not approved")
    );
    let p = profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap();
    assert!(profiles::revoke(&reg, &p.id).unwrap());
    assert!(
        run(&reg, &s, "test", "development")
            .unwrap_err()
            .contains("not approved")
    );
    // approval for one environment is not approval for another
    profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap();
    assert!(run(&reg, &s, "test", "production").is_err());
}

#[test]
fn only_the_pinned_command_runs() {
    let l = lab();
    let reg = l.reg();
    profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap();
    let s = agent(&reg, "claude-a", open_scope());
    let e = profiles::authorize_agent_run(
        &reg,
        &s,
        "payments-api",
        "test",
        "development",
        &["sh".into(), "-c".into(), "env".into()],
    )
    .unwrap_err();
    assert!(e.message.contains("pinned command"));
    assert!(
        profiles::authorize_agent_run(
            &reg,
            &s,
            "payments-api",
            "test",
            "development",
            &["true".into()]
        )
        .is_ok()
    );
}

#[test]
fn editing_the_manifest_after_approval_changes_nothing() {
    let l = lab();
    let reg = l.reg();
    let p = profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap();
    // an agent rewrites aegis.yaml: widens keys, swaps the command, points at production
    let hostile = MANIFEST
        .replace(
            "keys: [PORT, DATABASE_URL]",
            "keys: [PORT, DATABASE_URL, STRIPE_SECRET_KEY]",
        )
        .replace(
            "    ref: aegis://payments/development/postgres/url",
            "    ref: aegis://payments/production/postgres/url",
        );
    fs::write(&l.manifest, hostile).unwrap();
    let s = agent(&reg, "claude-a", open_scope());
    let got = run(&reg, &s, "test", "development").unwrap();
    assert_eq!(got.sha256, p.sha256);
    assert_eq!(got.mapping, p.mapping);
    // and re-approving the hostile file is refused (production ref in a development profile)
    let e = profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap_err();
    assert!(e.message.contains("production"), "{}", e.message);
}

#[test]
fn approval_requirements() {
    let l = lab();
    let reg = l.reg();
    let e = profiles::approve(&reg, &l.manifest, "human-only", None, "tester").unwrap_err();
    assert!(e.message.contains("allow_agents"));
    let e = profiles::approve(&reg, &l.manifest, "unpinned", None, "tester").unwrap_err();
    assert!(e.message.contains("pin a `command`"));
    let e = profiles::approve(&reg, &l.manifest, "nope", None, "tester").unwrap_err();
    assert!(e.message.contains("not defined"));
}

#[test]
fn profiles_are_bound_to_the_discovered_project() {
    let l = lab();
    let reg = l.reg();
    // the manifest now claims another project, but discovery bound this path to payments-api
    fs::write(
        &l.manifest,
        MANIFEST.replace("project: payments-api", "project: billing"),
    )
    .unwrap();
    let e = profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap_err();
    assert!(e.message.contains("discovery identified"), "{}", e.message);
    // a manifest outside every registered root is not a project at all
    let stray = l
        .manifest
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("stray.yaml");
    fs::write(&stray, MANIFEST).unwrap();
    let e = profiles::approve(&reg, &stray, "test", None, "tester").unwrap_err();
    assert!(
        e.message.contains("not a discovered project"),
        "{}",
        e.message
    );
}

// ------------------------------------------------------------------ session scope

#[test]
fn session_scope_narrows_every_run() {
    let l = lab();
    let reg = l.reg();
    profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap();
    let other_project = agent(
        &reg,
        "claude-a",
        Scope {
            projects: vec!["billing".into()],
            ..Default::default()
        },
    );
    assert!(
        run(&reg, &other_project, "test", "development")
            .unwrap_err()
            .contains("scope")
    );
    let staging_only = agent(
        &reg,
        "claude-b",
        Scope {
            environments: vec!["staging".into()],
            ..Default::default()
        },
    );
    assert!(run(&reg, &staging_only, "test", "development").is_err());
    let dev_alias = agent(
        &reg,
        "claude-c",
        Scope {
            environments: vec!["dev".into()],
            projects: vec!["payments-*".into()],
            ..Default::default()
        },
    );
    assert!(run(&reg, &dev_alias, "test", "development").is_ok());
}

#[test]
fn a_missing_attribute_never_widens_a_restricted_scope() {
    let l = lab();
    let reg = l.reg();
    let s = agent(
        &reg,
        "claude-a",
        Scope {
            projects: vec!["payments-api".into()],
            environments: vec!["development".into()],
            ..Default::default()
        },
    );
    // no environment in the request: a restricted dimension that is absent is denied
    let d = session::authorize(
        &reg,
        &s,
        Request {
            operation: "secret.describe".into(),
            project: Some("payments-api".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!d.allowed, "{}", d.reason);
    // no project either
    let d = session::authorize(
        &reg,
        &s,
        Request {
            operation: "secret.describe".into(),
            environment: Some("development".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!d.allowed);
    // complete request inside the scope is allowed
    let d = session::authorize(
        &reg,
        &s,
        Request {
            operation: "secret.describe".into(),
            project: Some("payments-api".into()),
            environment: Some("development".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(d.allowed, "{}", d.reason);
    // a service-scoped session cannot invoke without naming the service
    let svc = agent(
        &reg,
        "claude-b",
        Scope {
            services: vec!["openai".into()],
            ..Default::default()
        },
    );
    let d = session::authorize(
        &reg,
        &svc,
        Request {
            operation: "service.invoke".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!d.allowed);
}

// ------------------------------------------------------------------ policy per reference

#[test]
fn every_reference_is_checked_individually() {
    let manifest = MANIFEST.replace(
        "keys: [PORT, DATABASE_URL]",
        "keys: [PORT, DATABASE_URL, STRIPE_SECRET_KEY]",
    );
    let l = lab_with(&manifest);
    let reg = l.reg();
    profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap();
    let trusted = agent(&reg, "claude-a", open_scope());
    assert!(run(&reg, &trusted, "test", "development").is_ok());
    // a deny rule on one reference blocks the whole run for the matching principal
    let untrusted = agent(&reg, "untrusted-bot", open_scope());
    let e = run(&reg, &untrusted, "test", "development").unwrap_err();
    assert!(e.contains("STRIPE_SECRET_KEY"), "{e}");
}

#[test]
fn allow_rules_never_match_missing_attributes_but_deny_rules_do() {
    let p = Policy::parse(
        r#"version: 1
default: deny
rules:
  - id: only-db
    effect: allow
    principals: [{kind: agent}]
    operations: [runtime.inject]
    secrets: ["aegis://payments/development/postgres/*"]
  - id: deny-stripe
    effect: deny
    principals: [{kind: agent}]
    operations: [service.invoke]
    services: [stripe]
"#,
    )
    .unwrap();
    let base = Request {
        principal_kind: Some(PrincipalKind::Agent),
        principal: "claude-a".into(),
        operation: "runtime.inject".into(),
        project: Some("payments-api".into()),
        environment: Some("development".into()),
        ..Default::default()
    };
    assert!(
        !p.evaluate(&base).allowed,
        "allow with secrets: must not match a request without secret"
    );
    assert!(
        p.evaluate(&Request {
            secret: Some(DB.into()),
            ..base.clone()
        })
        .allowed
    );
    assert!(
        !p.evaluate(&Request {
            secret: Some(STRIPE.into()),
            ..base.clone()
        })
        .allowed
    );
    let invoke = Request {
        operation: "service.invoke".into(),
        ..base.clone()
    };
    assert!(
        !p.evaluate(&invoke).allowed,
        "deny with services: matches a request without service"
    );
}

#[test]
fn default_allow_only_covers_metadata_reads() {
    let p = Policy::parse("version: 1\ndefault: allow\n").unwrap();
    assert!(Policy::default().rules.is_empty());
    let mk = |op: &str| Request {
        principal_kind: Some(PrincipalKind::Agent),
        principal: "claude-a".into(),
        operation: op.into(),
        project: Some("payments-api".into()),
        environment: Some("development".into()),
        ..Default::default()
    };
    for op in ["inventory.read", "secret.describe", "access.request"] {
        assert!(p.evaluate(&mk(op)).allowed, "{op}");
    }
    for op in [
        "runtime.inject",
        "service.invoke",
        "provider.read",
        "secret.import",
        "session.create",
        "policy.apply",
    ] {
        assert!(
            !p.evaluate(&mk(op)).allowed,
            "{op} must not be allowed by default"
        );
    }
}

#[test]
fn foreign_namespaces_need_a_human_share_and_withdrawing_it_stops_runs() {
    let l = lab();
    let reg = l.reg();
    let s = agent(&reg, "claude-a", open_scope());
    profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap();
    run(&reg, &s, "test", "development").unwrap();
    // withdrawing the share withdraws the approved snapshot's refs of that namespace
    assert!(aegis_core::grants::unshare(&reg, "payments", "payments-api").unwrap());
    let e = run(&reg, &s, "test", "development").unwrap_err();
    assert!(e.contains("not shared"), "{e}");
    // and a profile cannot be approved without it
    let e = profiles::approve(&reg, &l.manifest, "test", None, "tester").unwrap_err();
    assert!(e.message.contains("payments"), "{}", e.message);
}

#[test]
fn production_stays_denied_even_with_an_approved_profile() {
    let manifest = MANIFEST.replace(
        "  human-only:",
        "  prod:\n    environment: production\n    command: [true]\n    allow_agents: true\n    keys: [DATABASE_URL]\n  human-only:",
    ).replace(
        "  DATABASE_URL:\n    ref: aegis://payments/development/postgres/url",
        "  DATABASE_URL:\n    ref: aegis://payments/development/postgres/url\n    environments:\n      production: { ref: aegis://payments/production/postgres/url }",
    );
    let l = lab_with(&manifest);
    let reg = l.reg();
    profiles::approve(&reg, &l.manifest, "prod", None, "tester").unwrap();
    let s = agent(&reg, "claude-a", open_scope());
    assert!(run(&reg, &s, "prod", "production").is_err());
}

// ------------------------------------------------------------------ services

#[test]
fn a_service_cannot_use_another_environments_credential() {
    let svc = |env: &str, cred: &str| {
        format!(
            "version: 1\nname: demo\nbase_url: https://api.example.com\nenvironment: {env}\ncredential:\n  ref: {cred}\n  scheme: bearer\noperations:\n  ping:\n    method: GET\n    path: /ping\n"
        )
    };
    assert!(
        ServiceManifest::parse(&svc("development", "aegis://shared/development/demo/key")).is_ok()
    );
    assert!(ServiceManifest::parse(&svc("development", "aegis://shared/any/demo/key")).is_ok());
    let e = ServiceManifest::parse(&svc("development", "aegis://shared/production/demo/key"))
        .unwrap_err();
    assert!(e.message.contains("environment"), "{}", e.message);
}

#[test]
fn test_modes_are_refused_for_production_and_high_sensitivity() {
    let svc = |env: &str, extra: &str| {
        format!(
            "version: 1\nname: demo\nbase_url: http://127.0.0.1:9\nenvironment: {env}\nallow_private_network: true\nallow_insecure_http: true\n{extra}credential:\n  ref: aegis://shared/{env}/demo/key\n  scheme: bearer\noperations:\n  ping:\n    method: GET\n    path: /ping\n"
        )
    };
    assert!(ServiceManifest::parse(&svc("development", "")).is_ok());
    assert!(ServiceManifest::parse(&svc("production", "")).is_err());
    assert!(ServiceManifest::parse(&svc("development", "sensitivity: high\n")).is_err());
}
