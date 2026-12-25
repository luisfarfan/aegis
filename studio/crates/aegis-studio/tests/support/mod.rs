//! A fictitious company, answered from memory: the visual suite never opens a vault, and no
//! value here is, or looks like, a credential.

use aegis_studio_core::Req;
use aegis_studio_core::backend::{Backend, ModeInfo, R};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq)]
pub enum Vault {
    /// Months of use.
    Busy,
    /// Right after onboarding: every list is empty.
    Empty,
    /// Before onboarding.
    Missing,
    /// Every read fails.
    Broken,
}

pub struct Demo(pub Vault);

impl Backend for Demo {
    fn call(&self, req: Req) -> R {
        match self.0 {
            Vault::Broken if !matches!(req, Req::Overview {}) => {
                Err("the gateway socket is not answering (timed out after 5 s)".into())
            }
            Vault::Missing => Ok(match req {
                Req::Overview {} => json!({ "initialized": false }),
                Req::Roots {} => roots(),
                _ => json!([]),
            }),
            Vault::Empty => Ok(empty(&req)),
            _ => Ok(busy(req)),
        }
    }
    fn mode(&self) -> ModeInfo {
        match self.0 {
            Vault::Busy => ModeInfo::Owner {
                socket: "/var/run/aegis/owner.sock".into(),
                session: true,
            },
            _ => ModeInfo::Local,
        }
    }
}

/// `minutes` from now (negative: ago), as the core writes times.
fn at(minutes: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let t = now + minutes * 60;
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // Days to a civil date (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

const HOUR: i64 = 60;
const DAY: i64 = 24 * 60;

fn home(path: &str) -> String {
    format!("{}/code/{path}", std::env::var("HOME").unwrap_or_default())
}

fn empty(req: &Req) -> Value {
    match req {
        Req::Overview {} => json!({ "initialized": true, "attention": {} }),
        Req::Security {} => json!({}),
        Req::AuditVerify {} => json!({ "valid": true, "events": 1 }),
        Req::Policy {} => json!({ "policy": { "default": "deny", "rules": [] } }),
        Req::Graph { .. } => json!({ "nodes": [], "edges": [] }),
        Req::Doctor {} => doctor(false),
        _ => json!([]),
    }
}

fn doctor(isolated: bool) -> Value {
    let check = |name: &str, status: &str, detail: &str| json!({ "name": name, "status": status, "detail": detail });
    json!([
        check("home", "ok", "~/.aegis, readable only by you"),
        check("vault", "ok", "46 sealed files"),
        check("identity", "ok", "protected by the system keychain"),
        check("registry", "ok", "schema 14, no pending migration"),
        check("audit_chain", "ok", "4,218 events, chain verified"),
        if isolated {
            check(
                "agent_isolation",
                "ok",
                "The vault belongs to the OS user _aegis; agents reach it only through the gateway.",
            )
        } else {
            check(
                "agent_isolation",
                "warn",
                "Agents run as the same OS user as the vault.",
            )
        },
        check(
            "require_isolation",
            "warn",
            "the policy does not require it"
        ),
        check("gateway", "ok", "listening on 127.0.0.1:7717"),
        check("keychain", "ok", "item found"),
    ])
}

fn roots() -> Value {
    json!([
        { "id": 1, "path": home("northwind"), "excludes": [], "last_scan": at(-14) },
        { "id": 2, "path": home("clients"), "excludes": ["archive", "vendor"], "last_scan": at(-14) },
    ])
}

const REFS: &[(&str, &str, &str, &str, u32)] = &[
    (
        "aegis://checkout/production/stripe-secret-key",
        "api_key",
        "production",
        "aegis-vault",
        4,
    ),
    (
        "aegis://checkout/production/database-url",
        "connection_string",
        "production",
        "aegis-vault",
        2,
    ),
    (
        "aegis://checkout/staging/stripe-secret-key",
        "api_key",
        "staging",
        "aegis-vault",
        3,
    ),
    (
        "aegis://checkout/development/stripe-secret-key",
        "api_key",
        "development",
        "aegis-vault",
        1,
    ),
    (
        "aegis://identity/production/jwt-signing-key",
        "private_key",
        "production",
        "aegis-vault",
        1,
    ),
    (
        "aegis://identity/production/oauth-client-secret",
        "token",
        "production",
        "team-bao",
        0,
    ),
    (
        "aegis://notifications/production/sendgrid-api-key",
        "api_key",
        "production",
        "aegis-vault",
        2,
    ),
    (
        "aegis://notifications/staging/sendgrid-api-key",
        "api_key",
        "staging",
        "aegis-vault",
        1,
    ),
    (
        "aegis://warehouse/production/postgres-readonly",
        "password",
        "production",
        "team-bao",
        0,
    ),
    (
        "aegis://warehouse/development/postgres-readonly",
        "password",
        "development",
        "aegis-vault",
        1,
    ),
    (
        "aegis://web/production/sentry-dsn",
        "",
        "production",
        "aws-main",
        0,
    ),
    (
        "aegis://web/production/tls-certificate",
        "certificate",
        "production",
        "aegis-vault",
        5,
    ),
];

fn secret(r: &(&str, &str, &str, &str, u32)) -> Value {
    let (reference, kind, env, provider, version) = *r;
    json!({
        "ref": reference, "name": reference.rsplit('/').next().unwrap(), "secret_type": kind,
        "environment": env, "provider": provider,
        "external_id": if provider == "team-bao" { json!("lease:database/creds/readonly#password") } else if provider == "aws-main" { json!("/web/sentry-dsn") } else { Value::Null },
        "classification": env,
        "current_version": if version == 0 { Value::Null } else { json!(version) },
        "verification": "unverified", "tags": ["payments", "pci"],
        "description": "Charges cards at checkout. Rotated every quarter by the payments team.",
    })
}

fn findings() -> Vec<Value> {
    let f = |id: i64, sev: &str, msg: &str, name: &str, file: &str, line: i64, status: &str| json!({ "id": id, "severity": sev, "message": msg, "name": name, "file": home(file), "line": line, "status": status, "project": "checkout", "detector": "entropy" });
    vec![
        f(
            1,
            "high",
            "Live payment key in a tracked file",
            "STRIPE_SECRET_KEY",
            "northwind/checkout/.env.production",
            12,
            "open",
        ),
        f(
            2,
            "high",
            "Database password in plaintext",
            "DATABASE_URL",
            "northwind/checkout/.env",
            3,
            "open",
        ),
        f(
            3,
            "medium",
            "Token with no expiry",
            "GITHUB_TOKEN",
            "northwind/platform/scripts/release/publish-artifacts.sh",
            41,
            "open",
        ),
        f(
            4,
            "medium",
            "Private key outside the vault",
            "JWT_PRIVATE_KEY",
            "northwind/identity/config/dev/signing.pem",
            1,
            "open",
        ),
        f(
            5,
            "low",
            "Webhook secret shared by two projects",
            "WEBHOOK_SECRET",
            "clients/lumen/.env.local",
            7,
            "open",
        ),
        f(
            6,
            "low",
            "Test key",
            "STRIPE_TEST_KEY",
            "northwind/checkout/tests/fixtures.env",
            2,
            "false_positive",
        ),
        f(
            7,
            "medium",
            "Analytics write key",
            "SEGMENT_WRITE_KEY",
            "northwind/web/.env",
            9,
            "accepted",
        ),
    ]
}

fn projects() -> Value {
    let p = |id: i64,
             name: &str,
             repo: &str,
             rel: &str,
             vars: i64,
             creds: i64,
             missing: i64,
             trees: usize,
             envs: &[&str],
             manifest: bool| json!({ "id": id, "name": name, "repository": repo, "rel_path": rel, "variables": vars, "credentials": creds, "missing": missing, "worktrees": vec![0; trees], "environments": envs, "has_manifest": manifest });
    json!([
        p(
            1,
            "checkout",
            "northwind/platform",
            "services/checkout",
            38,
            4,
            2,
            3,
            &["development", "staging", "production"],
            true
        ),
        p(
            2,
            "identity",
            "northwind/platform",
            "services/identity",
            24,
            1,
            0,
            3,
            &["development", "production"],
            true
        ),
        p(
            3,
            "notifications",
            "northwind/platform",
            "services/notifications",
            17,
            0,
            1,
            3,
            &["staging", "production"],
            true
        ),
        p(
            4,
            "web",
            "northwind/web",
            "",
            21,
            2,
            0,
            1,
            &["development", "production"],
            true
        ),
        p(
            5,
            "warehouse",
            "northwind/warehouse",
            "",
            12,
            0,
            0,
            2,
            &["development"],
            false
        ),
        p(
            6,
            "lumen-storefront",
            "clients/lumen",
            "",
            31,
            3,
            4,
            1,
            &[],
            false
        ),
        p(
            7,
            "mobile",
            "northwind/mobile",
            "",
            9,
            0,
            0,
            1,
            &["development"],
            false
        ),
    ])
}

fn project() -> Value {
    let wt = |p: &str| home(&format!("northwind/{p}"));
    let r = |name: &str, status: &str, sources: &[&str], confidence: &str, bound: Option<&str>| json!({ "name": name, "status": status, "sources": sources, "confidence": confidence, "bound": bound });
    let f = |p: &str, kind: &str, env: &str, entries: i64, findings: i64, encrypted: bool| json!({ "path": wt(p), "worktree": wt("checkout"), "kind": kind, "environment": env, "entries": entries, "findings": findings, "encrypted": encrypted });
    json!({
        "manifest": "aegis.yaml",
        "project": {
            "id": 1, "name": "checkout", "kind": "node", "repository": "northwind/platform",
            "environments": ["development", "staging", "production"],
            "worktrees": [
                { "path": wt("checkout"), "branch": "main", "is_main": true },
                { "path": wt("checkout-refunds"), "branch": "feature/partial-refunds", "is_main": false },
                { "path": wt("checkout-hotfix"), "branch": "hotfix/3ds-timeout", "is_main": false },
            ],
        },
        "requirements": [
            r("STRIPE_SECRET_KEY", "bound", &["aegis.yaml", "src/payments.ts"], "confirmed", Some("aegis://checkout/{env}/stripe-secret-key")),
            r("DATABASE_URL", "bound", &["aegis.yaml"], "confirmed", Some("aegis://checkout/{env}/database-url")),
            r("SENDGRID_API_KEY", "missing", &["src/receipts.ts"], "inferred", None),
            r("SENTRY_DSN", "defined_locally", &[".env", "src/telemetry.ts"], "confirmed", None),
            r("FEATURE_FLAGS_URL", "optional", &["src/flags.ts"], "inferred", None),
            r("WEBHOOK_SECRET", "unresolved", &["aegis.yaml"], "confirmed", None),
        ],
        "profiles": ["dev", "migrate"],
        "files": [
            f("checkout/.env", "dotenv", "development", 14, 1, false),
            f("checkout/.env.production", "dotenv", "production", 11, 2, false),
            f("checkout/deploy/secrets.enc.yaml", "sops", "production", 8, 0, true),
            f("checkout/docker-compose.yml", "compose", "", 5, 0, false),
            f("checkout/aegis.yaml", "manifest", "", 6, 0, false),
        ],
    })
}

fn describe(target: &str) -> Value {
    if let Some(s) = REFS.iter().find(|r| r.0 == target) {
        return json!({
            "secret": secret(s),
            "services": ["payments", "refunds"],
            "same_value_locations": [
                { "file": home("northwind/checkout/.env.production"), "line": 12, "name": "STRIPE_SECRET_KEY" },
                { "file": home("clients/lumen/.env"), "line": 4, "name": "PAYMENTS_KEY" },
            ],
            "versions": [
                { "version": 4, "source": "owner", "created_at": at(-9 * DAY) },
                { "version": 3, "source": "rollback:1", "created_at": at(-96 * DAY) },
                { "version": 2, "source": "owner", "created_at": at(-97 * DAY) },
                { "version": 1, "source": format!("import:{}", home("northwind/checkout/.env.production")), "created_at": at(-188 * DAY) },
            ],
        });
    }
    let o = |project: &str, file: &str, line: i64, role: &str, env: &str, group: Option<&str>| json!({ "project": project, "file": home(file), "line": line, "role": role, "environment": env, "value_group": group });
    json!({
        "note": "This name holds three different values. Check which one production uses.",
        "projects": ["checkout", "lumen-storefront", "web"], "distinct_values": 3,
        "secrets": [secret(&REFS[0]), secret(&REFS[2])],
        "occurrences": [
            o("checkout", "northwind/checkout/.env.production", 12, "definition", "production", Some("a41f9c")),
            o("checkout", "northwind/checkout/.env", 5, "definition", "development", Some("77b0e2")),
            o("checkout", "northwind/checkout/src/payments.ts", 18, "read", "", None),
            o("lumen-storefront", "clients/lumen/.env", 4, "definition", "", Some("a41f9c")),
            o("web", "northwind/web/server/pay.ts", 92, "read", "", None),
        ],
    })
}

fn graph() -> Value {
    let mut nodes = vec![];
    let mut edges = vec![];
    for p in ["checkout", "identity", "notifications", "web", "warehouse"] {
        nodes.push(json!({ "id": format!("project:{p}"), "kind": "project", "label": p }));
    }
    for (i, r) in REFS.iter().enumerate() {
        let ns = r.0.split('/').nth(2).unwrap();
        let short = r.0.trim_start_matches("aegis://");
        nodes.push(json!({ "id": format!("secret:{i}"), "kind": "secret", "label": short }));
        edges.push(json!({ "source": format!("project:{ns}"), "target": format!("secret:{i}"), "confidence": "confirmed" }));
        nodes.push(json!({ "id": format!("name:{i}"), "kind": "name", "label": short.rsplit('/').next().unwrap().to_uppercase().replace('-', "_") }));
        edges.push(json!({ "source": format!("name:{i}"), "target": format!("secret:{i}"), "confidence": "inferred" }));
    }
    for (s, r) in [("payments", 0), ("refunds", 0), ("mailer", 6)] {
        nodes.push(json!({ "id": format!("service:{s}"), "kind": "service", "label": s }));
        edges.push(json!({ "source": format!("service:{s}"), "target": format!("secret:{r}"), "confidence": "confirmed" }));
    }
    for (p, r) in [("team-bao", 5), ("team-bao", 8), ("aws-main", 10)] {
        if !nodes.iter().any(|n| n["id"] == format!("provider:{p}")) {
            nodes.push(json!({ "id": format!("provider:{p}"), "kind": "provider", "label": p }));
        }
        edges.push(json!({ "source": format!("provider:{p}"), "target": format!("secret:{r}"), "confidence": "confirmed" }));
    }
    json!({ "nodes": nodes, "edges": edges, "truncated": false })
}

fn busy(req: Req) -> Value {
    match req {
        Req::Overview {} => json!({
            "initialized": true, "last_scan": at(-14),
            "counts": { "projects": 7, "worktrees": 12, "files": 18342, "variables": 152, "credentials": 10, "vault_secrets": 46, "remote_items": 118, "services": 5, "active_sessions": 2 },
            "attention": { "findings_high": 2, "broken_refs": 1, "missing_requirements": 7, "duplicate_groups": 3, "pending_requests": 2 },
        }),
        Req::Roots {} => roots(),
        Req::Projects {} => projects(),
        Req::Project { .. } => project(),
        Req::Validate { .. } => json!({ "ok": false, "resolved": { "environment": "production", "entries": [1, 2, 3, 4, 5, 6], "issues": [
            { "severity": "error", "key": "WEBHOOK_SECRET", "message": "aegis://checkout/production/webhook-secret does not exist" },
            { "severity": "warning", "key": "SENTRY_DSN", "message": "still read from a plaintext file" },
        ] } }),
        Req::Search { kind, .. } => {
            let mut hits: Vec<Value> = REFS
                .iter()
                .filter(|r| r.0.contains("stripe"))
                .map(|r| json!({ "kind": "secret", "id": r.0, "name": r.0, "environment": r.2, "provider": r.3, "project": null }))
                .collect();
            hits.insert(0, json!({ "kind": "variable", "name": "STRIPE_SECRET_KEY (4)", "project": "checkout", "environment": "production", "provider": "" }));
            hits.insert(1, json!({ "kind": "variable", "name": "STRIPE_TEST_KEY (1)", "project": "checkout", "environment": "development", "provider": "" }));
            hits.push(json!({ "kind": "service", "name": "stripe-webhooks", "project": "checkout", "environment": "", "provider": "" }));
            hits.retain(|h| kind.as_deref().is_none_or(|k| h["kind"] == k));
            json!(hits)
        }
        Req::Secrets { .. } => {
            let mut all: Vec<Value> = REFS.iter().map(secret).collect();
            all.push(json!({ "ref": "team-bao:apps/mail#key", "external_id": "apps/mail#key", "environment": "production" }));
            json!(all)
        }
        Req::Shares {} => json!([
            { "namespace": "warehouse", "project": "checkout", "granted_at": at(-21 * DAY) },
            { "namespace": "notifications", "project": "identity", "granted_at": at(-3 * DAY) },
        ]),
        Req::Describe { target } => describe(&target),
        Req::Impact { .. } => json!({ "consumers": [
            { "project": "checkout", "relation": "binds", "confidence": "confirmed" },
            { "project": "web", "relation": "binds", "confidence": "inferred" },
            { "project": "lumen-storefront", "relation": "holds_copy", "confidence": "confirmed" },
        ] }),
        Req::Destinations { .. } => json!([
            { "provider": "aws-main", "item": "/checkout/production/stripe-secret-key", "status": "pushed", "pushed_at": at(-9 * DAY) },
            { "provider": "github-platform", "item": "environments/production/secrets/STRIPE_SECRET_KEY", "status": "never", "pushed_at": null },
        ]),
        Req::Graph { .. } => graph(),
        Req::Providers {} => {
            let p = |name: &str, kind: &str, status: &str, items: i64, caps: [bool; 4], checked: Option<i64>, error: Option<&str>| json!({ "name": name, "kind": kind, "status": status, "items": items, "last_checked": checked.map(at), "last_error": error, "capabilities": { "capabilities": { "list_metadata": caps[0], "read": caps[1], "dynamic_credentials": caps[2], "write": caps[3] } } });
            json!([
                p("aegis-vault", "aegis-vault", "ok", 46, [true, true, false, true], None, None),
                p("team-bao", "openbao", "ok", 72, [true, true, true, false], Some(-2 * HOUR), None),
                p("aws-main", "aws-ssm", "ok", 41, [true, true, false, true], Some(-2 * HOUR), None),
                p("github-platform", "github", "error", 5, [true, false, false, true], Some(-26 * HOUR), Some("401: the token in GITHUB_TOKEN has expired")),
                p("cloudflare-edge", "cloudflare", "unknown", 0, [true, false, false, true], None, None),
            ])
        }
        Req::Leases {} => json!([
            { "path": "database/creds/readonly/7f3k", "provider": "team-bao", "obtained_at": at(-3 * HOUR), "expires_at": at(5 * HOUR), "revoked_at": null },
            { "path": "database/creds/readonly/1c9q", "provider": "team-bao", "obtained_at": at(-2 * DAY), "expires_at": at(-2 * DAY + 8 * HOUR), "revoked_at": at(-2 * DAY + HOUR) },
        ]),
        Req::Requests {} => json!([
            { "id": "r1", "status": "pending", "principal": "claude-checkout", "operation": "service.invoke", "target": "payments", "service_operation": "create_refund", "method": "POST", "environment": "staging", "reason": "Reproduce the partial refund bug from ticket 4821", "manifest": "payments.yaml", "created_at": at(-4) },
            { "id": "r2", "status": "pending", "principal": "codex-web", "operation": "runtime.inject", "target": "web / dev", "environment": "development", "reason": null, "created_at": at(-52) },
            { "id": "r6", "status": "pending", "principal": "claude-checkout", "operation": "secret.write", "target": "aegis://checkout/development/openai-api-key", "environment": "development", "reason": "The checkout assistant reads OPENAI_API_KEY", "created_at": at(-9) },
            { "id": "r3", "status": "approved", "principal": "claude-checkout", "operation": "inventory.read", "target": "checkout", "environment": "", "created_at": at(-5 * HOUR), "expires_at": at(3 * HOUR) },
            { "id": "r4", "status": "denied", "principal": "codex-web", "operation": "secret.describe", "target": "aegis://identity/production/jwt-signing-key", "environment": "production", "created_at": at(-DAY), "expires_at": null },
            { "id": "r5", "status": "expired", "principal": "claude-checkout", "operation": "service.invoke", "target": "mailer", "service_operation": "send_test", "method": "POST", "environment": "staging", "created_at": at(-3 * DAY), "expires_at": at(-3 * DAY + HOUR) },
        ]),
        Req::Sessions {} => json!([
            { "id": "ses_01jey8q2m4", "principal": "claude-checkout", "kind": "agent", "status": "active", "expires_at": at(6 * HOUR), "scope": { "projects": ["checkout"], "environments": ["development", "staging"], "services": ["payments", "mailer"] } },
            { "id": "ses_01jexv7r90", "principal": "codex-web", "kind": "agent", "status": "active", "expires_at": at(40), "scope": { "projects": ["web"], "environments": ["development"], "services": [] } },
            { "id": "ses_01jdq4k7xa", "principal": "ci-nightly", "kind": "ci", "status": "expired", "expires_at": at(-4 * DAY), "scope": {} },
        ]),
        Req::ProjectGrants {} => json!([
            { "project": "checkout", "environment": "development", "granted_at": at(-6 * DAY), "granted_by": "owner", "revoked_at": null },
        ]),
        Req::Profiles {} => json!([
            { "id": "p1", "project": "checkout", "profile": "dev", "environment": "development", "command": ["pnpm", "--filter", "checkout", "dev"], "sha256": "9f2c41d07b3ae65512aa", "mapping": [{ "key": "A", "ref": "x" }, { "key": "B", "ref": "y" }, { "key": "C", "ref": "z" }], "revoked_at": null },
            { "id": "p2", "project": "web", "profile": "preview", "environment": "staging", "command": ["pnpm", "preview"], "sha256": "03bb7e914c22f0aa71de", "mapping": [{ "key": "A", "ref": "x" }], "revoked_at": at(-DAY) },
        ]),
        Req::ProfilePreview { .. } => json!({ "command": ["pnpm", "--filter", "checkout", "dev"], "environment": "development", "sha256": "9f2c41d07b3ae65512aa8840cc19", "mapping": [
            { "key": "STRIPE_SECRET_KEY", "ref": "aegis://checkout/development/stripe-secret-key" },
            { "key": "DATABASE_URL", "ref": "aegis://checkout/development/database-url" },
        ] }),
        Req::ImportPreview { namespace, environment, .. } => json!(["STRIPE_SECRET_KEY", "DATABASE_URL", "SENTRY_DSN", "WEBHOOK_SECRET"].map(|k| json!({ "key": k, "ref": format!("aegis://{namespace}/{environment}/{}", k.to_lowercase().replace('_', "-")) }))),
        Req::Findings {} => json!(findings()),
        Req::Security {} => json!({
            "findings": findings().into_iter().filter(|f| f["status"] == "open").collect::<Vec<_>>(),
            "duplicates": [
                { "names": ["STRIPE_SECRET_KEY", "PAYMENTS_KEY"], "projects": ["checkout", "lumen-storefront"], "locations": [1, 2, 3] },
                { "names": ["WEBHOOK_SECRET"], "projects": ["checkout", "web"], "locations": [1, 2] },
                { "names": ["PG_PASSWORD", "POSTGRES_PASSWORD", "DB_PASS"], "projects": [], "locations": [1, 2, 3, 4] },
            ],
            "shared_across_environments": [{
                "production": [{ "kind": "ref", "label": "aegis://checkout/production/stripe-secret-key", "environment": "production" }],
                "non_production": [{ "kind": "file", "label": home("clients/lumen/.env"), "environment": "development" }],
            }],
            "ref_duplicates": [{ "refs": ["aegis://notifications/production/sendgrid-api-key", "aegis://notifications/staging/sendgrid-api-key"] }],
            "conflicts": [{ "name": "DATABASE_URL", "distinct_values": 2, "project": "checkout", "environment": "development" }],
            "broken_refs": [{ "project": "checkout", "key": "WEBHOOK_SECRET", "environment": "production", "ref": "aegis://checkout/production/webhook-secret" }],
            "unencrypted_files": [home("northwind/checkout/.env.production"), home("northwind/identity/config/dev/signing.pem")],
        }),
        Req::AuditVerify {} => json!({ "valid": true, "events": 4218 }),
        Req::Audit { action } => {
            let e = |ago: i64, actor: &str, kind: &str, action: &str, target: &str, outcome: &str| json!({ "ts": at(-ago), "actor": actor, "actor_kind": kind, "action": action, "target": target, "outcome": outcome, "details": { "via": if kind == "owner" { "studio" } else { "gateway" } } });
            let mut all = vec![
                e(2, "claude-checkout", "agent", "service.invoke", "payments.list_charges", "allow"),
                e(4, "claude-checkout", "agent", "request.create", "payments.create_refund", "pending"),
                e(31, "owner", "owner", "secret.reveal", "aegis://checkout/staging/stripe-secret-key", "success"),
                e(52, "codex-web", "agent", "request.create", "web / dev", "pending"),
                e(3 * HOUR, "codex-web", "agent", "secret.describe", "aegis://identity/production/jwt-signing-key", "deny"),
                e(5 * HOUR, "owner", "owner", "request.approve", "claude-checkout", "success"),
                e(DAY + 40, "owner", "owner", "secret.put", "aegis://web/production/tls-certificate", "success"),
                e(2 * DAY, "ci-nightly", "ci", "runtime.inject", "checkout / migrate", "allow"),
                e(9 * DAY, "owner", "owner", "sync.apply", "aws-main:/checkout/production/stripe-secret-key", "success"),
                e(40 * DAY, "owner", "owner", "policy.apply", "", "success"),
            ];
            all.retain(|x| action.as_deref().is_none_or(|a| x["action"] == a));
            json!(all)
        }
        Req::Policy {} => json!({
            "applied": { "sha256": "7c1f0e5ab9d2e8841f60", "applied_at": at(-12 * DAY), "applied_by": "owner" },
            "policy": { "default": "deny", "require_isolation": false, "rules": [
                { "id": "agents-read-inventory", "effect": "allow", "principals": [{ "kind": "agent" }], "operations": ["inventory.read", "secret.describe"] },
                { "id": "checkout-staging-payments", "effect": "allow", "require_approval": true, "principals": [{ "kind": "agent", "name": "claude-checkout" }], "operations": ["service.invoke"], "projects": ["checkout"], "environments": ["staging"], "services": ["payments", "mailer"] },
                { "id": "ci-migrations", "effect": "allow", "principals": [{ "kind": "ci" }], "operations": ["runtime.inject"], "projects": ["checkout"], "environments": ["staging", "production"] },
                { "id": "never-production-from-agents", "effect": "deny", "principals": [{ "kind": "agent" }], "operations": ["runtime.inject", "service.invoke"], "environments": ["production"] },
            ] },
        }),
        Req::Doctor {} => doctor(true),
        Req::SyncPlan { .. } => json!([
            { "provider": "aws-main", "item": "/checkout/production/stripe-secret-key", "state": "drift", "detail": "version 3 is deployed" },
            { "provider": "github-platform", "item": "environments/production/secrets/STRIPE_SECRET_KEY", "state": "missing", "detail": "" },
        ]),
        Req::SecretValue { .. } => {
            use base64::Engine as _;
            json!({ "value_b64": base64::engine::general_purpose::STANDARD.encode("a made-up value for this picture") })
        }
        _ => {

            json!({})
        }
    }
}

/// A folder with two synthetic projects, for the sheet that sets them up. It is left in the
/// build directory, so that the picture shows the same path every time.
#[allow(dead_code)]
pub fn projects_folder() -> String {
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("projects");
    for (name, env) in [
        (
            "checkout",
            "OPENAI_API_KEY=synthetic-a\nMAIL_TOKEN=\nSTRIPE_SECRET_KEY=sk_live_synthetic\n",
        ),
        ("web", "SESSION_SECRET=synthetic-b\n"),
    ] {
        let d = base.join(name);
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(d.join(".env"), env).unwrap();
    }
    base.display().to_string()
}
