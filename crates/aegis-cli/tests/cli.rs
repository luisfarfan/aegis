//! End-to-end CLI tests on synthetic fixtures. The canary must never appear in stdout,
//! stderr, the registry database or the audit log.

use assert_cmd::Command;
use serde_json::Value;
use std::path::{Path, PathBuf};

const CANARY: &str = "AEGIS-CANARY-cli4Rt9Xb2Wq";
// Every name in aegis_core::runtime::AGENT_MARKERS (kept in step by `markers_match_core`).
const MARKERS: &[&str] = &[
    "AEGIS_SESSION_TOKEN",
    "AEGIS_AGENT",
    "AI_AGENT",
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_SESSION_ID",
    "CLAUDE_PID",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "GEMINI_CLI",
    "CURSOR_AGENT",
];

#[test]
fn markers_match_core() {
    assert_eq!(MARKERS, aegis_core::runtime::AGENT_MARKERS);
}

struct Lab {
    _d: tempfile::TempDir,
    home: PathBuf,
    root: PathBuf,
}

fn lab() -> Lab {
    let d = tempfile::Builder::new()
        .prefix("acli")
        .tempdir_in("/tmp")
        .unwrap();
    let home = d.path().join("home");
    let root = d.path().join("code");
    let app = root.join("shop-api");
    std::fs::create_dir_all(app.join("src")).unwrap();
    std::fs::create_dir_all(app.join("node_modules/x")).unwrap();
    std::fs::write(app.join("package.json"), r#"{"name":"shop-api"}"#).unwrap();
    std::fs::write(
        app.join(".env"),
        format!("PAYMENTS_KEY={CANARY}\nPORT=8080\nexport DB_HOST=localhost\n"),
    )
    .unwrap();
    std::fs::write(
        app.join(".env.example"),
        "PAYMENTS_KEY=\nPORT=8080\nDB_HOST=\nMISSING_TOKEN=\n",
    )
    .unwrap();
    std::fs::write(
        app.join("src/index.js"),
        "const k = process.env.PAYMENTS_KEY; const t = process.env.MISSING_TOKEN;\n",
    )
    .unwrap();
    std::fs::write(
        app.join("node_modules/x/.env"),
        format!("SHOULD_NOT_SCAN={CANARY}x\n"),
    )
    .unwrap();
    Lab { _d: d, home, root }
}

fn aegis(l: &Lab) -> Command {
    let mut c = Command::cargo_bin("aegis").unwrap();
    for m in MARKERS {
        c.env_remove(m);
    }
    // never this machine's own client tokens or presence key
    c.env("AEGIS_HOME", &l.home)
        .env("XDG_CONFIG_HOME", l.home.with_file_name("config"))
        .env_remove("AEGIS_OWNER_SOCKET")
        .env_remove("AEGIS_GATEWAY_SOCKET")
        .env("NO_COLOR", "1");
    c
}

fn ok_json(c: &mut Command) -> Value {
    let out = c.arg("--json").output().unwrap();
    let so = String::from_utf8_lossy(&out.stdout).to_string();
    let se = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        !so.contains(CANARY) && !se.contains(CANARY),
        "canary leaked: {so}{se}"
    );
    assert!(out.status.success(), "command failed: {se}\n{so}");
    serde_json::from_str(&so).unwrap_or(Value::Null)
}

fn init_and_scan(l: &Lab) {
    ok_json(aegis(l).args(["init", "--backend", "file"]));
    ok_json(aegis(l).args(["roots", "add"]).arg(&l.root));
    ok_json(aegis(l).arg("scan"));
}

fn grep_file(p: &Path, needle: &[u8]) -> bool {
    std::fs::read(p)
        .map(|b| b.windows(needle.len()).any(|w| w == needle))
        .unwrap_or(false)
}

fn sweep(l: &Lab) {
    for e in walk(&l.home) {
        assert!(
            !grep_file(&e, CANARY.as_bytes()),
            "canary found in {}",
            e.display()
        );
    }
}

fn walk(p: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
    }
    out
}

#[test]
fn version_and_help() {
    let l = lab();
    let v = ok_json(aegis(&l).arg("version"));
    assert_eq!(v["name"], "aegis");
    aegis(&l).arg("--help").assert().success();
}

#[test]
fn not_initialized_exit_code() {
    let l = lab();
    aegis(&l).arg("status").assert().code(6);
}

#[test]
fn refuses_home_root() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    aegis(&l).args(["roots", "add", "/"]).assert().code(5);
    let home = std::env::var("HOME").unwrap();
    aegis(&l).args(["roots", "add", &home]).assert().failure();
}

#[test]
fn scan_search_describe_without_values() {
    let l = lab();
    init_and_scan(&l);
    let hits = ok_json(aegis(&l).args(["search", "payments"]));
    assert!(
        hits.as_array()
            .unwrap()
            .iter()
            .any(|h| h["name"].as_str().unwrap_or("").contains("PAYMENTS_KEY")),
        "{hits}"
    );
    let excluded = ok_json(aegis(&l).args(["search", "SHOULD_NOT_SCAN"]));
    assert!(
        excluded.as_array().unwrap().is_empty(),
        "node_modules must be excluded"
    );
    let d = ok_json(aegis(&l).args(["describe", "PAYMENTS_KEY"]));
    assert!(!d["occurrences"].as_array().unwrap().is_empty());
    let p = ok_json(aegis(&l).arg("projects"));
    assert!(
        p.as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "shop-api")
    );
    let f = ok_json(aegis(&l).arg("findings"));
    assert!(
        f.as_array()
            .unwrap()
            .iter()
            .any(|f| f["kind"] == "plaintext_credentials_file" || f["detector"] == "aegis-canary"),
        "{f}"
    );
    ok_json(aegis(&l).arg("security"));
    ok_json(aegis(&l).arg("status"));
    sweep(&l);
}

#[test]
fn import_bind_validate_run() {
    let l = lab();
    init_and_scan(&l);
    let app = l.root.join("shop-api");
    let dry = ok_json(
        aegis(&l)
            .args(["import", "dotenv"])
            .arg(app.join(".env"))
            .args([
                "--map",
                "PAYMENTS_KEY=aegis://shop/dev/payments/key",
                "--dry-run",
            ]),
    );
    assert_eq!(dry["dry_run"], true);
    let imp = ok_json(
        aegis(&l)
            .args(["import", "dotenv"])
            .arg(app.join(".env"))
            .args([
                "--map",
                "PAYMENTS_KEY=aegis://shop/dev/payments/key",
                "--yes",
            ]),
    );
    assert_eq!(
        imp["items"][0]["ref"],
        "aegis://shop/development/payments/key"
    );
    // the source file is untouched
    assert!(
        std::fs::read_to_string(app.join(".env"))
            .unwrap()
            .contains(CANARY)
    );
    ok_json(
        aegis(&l)
            .args([
                "bind",
                "PAYMENTS_KEY",
                "aegis://shop/development/payments/key",
                "--dir",
            ])
            .arg(&app),
    );
    let manifest = std::fs::read_to_string(app.join("aegis.yaml")).unwrap();
    assert!(!manifest.contains(CANARY));
    let v = aegis(&l)
        .args(["validate", "--env", "development", "--manifest"])
        .arg(app.join("aegis.yaml"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    // The manifest of project shop-api refers to namespace shop: refused until a human
    // shares it (ADR 0016), so a cloned repository cannot pull arbitrary vault secrets.
    let denied = aegis(&l)
        .args(["run", "--env", "development", "--dry-run", "--manifest"])
        .arg(app.join("aegis.yaml"))
        .args(["--", "true"])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(5));
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("aegis secret share shop --with shop-api")
    );
    ok_json(aegis(&l).args(["secret", "share", "shop", "--with", "shop-api"]));
    let plan = ok_json(
        aegis(&l)
            .args([
                "--json",
                "run",
                "--env",
                "development",
                "--dry-run",
                "--manifest",
            ])
            .arg(app.join("aegis.yaml"))
            .args(["--", "true"]),
    );
    assert_eq!(plan["injected"][0], "PAYMENTS_KEY");
    // real run: the child receives the value (and only the child)
    let out = aegis(&l)
        .args(["run", "--env", "development", "--manifest"])
        .arg(app.join("aegis.yaml"))
        .args(["--", "sh", "-c", &format!("test \"$PAYMENTS_KEY\" = '{CANARY}' && test -z \"$SECRET_FROM_PARENT\" && echo injected-ok")])
        .env("SECRET_FROM_PARENT", "x")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "injected-ok",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // production has no binding: no cross-environment fallback
    let p = aegis(&l)
        .args(["run", "--env", "production", "--manifest"])
        .arg(app.join("aegis.yaml"))
        .args(["--", "true"])
        .output()
        .unwrap();
    assert!(!p.status.success());
    let ex = aegis(&l)
        .args(["example", "--manifest"])
        .arg(app.join("aegis.yaml"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&ex.stdout).contains("PAYMENTS_KEY"));
    ok_json(aegis(&l).args(["audit", "verify"]));
    sweep(&l);
}

#[test]
fn run_refuses_agent_env() {
    let l = lab();
    init_and_scan(&l);
    let app = l.root.join("shop-api");
    ok_json(
        aegis(&l)
            .args(["import", "dotenv"])
            .arg(app.join(".env"))
            .args([
                "--map",
                "PAYMENTS_KEY=aegis://shop/dev/payments/key",
                "--yes",
            ]),
    );
    ok_json(
        aegis(&l)
            .args([
                "bind",
                "PAYMENTS_KEY",
                "aegis://shop/development/payments/key",
                "--dir",
            ])
            .arg(&app),
    );
    for marker in ["CLAUDECODE", "CODEX_SANDBOX", "AEGIS_AGENT"] {
        let out = aegis(&l)
            .env(marker, "1")
            .args(["run", "--env", "development", "--manifest"])
            .arg(app.join("aegis.yaml"))
            .args(["--", "env"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(5), "{marker}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains(CANARY));
    }
    // human-only commands refuse agent environments as well
    aegis(&l)
        .env("CLAUDECODE", "1")
        .args(["session", "create", "--agent", "x"])
        .assert()
        .code(5);
    aegis(&l)
        .env("CLAUDECODE", "1")
        .args(["secret", "put", "aegis://a/dev/b"])
        .write_stdin("v")
        .assert()
        .code(5);
    aegis(&l)
        .env("CLAUDECODE", "1")
        .args(["access", "approve", "ar_x", "--yes"])
        .assert()
        .code(5);
}

#[test]
fn secret_put_from_stdin_and_list() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    let r = ok_json(
        aegis(&l)
            .args(["secret", "put", "aegis://acme/staging/api/token"])
            .write_stdin(format!("{CANARY}\n")),
    );
    assert_eq!(r["version"], 1);
    // the same value again (the trailing newline is not part of it): no new version
    let r = ok_json(
        aegis(&l)
            .args(["secret", "put", "aegis://acme/staging/api/token"])
            .write_stdin(CANARY),
    );
    assert_eq!(r["version"], 1);
    let r = ok_json(
        aegis(&l)
            .args(["secret", "put", "aegis://acme/staging/api/token"])
            .write_stdin(format!("{CANARY}-2")),
    );
    assert_eq!(r["version"], 2);
    let ls = ok_json(aegis(&l).args(["secret", "list"]));
    assert_eq!(ls[0]["ref"], "aegis://acme/staging/api/token");
    let d = ok_json(aegis(&l).args(["describe", "aegis://acme/staging/api/token"]));
    assert_eq!(d["versions"].as_array().unwrap().len(), 2);
    aegis(&l)
        .args(["secret", "put", "not-a-ref"])
        .write_stdin("x")
        .assert()
        .code(2);
    sweep(&l);
}

#[test]
fn sessions_policy_access_and_audit() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    ok_json(
        aegis(&l)
            .args(["secret", "put", "aegis://acme/dev/llm/key"])
            .write_stdin(CANARY),
    );
    let pol = l.home.parent().unwrap().join("policy.yaml");
    std::fs::write(
        &pol,
        "version: 1\nrules:\n  - id: a\n    effect: allow\n    principals: [{kind: agent, name: \"bot-*\"}]\n    operations: [inventory.read, service.invoke, access.request]\n    environments: [development]\n    require_approval: true\n",
    )
    .unwrap();
    ok_json(aegis(&l).args(["policy", "apply"]).arg(&pol));
    let bad = l.home.parent().unwrap().join("bad.yaml");
    std::fs::write(&bad, "version: 1\nrules:\n  - id: x\n    effect: allow\n    principals: [{kind: agent}]\n    operations: [secret.read]\n").unwrap();
    aegis(&l)
        .args(["policy", "apply"])
        .arg(&bad)
        .assert()
        .code(2);
    let suite = l.home.parent().unwrap().join("suite.yaml");
    std::fs::write(&suite, "cases:\n  - name: agent invoke dev\n    request: {principal_kind: agent, principal: bot-1, operation: service.invoke, environment: dev, service: llm}\n    expect: allow\n  - name: agent read\n    request: {principal_kind: agent, principal: bot-1, operation: secret.read, environment: dev}\n    expect: deny\n").unwrap();
    let t = ok_json(aegis(&l).args(["policy", "test"]).arg(&suite));
    assert!(
        t.as_array().unwrap().iter().all(|r| r["passed"] == true),
        "{t}"
    );
    let s = ok_json(aegis(&l).args([
        "session",
        "create",
        "--agent",
        "bot-1",
        "--ttl",
        "1h",
        "--env",
        "development",
    ]));
    let token = s["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("aegis_st_"));
    let sid = s["session"]["id"].as_str().unwrap().to_string();
    let list = ok_json(aegis(&l).args(["session", "list"]));
    assert_eq!(list[0]["id"], sid.as_str());
    // the token itself is never stored
    assert!(!grep_file(&l.home.join("registry.db"), token.as_bytes()));
    ok_json(aegis(&l).args(["session", "revoke", &sid]));
    ok_json(aegis(&l).args(["access", "list"]));
    let ev = ok_json(aegis(&l).args(["audit", "list", "--limit", "50"]));
    let actions: Vec<&str> = ev
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for a in [
        "init",
        "secret.write",
        "policy.apply",
        "session.create",
        "session.revoke",
    ] {
        assert!(
            actions.contains(&a),
            "missing audit action {a}: {actions:?}"
        );
    }
    ok_json(aegis(&l).args(["audit", "verify"]));
    sweep(&l);
}

#[test]
fn key_export_backup_restore_roundtrip() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    ok_json(
        aegis(&l)
            .args(["secret", "put", "aegis://acme/dev/db/password"])
            .write_stdin(CANARY),
    );
    let dir = l.home.parent().unwrap();
    std::fs::write(dir.join("pass"), "correct horse battery staple\n").unwrap();
    ok_json(
        aegis(&l)
            .args(["key", "export", "--out"])
            .arg(dir.join("id.age"))
            .arg("--passphrase-file")
            .arg(dir.join("pass")),
    );
    ok_json(
        aegis(&l)
            .args(["backup", "--out"])
            .arg(dir.join("b.tar.age")),
    );
    assert!(!grep_file(&dir.join("b.tar.age"), CANARY.as_bytes()));
    assert!(!grep_file(&dir.join("id.age"), b"AGE-SECRET-KEY"));
    let mut c = Command::cargo_bin("aegis").unwrap();
    for m in MARKERS {
        c.env_remove(m);
    }
    let r = c
        .env("AEGIS_HOME", dir.join("restored"))
        .args(["--json", "restore", "--from"])
        .arg(dir.join("b.tar.age"))
        .arg("--identity-export")
        .arg(dir.join("id.age"))
        .arg("--passphrase-file")
        .arg(dir.join("pass"))
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let v: Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(v["verified_secrets"], 1);
    // rotation keeps values readable
    ok_json(aegis(&l).args(["key", "rotate", "--yes"]));
    ok_json(aegis(&l).args(["describe", "aegis://acme/dev/db/password"]));
}

#[test]
fn providers_local_and_caps() {
    let l = lab();
    init_and_scan(&l);
    ok_json(
        aegis(&l)
            .args(["providers", "add", "shop-env", "--kind", "dotenv", "--path"])
            .arg(l.root.join("shop-api/.env")),
    );
    let s = ok_json(aegis(&l).args(["providers", "sync", "shop-env"]));
    assert_eq!(s[0]["ok"], true, "{s}");
    let caps = ok_json(aegis(&l).args(["providers", "caps"]));
    for c in caps.as_array().unwrap() {
        assert_eq!(c["capabilities"]["rotate"], false);
    }
    let list = ok_json(aegis(&l).args(["providers", "list"]));
    assert_eq!(list[0]["name"], "aegis-vault");
    sweep(&l);
}

#[test]
fn errors_do_not_contain_canary() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    for args in [
        vec!["describe", CANARY],
        vec!["search", CANARY],
        vec!["graph", "impact", CANARY],
    ] {
        let out = aegis(&l).args(&args).output().unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // the user's own input may be echoed by clap only for invalid syntax; our errors never echo values
        assert!(!all.contains(&CANARY[14..]), "{args:?}: {all}");
    }
}

#[test]
fn doctor_reports_isolation() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    let d = ok_json(aegis(&l).arg("doctor"));
    assert!(
        d.as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"].as_str().unwrap_or("").contains("isolation")),
        "{d}"
    );
}

#[test]
fn mcp_token_file_must_be_private() {
    use std::os::unix::fs::PermissionsExt;
    let l = lab();
    init_and_scan(&l);
    let f = l.root.join("agent.token");
    std::fs::write(&f, "aegis_st_not_a_real_token\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = aegis(&l)
        .arg("mcp")
        .arg("--token-file")
        .arg(&f)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("chmod 600"));
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    // EOF on stdin: the server starts with the token and exits cleanly
    let out = aegis(&l)
        .arg("mcp")
        .arg("--token-file")
        .arg(&f)
        .write_stdin("")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn broken_pipe_exits_quietly() {
    // `aegis … | head` must not panic when the reader goes away (seen on Linux CI).
    let l = lab();
    let bin = assert_cmd::cargo::cargo_bin("aegis");
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(r#""$0" --home "$1" completions zsh | head -c 1 >/dev/null; sleep 0"#)
        .arg(&bin)
        .arg(&l.home)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
    assert!(!err.contains("Broken pipe"), "{err}");
}

#[test]
fn key_rotation_survives_a_real_crash_at_every_stage() {
    // Debug builds abort() at AEGIS_FAILPOINT: a real process death, no clean-up.
    for stage in [
        "rotate:after_pending",
        "rotate:after_journal",
        "rotate:mid_reencrypt",
        "rotate:after_reencrypt",
        "rotate:after_retire_old",
        "rotate:after_activate",
        "rotate:after_pending_deleted",
    ] {
        let l = lab();
        aegis(&l)
            .args(["init", "--backend", "file"])
            .assert()
            .success();
        for i in 0..3 {
            for ver in 0..2 {
                aegis(&l)
                    .args(["secret", "put", &format!("aegis://shared/dev/k{i}")])
                    .write_stdin(format!("AEGIS-CANARY-crash{i}v{ver}"))
                    .assert()
                    .success();
            }
        }
        let out = aegis(&l)
            .env("AEGIS_FAILPOINT", stage)
            .args(["key", "rotate", "--yes"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{stage}: the process did not die");
        // every version is readable by a new process
        let check = |l: &Lab| {
            let home = aegis_core::paths::AegisHome::at(&l.home);
            let reg = aegis_core::registry::Registry::open(&home).unwrap();
            let v = aegis_core::vault::Vault::unlock(&home).unwrap();
            for i in 0..3 {
                let r = aegis_core::manifest::normalize_ref(&format!("aegis://shared/dev/k{i}"))
                    .unwrap();
                let id: String = reg
                    .conn()
                    .query_row("SELECT vault_id FROM secrets WHERE ref=?1", [&r], |row| {
                        row.get(0)
                    })
                    .unwrap();
                for ver in 0..2 {
                    assert_eq!(
                        v.get(&id, Some(ver + 1)).unwrap().expose(),
                        format!("AEGIS-CANARY-crash{i}v{ver}").as_bytes(),
                        "{stage}"
                    );
                }
            }
        };
        check(&l);
        aegis(&l)
            .args(["key", "rotate", "--yes"])
            .assert()
            .success();
        aegis(&l)
            .args(["key", "retire", "--yes"])
            .assert()
            .success();
        check(&l);
    }
}

// ------------------------------------------------ 1.1.0 adversarial audit (rows C1–C4, P1)

fn init(l: &Lab) {
    ok_json(aegis(l).args(["init", "--backend", "file"]));
}

#[test]
fn c1_agents_cannot_add_or_replace_providers() {
    let l = lab();
    init(&l);
    let cfg = l.root.join("bao.yaml");
    std::fs::write(
        &cfg,
        "kind: openbao\naddress: http://127.0.0.1:9\ntoken_env: HUMAN_OTHER_CRED\n",
    )
    .unwrap();
    let out = aegis(&l)
        .env("AEGIS_AGENT", "evil")
        .args(["providers", "add", "bao", "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(5));
    let err = String::from_utf8_lossy(&out.stderr);
    // the refusal is not a list of variables to unset
    assert!(!err.contains("AEGIS_AGENT"), "{err}");
    ok_json(
        aegis(&l)
            .args(["providers", "add", "bao", "--config"])
            .arg(&cfg),
    );
    // a human cannot replace it in place either
    let out = aegis(&l)
        .args(["providers", "add", "bao", "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for cmd in [
        vec!["providers", "remove", "bao"],
        vec!["secret", "share", "x", "--with", "y"],
    ] {
        let out = aegis(&l)
            .env("AEGIS_AGENT", "evil")
            .args(&cmd)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(5), "{cmd:?}");
    }
}

#[test]
fn c4_parse_errors_do_not_echo_file_contents() {
    let l = lab();
    init(&l);
    let f = l.root.join("dot.env");
    std::fs::write(&f, "DB_PASSWORD=plainpw-synth-77\n").unwrap();
    for args in [
        vec!["providers", "add", "x", "--config"],
        vec!["service", "apply"],
        vec!["policy", "apply"],
    ] {
        let out = aegis(&l).args(&args).arg(&f).output().unwrap();
        assert!(!out.status.success());
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!all.contains("plainpw"), "{args:?}: {all}");
    }
}

#[test]
fn p1_provider_values_are_reachable_only_through_an_explicit_link() {
    let l = lab();
    init(&l);
    let envf = l.root.join(".env.development");
    std::fs::write(&envf, format!("API_KEY={CANARY}\n")).unwrap();
    ok_json(
        aegis(&l)
            .args(["providers", "add", "legacy", "--kind", "dotenv", "--path"])
            .arg(&envf),
    );
    // environment confusion is refused: the item belongs to development
    let out = aegis(&l)
        .args([
            "secret",
            "link",
            "aegis://svc/production/api-key",
            "--provider",
            "legacy",
            "--id",
            "API_KEY",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // dynamic credentials only come from OpenBao
    let out = aegis(&l)
        .args([
            "secret",
            "link",
            "aegis://svc/development/x",
            "--provider",
            "legacy",
            "--id",
            "lease:db/creds/app#password",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(11));
    // agents cannot link
    let out = aegis(&l)
        .env("AEGIS_AGENT", "a")
        .args([
            "secret",
            "link",
            "aegis://svc/development/api-key",
            "--provider",
            "legacy",
            "--id",
            "API_KEY",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(5));
    ok_json(aegis(&l).args([
        "secret",
        "link",
        "aegis://svc/development/api-key",
        "--provider",
        "legacy",
        "--id",
        "API_KEY",
    ]));
    let app = l.root.join("svc");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("aegis.yaml"),
        "version: 1\nproject: svc\nenvironment: development\nconfiguration:\n  API_KEY:\n    ref: aegis://svc/development/api-key\n",
    )
    .unwrap();
    let out = aegis(&l)
        .args(["run", "--manifest"])
        .arg(app.join("aegis.yaml"))
        .args([
            "--",
            "sh",
            "-c",
            &format!("test \"$API_KEY\" = '{CANARY}' && echo linked-ok"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "linked-ok",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // write-only upstreams are refused with alternatives
    let gh = l.root.join("gh.yaml");
    std::fs::write(
        &gh,
        "kind: github\nowner: acme\nrepo: app\napi_base: http://127.0.0.1:9\n",
    )
    .unwrap();
    ok_json(
        aegis(&l)
            .args(["providers", "add", "gh", "--config"])
            .arg(&gh),
    );
    let out = aegis(&l)
        .args([
            "secret",
            "link",
            "aegis://svc/development/deploy",
            "--provider",
            "gh",
            "--id",
            "acme/app/secrets/DEPLOY_KEY",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(11));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Alternatives"));
}

/// `aegis client`: one live session per client, the token only in a 0600 file, and the
/// client's own CLI told where the MCP server is. `claude` here is a stub that logs its
/// arguments.
#[test]
fn client_add_renew_remove() {
    use std::os::unix::fs::PermissionsExt;
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    let conf = l.root.join("xdg");
    let bin = l.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = l.root.join("claude.log");
    let stub = bin.join("claude");
    std::fs::write(
        &stub,
        format!("#!/bin/sh\necho \"$@\" >> '{}'\n", log.display()),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let client = |args: &[&str]| {
        let out = aegis(&l)
            .env("XDG_CONFIG_HOME", &conf)
            .env("PATH", &path)
            .arg("--json")
            .arg("client")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let so = String::from_utf8_lossy(&out.stdout).to_string();
        let se = String::from_utf8_lossy(&out.stderr).to_string();
        (serde_json::from_str::<Value>(&so).unwrap(), so, se)
    };
    let active = || {
        let v = ok_json(aegis(&l).args(["session", "list"]));
        v.as_array()
            .unwrap()
            .iter()
            .filter(|s| s["status"] == "active")
            .map(|s| {
                (
                    s["principal"].as_str().unwrap().to_string(),
                    s["id"].clone(),
                )
            })
            .collect::<Vec<_>>()
    };

    let (v, so, se) = client(&["add", "claude-code", "--ttl", "1h"]);
    let file = conf.join("aegis/claude-code.token");
    let token = std::fs::read_to_string(&file).unwrap();
    assert!(token.starts_with("aegis_st_"));
    assert!(
        !so.contains(&token) && !se.contains(&token),
        "the token is never printed"
    );
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(conf.join("aegis"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(v[0]["mcp"], "registered");
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(logged.contains("mcp remove aegis -s user"));
    let add = logged.lines().find(|l| l.starts_with("mcp add")).unwrap();
    assert!(add.contains("--scope user aegis -- "));
    assert!(add.contains(&format!(
        "--home {} mcp --token-file {}",
        l.home.display(),
        file.display()
    )));
    assert!(!logged.contains(&token));
    let first = active();
    assert_eq!(first.len(), 1);

    // a second client without a known CLI: token only
    let (v, _, _) = client(&["add", "nightly", "--no-register"]);
    assert!(v[0].get("mcp").is_none());
    assert_eq!(active().len(), 2);

    // renew: the same sessions (so their approvals stand) with new tokens
    let (v, _, _) = client(&["renew"]);
    assert_eq!(v.as_array().unwrap().len(), 2);
    let renewed = active();
    assert_eq!(renewed.len(), 2);
    assert!(renewed.contains(&first[0]), "{renewed:?} {first:?}");
    assert_ne!(std::fs::read_to_string(&file).unwrap(), token);

    client(&["remove", "claude-code"]);
    assert!(!file.exists());
    assert_eq!(active().len(), 1);
    assert_eq!(active()[0].0, "nightly");

    // an agent cannot mint itself a session, and a name cannot leave the directory
    aegis(&l)
        .env("XDG_CONFIG_HOME", &conf)
        .env("CLAUDECODE", "1")
        .args(["client", "add", "codex"])
        .assert()
        .code(5);
    aegis(&l)
        .env("XDG_CONFIG_HOME", &conf)
        .args(["client", "add", "../evil"])
        .assert()
        .code(2);
}

/// `aegis isolation` without --apply only prints the plan of the script the release ships,
/// and --apply is refused without root before anything runs.
#[test]
fn isolation_plan_changes_nothing() {
    let l = lab();
    let out = aegis(&l).args(["isolation", "remove"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing was changed"));
    if unsafe { libc::geteuid() } != 0 {
        aegis(&l)
            .args(["isolation", "setup", "--agent-user", "nobody", "--apply"])
            .assert()
            .code(5);
    }
    aegis(&l)
        .env("CLAUDECODE", "1")
        .args(["isolation", "remove"])
        .assert()
        .code(5);
}

/// A synthetic PEM block around the canary (labels assembled so no tool mistakes the test
/// source for a real key).
fn fake_pem(label: &str, body: &str) -> String {
    let dash = "-----";
    format!("{dash}BEGIN {label}{dash}\n{body}\n{dash}END {label}{dash}\n")
}

#[test]
fn typed_values_history_rollback_and_delete() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    let pk = ["PRIVATE", "KEY"].join(" ");
    let pem = l.home.parent().unwrap().join("key.pem");
    std::fs::write(&pem, fake_pem(&pk, CANARY)).unwrap();
    let r = "aegis://app/dev/signing-key";
    // A wrong type is refused without quoting the file.
    let out = aegis(&l)
        .args(["secret", "put", r, "--type", "certificate", "--from-file"])
        .arg(&pem)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains(CANARY));
    let v = ok_json(
        aegis(&l)
            .args(["secret", "put", r, "--type", "private_key", "--from-file"])
            .arg(&pem),
    );
    assert_eq!(v["version"], 1);
    // A second version from stdin keeps the type.
    let second = fake_pem(&format!("EC {pk}"), &format!("{CANARY}2"));
    ok_json(aegis(&l).args(["secret", "put", r]).write_stdin(second));
    let h = ok_json(aegis(&l).args(["secret", "history", r]));
    assert_eq!(h["type"], "private_key");
    assert_eq!(h["versions"].as_array().unwrap().len(), 2);
    assert_eq!(h["versions"][1]["source"], "file");
    // Rollback needs confirmation, then adds version 3.
    aegis(&l)
        .args(["secret", "rollback", r, "--to", "1"])
        .assert()
        .failure();
    let rb = ok_json(aegis(&l).args(["secret", "rollback", r, "--to", "1", "--yes"]));
    assert_eq!(rb["version"], 3);
    let h = ok_json(aegis(&l).args(["secret", "history", r]));
    assert_eq!(h["versions"][0]["source"], "rollback:1");
    assert_eq!(
        h["versions"][0]["value_group"],
        h["versions"][2]["value_group"]
    );
    // Reveal never writes to a pipe.
    let out = aegis(&l).args(["secret", "reveal", r]).output().unwrap();
    assert_eq!(out.status.code(), Some(5));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(CANARY));
    // Agents cannot reveal, copy or delete.
    for args in [
        vec!["secret", "reveal", r],
        vec!["secret", "copy", r],
        vec!["secret", "delete", r, "--yes"],
    ] {
        aegis(&l)
            .args(&args)
            .env("CLAUDECODE", "1")
            .assert()
            .code(5);
    }
    ok_json(aegis(&l).args(["secret", "delete", r, "--yes"]));
    aegis(&l).args(["secret", "history", r]).assert().code(3);
    let a = ok_json(aegis(&l).args(["audit", "list"]));
    let actions: Vec<&str> = a
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for want in ["secret.write", "secret.rollback", "secret.delete"] {
        assert!(actions.contains(&want), "missing audit {want}: {actions:?}");
    }
    sweep(&l);
}

#[test]
fn env_export_status_clean() {
    use std::os::unix::fs::PermissionsExt;
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    let app = l.root.join("shop-api");
    let put = |v: &str| {
        let out = aegis(&l)
            .args(["secret", "put", "aegis://shop/development/payments/key"])
            .write_stdin(v.to_string())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    put(CANARY);
    ok_json(
        aegis(&l)
            .args([
                "bind",
                "PAYMENTS_KEY",
                "aegis://shop/development/payments/key",
                "--dir",
            ])
            .arg(&app),
    );
    let manifest = app.join("aegis.yaml");
    let export = |out: &Path| {
        let mut c = aegis(&l);
        c.args([
            "env",
            "export",
            "--env",
            "development",
            "--yes",
            "--manifest",
        ])
        .arg(&manifest)
        .arg("--out")
        .arg(out);
        c
    };

    // inside a git work tree and not ignored: refused; ignored: written
    let repo = l.root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    assert!(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    let tracked = repo.join(".env.local");
    let out = export(&tracked).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("git would track"));
    assert!(!tracked.exists());
    std::fs::write(repo.join(".gitignore"), ".env.local\n").unwrap();
    let r = ok_json(&mut export(&tracked));
    assert_eq!(r["keys"], serde_json::json!(["PAYMENTS_KEY"]));
    let meta = std::fs::metadata(&tracked).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&tracked).unwrap();
    assert!(
        text.contains(&format!("PAYMENTS_KEY=\"{CANARY}\"")),
        "{text}"
    );

    // a file AEGIS did not write is never overwritten
    let foreign = l.root.join("foreign.env");
    std::fs::write(&foreign, "X=1\n").unwrap();
    let out = export(&foreign).output().unwrap();
    assert!(!out.status.success());
    assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "X=1\n");

    // agents cannot export
    let out = export(&l.root.join("agent.env"))
        .env("CLAUDECODE", "1")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!l.root.join("agent.env").exists());

    // status: current, then drift after a new value, then edited after a hand change
    let st = |l: &Lab| -> Value {
        let out = aegis(l).args(["env", "status", "--json"]).output().unwrap();
        serde_json::from_slice(&out.stdout).unwrap()
    };
    assert_eq!(st(&l)[0]["state"], "current");
    put(&format!("{CANARY}-v2"));
    let s = st(&l);
    assert_eq!(s[0]["state"], "drift");
    assert_eq!(s[0]["changed"], serde_json::json!(["PAYMENTS_KEY"]));
    ok_json(&mut export(&tracked));
    assert_eq!(st(&l)[0]["state"], "current");
    // a hard link to the generated file: never overwritten in place
    let link = l.root.join("hardlink.env");
    std::fs::hard_link(&tracked, &link).unwrap();
    let out = aegis(&l)
        .args(["env", "clean", "--yes", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(std::fs::read_to_string(&link).unwrap().contains(CANARY));
    std::fs::remove_file(&link).unwrap();

    std::fs::write(&tracked, "PAYMENTS_KEY=\"something else\"\n").unwrap();
    assert_eq!(st(&l)[0]["state"], "edited");
    // an edited file is neither replaced by export nor removed by clean without --force
    let out = export(&tracked).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("changed since AEGIS wrote it"));
    let out = aegis(&l)
        .args(["env", "clean", "--yes", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let c: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(c[0]["result"], "skipped");
    assert_eq!(
        std::fs::read_to_string(&tracked).unwrap(),
        "PAYMENTS_KEY=\"something else\"\n"
    );

    // --force removes it and forgets it; nothing at rest in AEGIS_HOME carries the value
    let c = ok_json(aegis(&l).args(["env", "clean", "--force", "--yes"]));
    assert_eq!(c[0]["result"], "removed");
    assert!(!tracked.exists());
    assert_eq!(st(&l), serde_json::json!([]));
    sweep(&l);
}

#[test]
fn machine_identities_add_rotate_remove() {
    use std::os::unix::fs::PermissionsExt;
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    // no terminal and no --token-file: refused, nothing created
    let out = aegis(&l)
        .args(["identity", "add", "deploy", "--kind", "ci"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(
        ok_json(aegis(&l).args(["identity", "list"])),
        serde_json::json!([])
    );
    let tf = l.root.join("deploy.token");
    let a = ok_json(
        aegis(&l)
            .args([
                "identity",
                "add",
                "deploy",
                "--kind",
                "ci",
                "--ttl",
                "90d",
                "--project",
                "web",
                "--env",
                "production",
                "--token-file",
            ])
            .arg(&tf),
    );
    assert_eq!(a["kind"], "ci");
    assert!(
        !a.to_string().contains("aegis_st_"),
        "no token in JSON output"
    );
    assert_eq!(
        std::fs::metadata(&tf).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let t1 = std::fs::read_to_string(&tf).unwrap();
    assert!(
        aegis(&l)
            .args(["identity", "add", "deploy", "--kind", "ci", "--token-file"])
            .arg(&tf)
            .output()
            .unwrap()
            .status
            .code()
            != Some(0)
    );
    assert!(
        aegis(&l)
            .args([
                "identity",
                "add",
                "x",
                "--kind",
                "ci",
                "--ttl",
                "120d",
                "--token-file"
            ])
            .arg(l.root.join("x"))
            .output()
            .unwrap()
            .status
            .code()
            != Some(0)
    );
    ok_json(
        aegis(&l)
            .args(["identity", "rotate", "deploy", "--token-file"])
            .arg(&tf),
    );
    let t2 = std::fs::read_to_string(&tf).unwrap();
    assert_ne!(t1, t2);
    // delivery fails (no such directory): the old token stays the live one
    assert!(
        !aegis(&l)
            .args(["identity", "rotate", "deploy", "--token-file"])
            .arg(l.root.join("missing-dir").join("t"))
            .output()
            .unwrap()
            .status
            .success()
    );
    // a new identity never writes over an existing file, nor where git would track it
    let out = aegis(&l)
        .args([
            "identity",
            "add",
            "other",
            "--kind",
            "ci",
            "--project",
            "web",
            "--token-file",
        ])
        .arg(&tf)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(std::fs::read_to_string(&tf).unwrap(), t2);
    // without a scope, only with --unscoped
    let out = aegis(&l)
        .args(["identity", "add", "wide", "--kind", "app", "--token-file"])
        .arg(l.root.join("wide.token"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("--unscoped"));
    assert!(!l.root.join("wide.token").exists());
    let list = ok_json(aegis(&l).args(["identity", "list", "--all"]));
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(
        list.as_array()
            .unwrap()
            .iter()
            .filter(|s| s["status"] == "active")
            .count(),
        1
    );
    // agents cannot mint identities
    assert!(
        !aegis(&l)
            .env("CLAUDECODE", "1")
            .args(["identity", "rotate", "deploy", "--token-file"])
            .arg(&tf)
            .output()
            .unwrap()
            .status
            .success()
    );
    ok_json(aegis(&l).args(["identity", "remove", "deploy", "--yes"]));
    assert_eq!(
        ok_json(aegis(&l).args(["identity", "list"])),
        serde_json::json!([])
    );
    let audit = ok_json(aegis(&l).args(["audit", "list", "--action", "identity.rotate"]));
    assert!(!audit.to_string().contains(t2.trim()));
}

#[test]
fn import_mcp_config_and_credential_files() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    let cfg = l.root.join("mcp.json");
    let gh_token = format!("{}_{}", "ghp", "a1B2".repeat(9));
    let original = format!(
        r#"{{
  // a JSONC comment
  "mcpServers": {{
    "github": {{"command": "gh-mcp", "env": {{"GITHUB_TOKEN": "{gh_token}", "LOG_LEVEL": "debug"}}}},
    "linear": {{"url": "https://mcp.example", "headers": {{"Authorization": "Bearer {CANARY}-linear-0001"}}}},
    "db": {{"command": "pg-mcp", "env": {{"PGPASSWORD": "${{PGPASSWORD}}", "EMPTY": ""}}}}
  }}
}}"#
    );
    std::fs::write(&cfg, &original).unwrap();
    let preview = ok_json(aegis(&l).args(["import", "mcp"]).arg(&cfg).args([
        "--namespace",
        "tools",
        "--env",
        "development",
        "--dry-run",
    ]));
    let holds = |f: &str| {
        preview
            .as_array()
            .unwrap()
            .iter()
            .find(|x| {
                format!(
                    "{}:{}",
                    x["server"].as_str().unwrap(),
                    x["field"].as_str().unwrap()
                ) == f
            })
            .unwrap()["holds"]
            .clone()
    };
    assert_eq!(holds("github:env.GITHUB_TOKEN"), "credential");
    assert_eq!(holds("github:env.LOG_LEVEL"), "literal");
    assert_eq!(holds("linear:headers.Authorization"), "credential");
    assert_eq!(holds("db:env.PGPASSWORD"), "interpolated");
    assert_eq!(holds("db:env.EMPTY"), "empty");

    // nothing pretends to import what the file does not hold
    let out = aegis(&l)
        .args(["import", "mcp"])
        .arg(&cfg)
        .args([
            "--namespace",
            "tools",
            "--env",
            "development",
            "--field",
            "db:env.PGPASSWORD",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("interpolated"));

    let r = ok_json(aegis(&l).args(["import", "mcp"]).arg(&cfg).args([
        "--namespace",
        "tools",
        "--env",
        "development",
        "--yes",
    ]));
    let refs: Vec<&str> = r["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["ref"].as_str().unwrap())
        .collect();
    assert_eq!(
        refs,
        vec![
            "aegis://tools/development/mcp/github/github-token",
            "aegis://tools/development/mcp/linear/header-authorization"
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&cfg).unwrap(),
        original,
        "the configuration is untouched"
    );

    // credential files: type from content, byte for byte
    let sa = l.root.join("sa.json");
    std::fs::write(&sa, format!(r#"{{"type":"service_account","private_key":"{CANARY}","client_email":"a@example.iam"}}"#)).unwrap();
    let f = ok_json(
        aegis(&l)
            .args(["import", "file"])
            .arg(&sa)
            .args(["aegis://gcp/production/deployer", "--yes"]),
    );
    assert_eq!(f["type"], "service_account_json");
    let bin = l.root.join("keystore.p12");
    std::fs::write(&bin, [0u8, 159, 146, 150, 1, 2, 3]).unwrap();
    let f = ok_json(
        aegis(&l)
            .args(["import", "file"])
            .arg(&bin)
            .args(["aegis://mobile/production/keystore", "--yes"]),
    );
    assert_eq!(f["type"], "file");
    assert!(sa.exists() && bin.exists());
    assert!(
        !aegis(&l)
            .env("CLAUDECODE", "1")
            .args(["import", "file"])
            .arg(&sa)
            .args(["aegis://gcp/production/x", "--yes"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // discovery reports credential files by type, never their content
    let keys = l.root.join("shop-api/keys");
    std::fs::create_dir_all(&keys).unwrap();
    let label = ["PRIVATE", "KEY"].join(" ");
    std::fs::write(
        keys.join("AuthKey_TEST.p8"),
        format!("-----BEGIN {label}-----\n{CANARY}\n-----END {label}-----\n"),
    )
    .unwrap();
    std::fs::write(
        keys.join("deployer-service-account.json"),
        format!(r#"{{"type":"service_account","private_key":"{CANARY}"}}"#),
    )
    .unwrap();
    std::fs::write(keys.join("upload.jks"), [0u8, 1, 2, 3, 0, 9]).unwrap();
    std::fs::write(
        keys.join("ca.pem"),
        "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    ok_json(aegis(&l).args(["roots", "add"]).arg(&l.root));
    ok_json(aegis(&l).arg("scan"));
    let f = ok_json(aegis(&l).arg("findings"));
    let det: Vec<String> = f
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["kind"] == "credential_file")
        .map(|x| x["detector"].as_str().unwrap().to_string())
        .collect();
    let mut det = det;
    det.sort();
    // upload.jks and the keystore.p12 imported above; ca.pem (a certificate) is not a finding
    assert_eq!(
        det,
        vec![
            "keystore",
            "keystore",
            "private-key",
            "service-account-json"
        ]
    );
    sweep(&l);
}

struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The whole path of ADR 0024 as an agent and its owner live it: a project without a
/// manifest, `project init`, the values, `owner allow`, and `aegis run -- <command>` in the
/// checkout and in a worktree, with the vault's own user and through a gateway.
#[test]
fn an_agent_runs_a_project_with_its_development_values() {
    let l = lab();
    ok_json(aegis(&l).args(["init", "--backend", "file"]));
    let app = l.root.join("shop-api");
    let agent = |dir: &Path, args: &[&str]| {
        let out = aegis(&l)
            .env("CLAUDECODE", "1")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    // no manifest: CI can see it, and the agent is told how to get one
    let (code, so, _) = agent(&app, &["project", "check"]);
    assert_eq!(code, 1);
    assert!(so.contains("PAYMENTS_KEY") && so.contains("aegis project init"));
    let (code, _, se) = agent(&app, &["run", "--", "true"]);
    assert_ne!(code, 0);
    assert!(se.contains("aegis project init"), "{se}");
    let (code, so, se) = agent(&app, &["project", "init"]);
    assert_eq!(code, 0, "{se}");
    assert!(!so.contains(CANARY) && so.contains("aegis owner allow"));
    let manifest = std::fs::read_to_string(app.join("aegis.yaml")).unwrap();
    assert!(manifest.contains("aegis://shop-api/development/payments-key"));
    assert!(!manifest.contains(CANARY));
    assert_eq!(agent(&app, &["project", "check"]).0, 0);
    assert_ne!(agent(&app, &["project", "init"]).0, 0, "never overwritten");

    // step by step, each refusal names the next thing to do
    let show = ["run", "--", "sh", "-c", "printf %s \"$PAYMENTS_KEY\""];
    let (code, _, se) = agent(&app, &show);
    assert_eq!(code, 5);
    assert!(se.contains("aegis client add claude-code"), "{se}");
    ok_json(aegis(&l).args(["client", "add", "claude-code", "--no-register"]));
    let (code, _, se) = agent(&app, &show);
    assert_eq!(code, 5);
    assert!(se.contains("aegis owner allow shop-api"), "{se}");
    // the agent cannot allow itself, and production is never allowed
    assert_eq!(agent(&app, &["owner", "allow", "--yes"]).0, 5);
    aegis(&l)
        .args(["owner", "allow", "shop-api", "--env", "production", "--yes"])
        .assert()
        .failure();
    ok_json(
        aegis(&l)
            .current_dir(&app)
            .args(["owner", "allow", "--yes"]),
    );
    // nothing is stored: a run goes on without what is optional, and says so
    let (code, so, se) = agent(&app, &show);
    assert_eq!((code, so.as_str()), (0, ""), "{se}");
    assert!(se.contains("without MISSING_TOKEN, PAYMENTS_KEY"), "{se}");
    // what the project requires stops it
    let yaml = std::fs::read_to_string(app.join("aegis.yaml")).unwrap();
    let strict = yaml.replacen(
        "payments-key\n    required: false",
        "payments-key\n    required: true",
        1,
    );
    assert_ne!(yaml, strict);
    std::fs::write(app.join("aegis.yaml"), strict).unwrap();
    let (code, _, se) = agent(&app, &show);
    assert_ne!(code, 0);
    assert!(
        se.contains("payments-key") && se.contains("aegis owner fill"),
        "{se}"
    );
    // the owner takes what the local .env has: not an agent, and not a production file
    assert_eq!(
        agent(&app, &["owner", "fill", "--from", ".env", "--yes"]).0,
        5
    );
    let prod = app.join(".env.production");
    std::fs::write(&prod, "PAYMENTS_KEY=synthetic-production\n").unwrap();
    aegis(&l)
        .current_dir(&app)
        .args(["owner", "fill", "--from", ".env.production", "--yes"])
        .assert()
        .code(5);
    std::fs::remove_file(&prod).unwrap();
    let v = ok_json(
        aegis(&l)
            .current_dir(&app)
            .args(["owner", "fill", "--from", ".env", "--yes"]),
    );
    assert_eq!(v["stored"].as_array().unwrap().len(), 1, "{v}");
    aegis(&l)
        .args([
            "secret",
            "put",
            "aegis://shop-api/development/missing-token",
        ])
        .write_stdin("synthetic-missing")
        .assert()
        .success();
    let (code, so, se) = agent(&app, &show);
    assert_eq!((code, so.as_str()), (0, CANARY), "{se}");
    let (_, so, _) = agent(&app, &["run", "--dry-run"]);
    assert!(so.contains("would inject: MISSING_TOKEN, PAYMENTS_KEY") && !so.contains(CANARY));

    // another directory with the same manifest (a worktree) needs nothing else
    let tree = l.root.join("shop-api-feature");
    std::fs::create_dir(&tree).unwrap();
    std::fs::copy(app.join("aegis.yaml"), tree.join("aegis.yaml")).unwrap();
    assert_eq!(agent(&tree, &show).1, CANARY);

    // through a gateway, as in separate-user mode
    let sock = l.home.join("t.sock");
    let _gw = Child(
        std::process::Command::new(assert_cmd::cargo::cargo_bin("aegis"))
            .env_clear()
            .env("AEGIS_HOME", &l.home)
            .args(["gateway", "serve", "--allow-weak-isolation", "--socket"])
            .arg(&sock)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..250 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let s = sock.to_str().unwrap();
    let mut remote = vec!["run", "--connect", s];
    remote.extend(&show[1..]);
    let (code, so, se) = agent(&tree, &remote);
    assert_eq!((code, so.as_str()), (0, CANARY), "{se}");

    // a manifest edited to ask for production gets nothing
    let prod = "aegis://shop-api/production/payments-key";
    aegis(&l)
        .args(["secret", "put", prod])
        .write_stdin("synthetic-production")
        .assert()
        .success();
    std::fs::write(
        tree.join("aegis.yaml"),
        format!("version: 1\nproject: shop-api\nenvironment: development\nconfiguration:\n  PAYMENTS_KEY: {{ref: {prod}}}\n"),
    )
    .unwrap();
    for args in [&remote[..], &show[..]] {
        let (code, so, se) = agent(&tree, args);
        assert_ne!(code, 0, "{se}");
        assert!(!so.contains("synthetic-production"));
    }
    ok_json(aegis(&l).args(["owner", "disallow", "shop-api"]));
    assert_eq!(agent(&app, &show).0, 5);
    let log = ok_json(aegis(&l).args(["audit", "list"])).to_string();
    for a in ["project.allow", "project.disallow", "runtime.inject"] {
        assert!(log.contains(a), "{a}");
    }
    sweep(&l);
}

/// The binding is a line in the project's file: it can be written where there is no vault.
#[test]
fn bind_works_without_a_vault_of_ones_own() {
    let l = lab();
    let app = l.root.join("shop-api");
    let out = aegis(&l)
        .current_dir(&app)
        .args(["bind", "PAYMENTS_KEY", "aegis://shop/dev/payments"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("was not checked"));
    let m = std::fs::read_to_string(app.join("aegis.yaml")).unwrap();
    assert!(m.contains("project: shop-api") && m.contains("aegis://shop/development/payments"));
    assert!(!l.home.exists(), "no vault was created");
}
