//! Human operations shared by the CLI and Studio (`aegis_core::admin`): audit trail with the
//! front end, agent refusal, scan progress, finding review and backup verification.
use aegis_core::admin::{self, Via};
use aegis_core::discovery::ScanProgress;
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use aegis_core::vault::{KeyBackend, Vault};
use std::fs;

const CANARY: &str = "AEGIS-CANARY-adminops0000001";

fn clear_markers() {
    for k in aegis_core::runtime::AGENT_MARKERS {
        // SAFETY: the only test of this binary, before any thread is spawned.
        unsafe { std::env::remove_var(k) };
    }
}

#[test]
fn admin_operations_audit_progress_triage_and_backup_verify() {
    clear_markers();
    let d = tempfile::Builder::new()
        .prefix("aadmin")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(d.path().join("home"));
    let out = admin::init(&home, Some(KeyBackend::File), true, Via::Studio).unwrap();
    assert_eq!(out.backend, "file");
    assert!(
        admin::init(&home, None, true, Via::Studio).is_err(),
        "init twice"
    );

    let root = d.path().join("code");
    fs::create_dir_all(root.join("app")).unwrap();
    fs::write(root.join("app/package.json"), "{\"name\":\"app\"}").unwrap();
    fs::write(
        root.join("app/.env"),
        format!("STRIPE_SECRET_KEY=sk_live_{CANARY}\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nPORT=8080\n"),
    )
    .unwrap();
    let mut reg = Registry::open(&home).unwrap();
    admin::add_root(&reg, &root, &[], false, Via::Studio).unwrap();

    // Progress counters end in "done" with every file counted.
    let p = ScanProgress::default();
    let s = admin::scan(&home, &mut reg, false, None, Some(&p), Via::Studio).unwrap();
    let v = p.view();
    assert_eq!(v.phase, "done");
    assert_eq!(v.roots_total, 1);
    assert_eq!(v.roots_done, 1);
    assert_eq!(v.files_done, s.report.files_seen);
    assert_eq!(v.files_total, s.report.files_seen);
    assert!(!format!("{v:?}").contains(CANARY));

    // Review a finding; an unknown status or id is refused; a change to the file reopens it.
    let f = aegis_core::ops::findings(&reg, None, 100).unwrap();
    let first = f.first().expect("the .env file yields a finding");
    assert_eq!(first.status, "open");
    let t = admin::triage_finding(&reg, first.id, "false_positive", Via::Studio).unwrap();
    assert_eq!(t.status, "false_positive");
    assert!(admin::triage_finding(&reg, first.id, "ignored", Via::Studio).is_err());
    assert!(admin::triage_finding(&reg, 999_999, "accepted", Via::Studio).is_err());
    let unchanged = admin::scan(&home, &mut reg, false, None, None, Via::Cli).unwrap();
    assert_eq!(unchanged.report.updated, 0);
    assert!(
        aegis_core::ops::findings(&reg, None, 100)
            .unwrap()
            .iter()
            .any(|x| x.status == "false_positive"),
        "an unchanged file keeps its review"
    );
    fs::write(
        root.join("app/.env"),
        format!("STRIPE_SECRET_KEY=sk_live_{CANARY}x\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"),
    )
    .unwrap();
    admin::scan(&home, &mut reg, false, None, None, Via::Cli).unwrap();
    assert!(
        aegis_core::ops::findings(&reg, None, 100)
            .unwrap()
            .iter()
            .all(|x| x.status == "open"),
        "a modified file is reviewed again"
    );

    // Controlled import with a namespace plan, then a backup that verifies.
    let v = Vault::unlock(&home).unwrap();
    let file = root.join("app/.env");
    let plan = admin::import_mapping(&file, vec![], Some("app"), Some("development"), &[]).unwrap();
    assert!(
        plan.iter()
            .any(|(k, r)| k == "STRIPE_SECRET_KEY"
                && r == "aegis://app/development/stripe-secret-key")
    );
    let dry = admin::import_dotenv(&reg, &v, &file, &plan, true, Via::Studio).unwrap();
    assert!(
        !aegis_core::secrets::exists(&reg, "aegis://app/development/stripe-secret-key").unwrap()
    );
    let done = admin::import_dotenv(&reg, &v, &file, &plan, false, Via::Studio).unwrap();
    assert_eq!(dry.len(), done.len());
    assert!(
        aegis_core::secrets::exists(&reg, "aegis://app/development/stripe-secret-key").unwrap()
    );

    let bk = d.path().join("vault.aegis-backup");
    admin::backup(&home, &reg, &v, &bk, &[], Via::Studio).unwrap();
    let c = admin::verify_backup(&reg, &v, &bk, Via::Studio).unwrap();
    assert!(c.vault_files >= 2);
    assert_eq!(c.readable_vault_files, c.vault_files);
    let mut bytes = fs::read(&bk).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x5a;
    let bad = d.path().join("tampered.aegis-backup");
    fs::write(&bad, &bytes).unwrap();
    assert!(admin::verify_backup(&reg, &v, &bad, Via::Studio).is_err());

    // Every human operation names its front end in the audit log; no value is recorded.
    let events = aegis_core::audit::query(
        &reg,
        &aegis_core::audit::AuditQuery {
            limit: Some(500),
            ..Default::default()
        },
    )
    .unwrap();
    let text = serde_json::to_string(&events).unwrap();
    assert!(!text.contains(CANARY));
    for action in [
        "init",
        "roots.add",
        "inventory.scan",
        "finding.triage",
        "secret.import",
        "backup.create",
        "backup.verify",
    ] {
        assert!(
            events.iter().any(|e| e.action == action
                && e.details.get("via").and_then(|v| v.as_str()) == Some("studio")),
            "{action} recorded with via=studio"
        );
    }
    aegis_core::audit::verify_chain(&reg).unwrap();

    // With an agent marker present, operations that widen access are refused.
    // SAFETY: single-threaded test (see above).
    unsafe { std::env::set_var("AEGIS_AGENT", "lab") };
    let e = admin::import_dotenv(&reg, &v, &file, &plan, false, Via::Studio).unwrap_err();
    assert!(e.message.contains("human"), "{}", e.message);
    assert!(admin::backup(&home, &reg, &v, &d.path().join("x"), &[], Via::Studio).is_err());
    assert!(admin::share(&reg, "other", "app", Via::Studio).is_err());
    assert!(admin::triage_finding(&reg, first.id, "accepted", Via::Studio).is_err());
    // A dry run and reducing access stay possible.
    admin::import_dotenv(&reg, &v, &file, &plan, true, Via::Studio).unwrap();
    unsafe { std::env::remove_var("AEGIS_AGENT") };
}
