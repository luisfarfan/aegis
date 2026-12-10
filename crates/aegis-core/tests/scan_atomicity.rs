//! The derived tables a scan rebuilds (manifest bindings, edges, the search index) are
//! replaced in one transaction. Rebuilt row by row, a reader running while another worktree
//! was scanned saw a project with none or only some of its bindings (REIN contract lab,
//! `[b] 3. requires ['DOCS_API_KEY']`), and a scan failing midway left them that way.

use aegis_core::discovery;
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use aegis_core::vault::{KeyBackend, Vault};
use std::fs;

const MANIFEST: &str = "version: 1
project: shop
environment: development
configuration:
  STRIPE_SECRET_KEY:
    ref: aegis://shop/development/stripe/secret-key
    access: runtime
  DOCS_API_KEY:
    ref: aegis://shop/development/docs/api-key
    access: brokered
    service: docs-api
";

fn bound(home: &AegisHome) -> Vec<String> {
    // a separate connection: what another process sees
    let reg = Registry::open(home).unwrap();
    let id = aegis_core::ops::projects(&reg)
        .unwrap()
        .into_iter()
        .find(|p| p.name == "shop")
        .unwrap()
        .id;
    let d = aegis_core::ops::project_detail(&reg, id, Some("development")).unwrap();
    let mut v: Vec<_> = d
        .requirements
        .into_iter()
        .filter(|r| r.bound.is_some())
        .map(|r| r.name)
        .collect();
    v.sort();
    v
}

#[test]
fn a_scan_never_leaves_a_project_with_part_of_its_bindings() {
    let d = tempfile::Builder::new()
        .prefix("aatom")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(d.path().join("home"));
    Vault::init(&home, KeyBackend::File).unwrap();
    let root = d.path().join("code");
    fs::create_dir_all(root.join("shop")).unwrap();
    fs::write(root.join("shop/package.json"), "{\"name\":\"shop\"}").unwrap();
    fs::write(root.join("shop/aegis.yaml"), MANIFEST).unwrap();
    let mut reg = Registry::open(&home).unwrap();
    discovery::add_root(&reg, &root, &[], false).unwrap();
    aegis_core::ops::scan(&home, &mut reg, false, None, None).unwrap();
    let all = vec!["DOCS_API_KEY".to_string(), "STRIPE_SECRET_KEY".to_string()];
    assert_eq!(bound(&home), all);

    // Stop the rebuild after its first binding: everything it did must be undone, and no
    // other connection may ever see the half-built set.
    reg.conn()
        .execute_batch(
            "CREATE TEMP TRIGGER midway AFTER INSERT ON bindings
             WHEN (SELECT COUNT(*) FROM bindings) >= 1
             BEGIN SELECT RAISE(ABORT, 'stopped midway'); END;",
        )
        .unwrap();
    assert!(aegis_core::ops::sync_manifests(&reg).is_err());
    assert_eq!(bound(&home), all, "a failed manifest sync left part of it");
    assert!(aegis_core::ops::scan(&home, &mut reg, false, None, None).is_err());
    assert_eq!(bound(&home), all, "a failed scan left part of its rebuild");
    assert!(reg.conn().is_autocommit(), "no transaction left open");

    // and with the trigger gone the same connection works again
    reg.conn().execute_batch("DROP TRIGGER midway").unwrap();
    aegis_core::ops::scan(&home, &mut reg, false, None, None).unwrap();
    assert_eq!(bound(&home), all);
}

#[test]
fn atomic_nests_and_rolls_back_only_its_own_part() {
    let d = tempfile::tempdir().unwrap();
    let home = AegisHome::at(d.path().join("home"));
    Vault::init(&home, KeyBackend::File).unwrap();
    let reg = Registry::open(&home).unwrap();
    let c = reg.conn();
    c.execute_batch("CREATE TEMP TABLE t(x)").unwrap();
    reg.atomic(|| {
        c.execute("INSERT INTO t VALUES (1)", []).unwrap();
        let inner: aegis_core::error::Result<()> = reg.atomic(|| {
            c.execute("INSERT INTO t VALUES (2)", []).unwrap();
            Err(aegis_core::error::Error::new(
                aegis_core::error::Code::Io,
                "inner fails",
            ))
        });
        assert!(inner.is_err());
        Ok(())
    })
    .unwrap();
    let n: i64 = c
        .query_row("SELECT group_concat(x) FROM t", [], |r| r.get(0))
        .map(|s: String| s.parse().unwrap())
        .unwrap();
    assert_eq!(n, 1);
    assert!(c.is_autocommit());
}
