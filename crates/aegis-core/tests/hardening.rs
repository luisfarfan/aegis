//! Discovery hardening (THREAT_MODEL T5, T11, T12): symlink escapes and loops, excluded
//! sensitive directories, and no plaintext value in any SQLite page after a scan + import.
use aegis_core::discovery;
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use aegis_core::secret::SecretValue;
use aegis_core::vault::{KeyBackend, Vault};
use std::fs;
use std::path::Path;

const CANARY: &str = "AEGIS-CANARY-hardening0000001";
const OUTSIDE: &str = "AEGIS-CANARY-outsideroot00001";
const EXCLUDED: &str = "AEGIS-CANARY-excludeddir00001";

struct Lab {
    _d: tempfile::TempDir,
    home: AegisHome,
    root: std::path::PathBuf,
    outside: std::path::PathBuf,
}

fn lab() -> Lab {
    let d = tempfile::Builder::new()
        .prefix("ahard")
        .tempdir_in("/tmp")
        .unwrap();
    let home = AegisHome::at(d.path().join("home"));
    Vault::init(&home, KeyBackend::File).unwrap();
    let root = d.path().join("root");
    let outside = d.path().join("outside");
    fs::create_dir_all(root.join("app")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(root.join("app/package.json"), "{\"name\":\"app\"}").unwrap();
    fs::write(root.join("app/.env"), format!("API_KEY={CANARY}\n")).unwrap();
    fs::write(outside.join(".env"), format!("OUTSIDE_KEY={OUTSIDE}\n")).unwrap();
    Lab {
        root,
        outside,
        home,
        _d: d,
    }
}

fn scan(l: &Lab) -> (Registry, discovery::ScanReport) {
    let mut reg = Registry::open(&l.home).unwrap();
    discovery::add_root(&reg, &l.root, &[], false).unwrap();
    let out = aegis_core::ops::scan(&l.home, &mut reg, false, None, None).unwrap();
    (reg, out.report)
}

fn indexed_paths(reg: &Registry) -> Vec<String> {
    let mut st = reg
        .conn()
        .prepare("SELECT path FROM files WHERE deleted=0")
        .unwrap();
    st.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

fn variable_names(reg: &Registry) -> Vec<String> {
    let mut st = reg
        .conn()
        .prepare("SELECT DISTINCT name FROM occurrences")
        .unwrap();
    st.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

#[test]
fn symlink_escape_ignored() {
    let l = lab();
    // a file symlink and a directory symlink pointing outside the authorized root
    std::os::unix::fs::symlink(l.outside.join(".env"), l.root.join("app/.env.production")).unwrap();
    std::os::unix::fs::symlink(&l.outside, l.root.join("app/linked")).unwrap();
    let (reg, report) = scan(&l);
    assert!(report.skipped_symlinks >= 2, "{report:?}");
    let paths = indexed_paths(&reg);
    assert!(
        paths.iter().all(|p| !p.contains("outside")
            && !p.contains("linked")
            && !p.ends_with(".env.production")),
        "{paths:?}"
    );
    assert!(!variable_names(&reg).contains(&"OUTSIDE_KEY".to_string()));
    assert!(variable_names(&reg).contains(&"API_KEY".to_string()));
}

#[test]
fn symlink_loop_terminates() {
    let l = lab();
    std::os::unix::fs::symlink(&l.root, l.root.join("app/loop")).unwrap();
    std::os::unix::fs::symlink("b", l.root.join("a")).unwrap();
    std::os::unix::fs::symlink("a", l.root.join("b")).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let root = l.root.clone();
    let home = l.home.clone();
    std::thread::spawn(move || {
        let mut reg = Registry::open(&home).unwrap();
        discovery::add_root(&reg, &root, &[], false).unwrap();
        let r =
            aegis_core::ops::scan(&home, &mut reg, false, None, None).map(|o| o.report.files_seen);
        let _ = tx.send(r.is_ok());
    });
    let ok = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("scan did not terminate on a symlink loop");
    assert!(ok);
}

#[test]
fn excluded_dirs_skipped() {
    let l = lab();
    for dir in [
        ".ssh",
        ".aws",
        "node_modules/pkg",
        ".git/hooks",
        ".gnupg",
        "Keychains",
    ] {
        let p = l.root.join("app").join(dir);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join(".env"), format!("EXCLUDED_KEY={EXCLUDED}\n")).unwrap();
    }
    let (reg, _) = scan(&l);
    let paths = indexed_paths(&reg);
    for dir in [
        ".ssh",
        ".aws",
        "node_modules",
        ".git/",
        ".gnupg",
        "Keychains",
    ] {
        assert!(
            paths.iter().all(|p| !p.contains(dir)),
            "{dir} indexed: {paths:?}"
        );
    }
    assert!(!variable_names(&reg).contains(&"EXCLUDED_KEY".to_string()));
}

#[test]
fn canary_not_in_sqlite() {
    let l = lab();
    let (reg, _) = scan(&l);
    let v = Vault::unlock(&l.home).unwrap();
    aegis_core::secrets::put_value(
        &reg,
        &v,
        "aegis://app/development/api/key",
        &SecretValue::from_str_value(CANARY),
        "test",
        None,
    )
    .unwrap();
    reg.rebuild_search_index().unwrap();
    drop(reg);
    // checkpoint the WAL so every page is on disk, then scan every file in AEGIS_HOME
    let reg = Registry::open(&l.home).unwrap();
    let _ = reg.conn().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    drop(reg);
    let mut checked = 0;
    let mut stack = vec![l.home.root().to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let bytes = fs::read(&p).unwrap();
            assert!(
                !contains(&bytes, CANARY.as_bytes()),
                "canary in {}",
                p.display()
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 3,
        "expected registry and vault files, saw {checked}"
    );
    assert!(Path::new(&l.home.db_path()).exists());
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
