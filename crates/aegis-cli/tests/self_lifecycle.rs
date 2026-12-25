//! `aegis self check|update|rollback` against a local release directory (file://), in a
//! throwaway HOME: the standalone layout `~/.local/lib/aegis/<version>/aegis` with its
//! link `~/.local/bin/aegis`. Fake releases are shell scripts that answer `--version` and
//! `--json version`. No network; gh is kept off PATH, so attestation is skipped.

use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

const CUR: &str = env!("CARGO_PKG_VERSION");

fn triple() -> &'static str {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else {
        "aarch64-unknown-linux-gnu"
    }
}

struct Fx {
    d: tempfile::TempDir,
}

impl Fx {
    fn p(&self, rel: &str) -> PathBuf {
        // canonical: /tmp is a symlink on macOS
        self.d.path().canonicalize().unwrap().join(rel)
    }
    fn root(&self) -> PathBuf {
        self.p("h/.local/lib/aegis")
    }
    fn link(&self) -> PathBuf {
        self.p("h/.local/bin/aegis")
    }
    fn real(&self) -> PathBuf {
        self.root().join(CUR).join("aegis")
    }
    fn linked(&self) -> PathBuf {
        std::fs::read_link(self.link()).unwrap()
    }
    /// The real aegis of this build, run from its standalone directory.
    fn aegis(&self, args: &[&str]) -> Output {
        self.run(&self.real(), args, &[])
    }
    fn run(&self, bin: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = std::process::Command::new(bin);
        c.env_clear()
            .env("PATH", self.p("tools"))
            .env("HOME", self.p("h"))
            .env("AEGIS_HOME", self.p("vault-home"))
            .env("AEGIS_STATE_DIR", self.p("state"))
            .env(
                "AEGIS_RELEASES_URL",
                format!("file://{}", self.p("rel").display()),
            )
            .env(
                "AEGIS_RELEASES_API",
                format!("file://{}", self.p("rel/latest.json").display()),
            )
            .args(args);
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }
}

fn on_path(tool: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .chain([PathBuf::from("/usr/bin"), PathBuf::from("/bin")])
        .map(|d| d.join(tool))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{tool} is needed for this test"))
}

fn fx() -> Fx {
    let d = tempfile::Builder::new()
        .prefix("aself")
        .tempdir_in("/tmp")
        .unwrap();
    let fx = Fx { d };
    let dir = fx.root().join(CUR);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(fx.p("h/.local/bin")).unwrap();
    std::fs::copy(assert_cmd::cargo::cargo_bin("aegis"), dir.join("aegis")).unwrap();
    std::os::unix::fs::symlink(dir.join("aegis"), fx.link()).unwrap();
    std::fs::create_dir_all(fx.p("tools")).unwrap();
    for t in ["curl", "tar", "ps", "gzip"] {
        std::os::unix::fs::symlink(on_path(t), fx.p("tools").join(t)).unwrap();
    }
    std::fs::create_dir_all(fx.p("rel")).unwrap();
    fx
}

fn script(path: &Path, version: &str, schema: Option<i64>) {
    let json = match schema {
        Some(s) => {
            format!("{{\"name\":\"aegis\",\"version\":\"{version}\",\"registry_schema\":{s}}}")
        }
        None => format!("{{\"name\":\"aegis\",\"version\":\"{version}\"}}"),
    };
    std::fs::write(
        path,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n  --version) echo \"aegis {version}\" ;;\n  --json) echo '{json}' ;;\n  *) exit 1 ;;\nesac\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Publish a fake release `version` (and make it the latest).
fn release(fx: &Fx, version: &str, schema: Option<i64>, corrupt: bool) {
    let name = format!("aegis-{version}-{}", triple());
    let work = fx.p(&format!("work-{version}"));
    std::fs::create_dir_all(work.join(&name)).unwrap();
    script(&work.join(&name).join("aegis"), version, schema);
    let out = fx.p(&format!("rel/v{version}"));
    std::fs::create_dir_all(&out).unwrap();
    let archive = out.join(format!("{name}.tar.gz"));
    let st = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&work)
        .arg(&name)
        .status()
        .unwrap();
    assert!(st.success());
    let mut sum = hex::encode(Sha256::digest(std::fs::read(&archive).unwrap()));
    if corrupt {
        sum = "0".repeat(64);
    }
    std::fs::write(
        out.join("SHA256SUMS"),
        format!("{sum}  {name}.tar.gz\n{}  other.tar.gz\n", "1".repeat(64)),
    )
    .unwrap();
    std::fs::write(
        fx.p("rel/latest.json"),
        format!("{{\"tag_name\":\"v{version}\"}}"),
    )
    .unwrap();
}

fn init_vault(fx: &Fx) {
    let o = fx.aegis(&["init", "--backend", "file"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// Every file under `dir` with a digest of its bytes and its modification time (none for
/// SQLite's -wal/-shm: a read-only connection, which reads the schema, may touch them).
fn snapshot(dir: &Path) -> Vec<(PathBuf, String, Option<std::time::SystemTime>)> {
    let mut v = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let m = e.metadata().unwrap();
            if m.is_dir() {
                stack.push(e.path());
            } else {
                let p = e.path();
                let sqlite_side =
                    p.to_string_lossy().ends_with("-wal") || p.to_string_lossy().ends_with("-shm");
                v.push((
                    p.clone(),
                    hex::encode(Sha256::digest(std::fs::read(&p).unwrap_or_default())),
                    (!sqlite_side).then(|| m.modified().unwrap()),
                ));
            }
        }
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

#[test]
fn version_json_reports_the_registry_schema() {
    let fx = fx();
    let o = fx.aegis(&["--json", "version"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["version"], CUR);
    assert_eq!(
        v["registry_schema"],
        aegis_core::registry::SCHEMA_VERSION,
        "{v}"
    );
}

#[test]
fn check_reports_method_and_caches() {
    let fx = fx();
    release(
        &fx,
        "99.0.0",
        Some(aegis_core::registry::SCHEMA_VERSION),
        false,
    );
    let o = fx.aegis(&["--json", "self", "check"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["schema"], "aegis.self-check.v1");
    assert_eq!(v["tool"], "aegis");
    assert_eq!(v["installed"], CUR);
    assert_eq!(v["latest"], "99.0.0");
    assert_eq!(v["update_available"], true);
    assert_eq!(v["method"], "standalone");
    assert_eq!(v["update_command"], "aegis self update");
    assert_eq!(v["cached"], false);
    let v: serde_json::Value =
        serde_json::from_slice(&fx.aegis(&["--json", "self", "check"]).stdout).unwrap();
    assert_eq!(v["cached"], true);
    let v: serde_json::Value =
        serde_json::from_slice(&fx.aegis(&["--json", "self", "check", "--refresh"]).stdout)
            .unwrap();
    assert_eq!(v["cached"], false);
}

#[test]
fn check_offline_is_exit_2() {
    let fx = fx();
    let o = fx.run(
        &fx.real(),
        &["--json", "self", "check"],
        &[("AEGIS_RELEASES_API", "https://127.0.0.1:9/latest")],
    );
    assert_eq!(code(&o), 2, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("Offline"));
}

#[test]
fn standalone_update_swaps_the_link_and_never_touches_aegis_home() {
    let fx = fx();
    init_vault(&fx);
    let before = snapshot(&fx.p("vault-home"));
    release(
        &fx,
        "99.0.0",
        Some(aegis_core::registry::SCHEMA_VERSION),
        false,
    );

    let o = fx.aegis(&["self", "update", "--dry-run"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fx.linked(), fx.real(), "a dry run changes nothing");
    assert!(!fx.root().join("99.0.0").exists());

    let o = fx.aegis(&["self", "update"]);
    assert_ne!(code(&o), 0, "no TTY and no --yes: refused");
    assert_eq!(fx.linked(), fx.real());

    let o = fx.aegis(&["self", "update", "--yes"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fx.linked(), fx.root().join("99.0.0/aegis"));
    let out = std::process::Command::new(fx.link())
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "aegis 99.0.0");
    let h: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fx.p("state/self/history.json")).unwrap()).unwrap();
    assert_eq!(h["previous"], CUR);
    assert_eq!(h["current"], "99.0.0");
    assert_eq!(
        snapshot(&fx.p("vault-home")),
        before,
        "AEGIS_HOME untouched"
    );

    // idempotent: already there, nothing changes
    let hist = std::fs::read(fx.p("state/self/history.json")).unwrap();
    let o = fx.aegis(&["self", "update", "--yes"]);
    assert_eq!(code(&o), 0);
    assert!(String::from_utf8_lossy(&o.stdout).contains("up to date"));
    assert_eq!(
        std::fs::read(fx.p("state/self/history.json")).unwrap(),
        hist
    );

    // rollback goes back, and rolling back again returns
    let o = fx.aegis(&["self", "rollback", "--yes"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fx.linked(), fx.real());
    assert_eq!(
        snapshot(&fx.p("vault-home")),
        before,
        "AEGIS_HOME untouched"
    );
    // no leftovers of the work directory
    let names: Vec<String> = std::fs::read_dir(fx.root())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.starts_with('.')), "{names:?}");
}

#[test]
fn a_corrupt_checksum_is_refused() {
    let fx = fx();
    release(
        &fx,
        "99.0.0",
        Some(aegis_core::registry::SCHEMA_VERSION),
        true,
    );
    let o = fx.aegis(&["--json", "self", "update", "--yes"]);
    assert_eq!(code(&o), 8, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("does not match SHA256SUMS"));
    assert_eq!(fx.linked(), fx.real());
    assert!(!fx.root().join("99.0.0").exists());
}

#[test]
fn a_downgrade_below_the_registry_schema_is_refused() {
    let fx = fx();
    init_vault(&fx);
    // a release that reports an older schema
    release(&fx, "1.2.0", None, false);
    let o = fx.aegis(&["--json", "self", "update", "--version", "1.2.0", "--yes"]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("schema v3"));
    assert_eq!(fx.linked(), fx.real());

    // rollback to a recorded previous version with an older schema
    let old = fx.root().join("1.9.0");
    std::fs::create_dir_all(&old).unwrap();
    script(&old.join("aegis"), "1.9.0", Some(3));
    std::fs::create_dir_all(fx.p("state/self")).unwrap();
    std::fs::write(
        fx.p("state/self/history.json"),
        format!(
            r#"{{"schema":"aegis.self-history.v1","previous":"1.9.0","current":"{CUR}","files":{{"1.9.0":{{"aegis":"{}"}}}}}}"#,
            hex::encode(Sha256::digest(std::fs::read(old.join("aegis")).unwrap()))
        ),
    )
    .unwrap();
    let o = fx.aegis(&["self", "rollback", "--yes"]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fx.linked(), fx.real());
}

#[test]
fn update_waits_while_the_home_is_locked() {
    use std::os::unix::io::AsRawFd;
    let fx = fx();
    init_vault(&fx);
    release(
        &fx,
        "99.0.0",
        Some(aegis_core::registry::SCHEMA_VERSION),
        false,
    );
    let f = std::fs::File::open(fx.p("vault-home/.lock")).unwrap();
    // SAFETY: valid fd, held for the duration of the call below.
    assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) }, 0);
    let o = fx.aegis(&["self", "update", "--yes"]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("in use"));
    assert_eq!(fx.linked(), fx.real());
    drop(f);
}

#[test]
fn agents_cannot_swap_the_binary() {
    let fx = fx();
    release(
        &fx,
        "99.0.0",
        Some(aegis_core::registry::SCHEMA_VERSION),
        false,
    );
    let o = fx.run(
        &fx.real(),
        &["self", "update", "--yes"],
        &[("CLAUDECODE", "1")],
    );
    assert_eq!(code(&o), 5, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fx.linked(), fx.real());
    // a dry run and a check are fine
    let o = fx.run(
        &fx.real(),
        &["self", "update", "--dry-run"],
        &[("CLAUDECODE", "1")],
    );
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn an_unknown_install_gets_instructions_not_changes() {
    let fx = fx();
    release(
        &fx,
        "99.0.0",
        Some(aegis_core::registry::SCHEMA_VERSION),
        false,
    );
    // the build output itself: target/debug/aegis is no known layout
    let dev = assert_cmd::cargo::cargo_bin("aegis");
    let o = fx.run(&dev, &["--json", "self", "update"], &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["changed"], false);
    assert!(v["method"] == "unknown" || v["method"] == "system", "{v}");
    let o = fx.run(&dev, &["self", "update", "--yes"], &[]);
    assert_eq!(code(&o), 11);
    let o = fx.run(&dev, &["self", "rollback"], &[]);
    assert_eq!(code(&o), 0);
}

#[test]
fn doctor_has_an_installation_section() {
    let fx = fx();
    let o = fx.aegis(&["--json", "doctor"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let names: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    for n in [
        "install.version",
        "install.method",
        "install.path",
        "install.gateway_service",
    ] {
        assert!(names.contains(&n), "{names:?}");
    }
    let method = v
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "install.method")
        .unwrap();
    assert!(
        method["detail"].as_str().unwrap().starts_with("standalone"),
        "{method}"
    );
}

#[test]
fn rollback_refuses_a_previous_version_that_changed() {
    let fx = fx();
    release(
        &fx,
        "99.0.0",
        Some(aegis_core::registry::SCHEMA_VERSION),
        false,
    );
    assert_eq!(code(&fx.aegis(&["self", "update", "--yes"])), 0);
    release(
        &fx,
        "98.0.0",
        Some(aegis_core::registry::SCHEMA_VERSION),
        false,
    );
    let o = fx.aegis(&["self", "update", "--version", "98.0.0", "--yes"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    // 99.0.0 is the previous version now; change it behind aegis's back
    let prev = fx.root().join("99.0.0/aegis");
    let mut bytes = std::fs::read(&prev).unwrap();
    bytes.extend_from_slice(b"# tampered\n");
    std::fs::write(&prev, bytes).unwrap();
    let o = fx.aegis(&["self", "rollback", "--yes"]);
    assert_eq!(code(&o), 8, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("changed since it was installed"));
    assert_eq!(fx.linked(), fx.root().join("98.0.0/aegis"));
    // a version with no recorded checksum is refused too
    std::fs::write(
        fx.p("state/self/history.json"),
        r#"{"schema":"aegis.self-history.v1","previous":"99.0.0","current":"98.0.0"}"#,
    )
    .unwrap();
    let o = fx.aegis(&["self", "rollback", "--yes"]);
    assert_eq!(code(&o), 8, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fx.linked(), fx.root().join("98.0.0/aegis"));
}

#[test]
fn an_archive_whose_top_directory_is_a_symlink_is_refused() {
    let fx = fx();
    let version = "99.0.0";
    let name = format!("aegis-{version}-{}", triple());
    let work = fx.p("work-link");
    std::fs::create_dir_all(work.join("elsewhere")).unwrap();
    script(
        &work.join("elsewhere/aegis"),
        version,
        Some(aegis_core::registry::SCHEMA_VERSION),
    );
    std::os::unix::fs::symlink("elsewhere", work.join(&name)).unwrap();
    let out = fx.p(&format!("rel/v{version}"));
    std::fs::create_dir_all(&out).unwrap();
    let archive = out.join(format!("{name}.tar.gz"));
    let st = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&work)
        .arg(&name)
        .arg("elsewhere")
        .status()
        .unwrap();
    assert!(st.success());
    let sum = hex::encode(Sha256::digest(std::fs::read(&archive).unwrap()));
    std::fs::write(out.join("SHA256SUMS"), format!("{sum}  {name}.tar.gz\n")).unwrap();
    std::fs::write(
        fx.p("rel/latest.json"),
        format!("{{\"tag_name\":\"v{version}\"}}"),
    )
    .unwrap();
    let o = fx.aegis(&["self", "update", "--yes"]);
    assert_eq!(code(&o), 8, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("is not a directory"));
    assert_eq!(fx.linked(), fx.real());
    assert!(!fx.root().join(version).exists());
}
