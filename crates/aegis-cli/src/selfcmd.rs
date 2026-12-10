//! `aegis self check|update|rollback`: the life cycle of this binary (docs/install.md).
//!
//! What it never does:
//! - touch AEGIS_HOME (vault, keys, registry, policies, audit): it reads the registry's
//!   schema version, read-only, for the downgrade guard, and nothing else;
//! - escalate privileges: a root-owned install and the isolation gateway's copy get the
//!   command to run with sudo, printed;
//! - update a package manager's files: Homebrew and cargo get their own command, run only
//!   with --yes;
//! - install anything not listed in the release's SHA256SUMS (and, with `gh` signed in, not
//!   attested by this repository's release workflow).
//!
//! Network and archives go through `curl` and `tar`, as a person would run them.

use crate::install::{self, Install, Method};
use aegis_core::Result;
use aegis_core::error::{Code, Error};
use aegis_core::paths::AegisHome;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const REPO: &str = "luisfarfan/aegis";
const DEFAULT_API: &str = "https://api.github.com/repos/luisfarfan/aegis/releases/latest";
const DEFAULT_DOWNLOAD: &str = "https://github.com/luisfarfan/aegis/releases/download";
const CHECK_TTL_SECS: i64 = 3600;
const CHECK_SCHEMA: &str = "aegis.self-check.v1";
/// Exit codes of the shared lifecycle contract.
const EXIT_OFFLINE: i32 = 2;
const EXIT_REFUSED: i32 = 3;

/// An error with a lifecycle exit code (the contract's, not `Code`'s).
struct Refusal {
    code: &'static str,
    exit: i32,
    message: String,
    hint: Option<String>,
}

fn refuse(json: bool, r: Refusal) -> Result<i32> {
    if json {
        eprintln!(
            "{}",
            json!({"error": {"code": r.code, "exit_code": r.exit, "message": r.message, "hint": r.hint}})
        );
    } else {
        eprintln!("error: {}", r.message);
        if let Some(h) = &r.hint {
            eprintln!("hint: {h}");
        }
    }
    Ok(r.exit)
}

// ------------------------------------------------------------------ release source

fn api_url() -> String {
    std::env::var("AEGIS_RELEASES_API")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_API.into())
}

fn download_base() -> String {
    std::env::var("AEGIS_RELEASES_URL")
        .ok()
        .filter(|v| !v.is_empty())
        .map(|v| v.trim_end_matches('/').to_string())
        .unwrap_or_else(|| DEFAULT_DOWNLOAD.into())
}

fn custom_source() -> bool {
    api_url() != DEFAULT_API || download_base() != DEFAULT_DOWNLOAD
}

/// Where `self` keeps its cache and history: never in AEGIS_HOME.
fn state_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("AEGIS_STATE_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    let base = match std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(
            std::env::var_os("HOME").ok_or_else(|| Error::invalid("HOME is not set"))?,
        )
        .join(".local/state"),
    };
    Ok(base.join("aegis"))
}

enum Fetch {
    Offline(String),
    Failed(String),
}

/// `curl` one URL into `out` (or stdout). HTTPS only (file:// for a local release
/// directory); redirects HTTPS only. A GitHub token goes on stdin, never in argv.
fn curl(url: &str, out: Option<&Path>, max_secs: u32) -> std::result::Result<Vec<u8>, Fetch> {
    let mut c = Command::new("curl");
    c.args(["-fsSL", "--proto", "=https,file", "--proto-redir", "=https"])
        .args(["--connect-timeout", &max_secs.min(10).to_string()])
        .args(["--max-time", &max_secs.to_string()])
        .args(["-A", &format!("aegis/{}", aegis_core::VERSION)])
        .args(["-K", "-"]);
    if let Some(o) = out {
        c.arg("-o").arg(o);
    }
    c.arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c
        .spawn()
        .map_err(|e| Fetch::Failed(format!("cannot run curl: {}", e.kind())))?;
    let mut cfg = String::new();
    if url.starts_with("https://api.github.com/")
        && let Ok(t) = std::env::var("GITHUB_TOKEN")
        && !t.is_empty()
        && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        cfg.push_str(&format!("header = \"Authorization: Bearer {t}\"\n"));
    }
    if url.starts_with("https://api.github.com/") {
        cfg.push_str("header = \"Accept: application/vnd.github+json\"\n");
    }
    if let Some(mut s) = child.stdin.take() {
        let _ = s.write_all(cfg.as_bytes());
    }
    let o = child
        .wait_with_output()
        .map_err(|e| Fetch::Failed(format!("curl did not finish: {}", e.kind())))?;
    match o.status.code() {
        Some(0) => Ok(o.stdout),
        // could not resolve, connect, or timed out: offline
        Some(5 | 6 | 7 | 28 | 35 | 52 | 56) => Err(Fetch::Offline(format!(
            "cannot reach {} (curl exit {})",
            host_of(url),
            o.status.code().unwrap_or(-1)
        ))),
        c => Err(Fetch::Failed(format!(
            "download of {url} failed (curl exit {}): {}",
            c.unwrap_or(-1),
            String::from_utf8_lossy(&o.stderr).trim()
        ))),
    }
}

fn host_of(url: &str) -> &str {
    url.split("://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .filter(|h| !h.is_empty())
        .unwrap_or("the release source")
}

#[derive(Serialize, Deserialize)]
struct CheckCache {
    api: String,
    latest: String,
    checked_at: String,
}

/// The latest release's version: the cached answer when younger than an hour.
fn latest(refresh: bool) -> std::result::Result<(String, String, bool), Fetch> {
    let api = api_url();
    let cache = state_dir().ok().map(|d| d.join("self-check.json"));
    if !refresh
        && let Some(c) = cache
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<CheckCache>(&b).ok())
        && c.api == api
        && install::parse_version(&c.latest).is_some()
        && let Some(at) = aegis_core::paths::parse_ts(&c.checked_at)
    {
        let age = (aegis_core::paths::now() - at).whole_seconds();
        if (0..CHECK_TTL_SECS).contains(&age) {
            return Ok((c.latest, c.checked_at, true));
        }
    }
    let body = curl(&api, None, 3)?;
    let tag = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("tag_name")?.as_str().map(str::to_string))
        .ok_or_else(|| Fetch::Failed("the release source answered without a tag_name".into()))?;
    let latest = install::canonical_version(&tag)
        .ok_or_else(|| Fetch::Failed(format!("the latest release tag {tag:?} is not a version")))?;
    let now = aegis_core::paths::now_rfc3339();
    if let Some(p) = cache {
        let c = CheckCache {
            api,
            latest: latest.clone(),
            checked_at: now.clone(),
        };
        if let Some(d) = p.parent()
            && aegis_core::paths::ensure_private_dir(d).is_ok()
            && let Ok(b) = serde_json::to_vec_pretty(&c)
        {
            let _ = aegis_core::paths::write_atomic(&p, &b);
        }
    }
    Ok((latest, now, false))
}

fn newer(a: &str, b: &str) -> bool {
    matches!((install::parse_version(a), install::parse_version(b)), (Some(x), Some(y)) if x > y)
}

// ------------------------------------------------------------------ self check

pub fn cmd_check(json: bool, refresh: bool) -> Result<i32> {
    let inst = install::detect();
    let (latest, checked_at, cached) = match latest(refresh) {
        Ok(v) => v,
        Err(Fetch::Offline(m)) => {
            return refuse(
                json,
                Refusal {
                    code: "Offline",
                    exit: EXIT_OFFLINE,
                    message: format!("cannot check for a new release: {m}"),
                    hint: Some("check the network and try again; nothing was changed".into()),
                },
            );
        }
        Err(Fetch::Failed(m)) => return Err(Error::new(Code::Provider, m)),
    };
    let me = aegis_core::VERSION;
    let update_available = newer(&latest, me);
    let v = json!({
        "schema": CHECK_SCHEMA,
        "tool": "aegis",
        "installed": me,
        "latest": latest,
        "update_available": update_available,
        "method": inst.method,
        "update_command": inst.update_command(),
        "checked_at": checked_at,
        "cached": cached,
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        println!(
            "aegis {me} ({}, {})",
            inst.method.as_str(),
            inst.command_path().display()
        );
        if update_available {
            println!("aegis {latest} is available");
            match inst.update_command() {
                Some(c) => println!("update with: {c}"),
                None => println!("update it the way you installed it (docs/install.md)"),
            }
        } else {
            println!("up to date (latest release: {latest})");
        }
        if cached {
            println!("(checked {checked_at}; --refresh asks again)");
        }
    }
    Ok(0)
}

// ------------------------------------------------------------------ guards

/// Something is using this aegis right now: refuse to swap it.
fn active_use(home: &AegisHome) -> Option<String> {
    let lock = home.lock_path();
    if let Ok(f) = std::fs::File::open(&lock) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: valid fd; a non-blocking attempt, released when `f` closes.
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Some(format!(
                "another aegis process holds the lock of {}",
                home.root().display()
            ));
        }
    }
    let out = Command::new("ps")
        .args(["-axo", "pid=,args="])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let me = std::process::id();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| {
            let mut it = l.split_whitespace();
            let pid: u32 = it.next()?.parse().ok()?;
            let args: Vec<&str> = it.collect();
            (pid != me && is_aegis_run(&args)).then_some(pid)
        })
        .map(|pid| format!("an `aegis run` is active (pid {pid})"))
}

/// `aegis [--json] [--home DIR] run …` (a supervised run keeps the aegis process).
fn is_aegis_run(args: &[&str]) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    if Path::new(first).file_name().and_then(|n| n.to_str()) != Some("aegis") {
        return false;
    }
    let mut i = 1;
    while let Some(a) = args.get(i) {
        match *a {
            "--home" => i += 2,
            a if a.starts_with('-') => i += 1,
            a => return a == "run",
        }
    }
    false
}

/// The schema of this machine's registry (read as immutable: nothing is written).
fn registry_schema(home: &AegisHome) -> Result<Option<i64>> {
    let path = std::path::absolute(home.db_path())?;
    aegis_core::registry::Registry::schema_version_at(&path)
}

/// Refuse a binary that cannot open this machine's registry (migrations are forward only).
fn schema_guard(home: &AegisHome, bin: &Path, version: &str) -> Result<Option<Refusal>> {
    let Some(have) = registry_schema(home)? else {
        return Ok(None);
    };
    match install::schema_of_binary(bin, version) {
        Some(s) if s >= have => Ok(None),
        Some(s) => Ok(Some(Refusal {
            code: "Refused",
            exit: EXIT_REFUSED,
            message: format!(
                "aegis {version} supports registry schema v{s}, and {} is at v{have}: it could not open it",
                home.db_path().display()
            ),
            hint: Some(
                "registry migrations only go forward; stay on this version, or restore a backup made before the upgrade into a new AEGIS_HOME".into(),
            ),
        })),
        None => Ok(Some(Refusal {
            code: "Refused",
            exit: EXIT_REFUSED,
            message: format!("cannot tell which registry schema aegis {version} supports"),
            hint: None,
        })),
    }
}

// ------------------------------------------------------------------ standalone layout

#[derive(Serialize, Deserialize, Default)]
struct History {
    schema: String,
    previous: Option<String>,
    current: Option<String>,
    at: Option<String>,
    /// SHA-256 of each installed version's files, recorded when it was installed (or, for
    /// the version an update replaced, when it was replaced). Rollback re-checks them.
    #[serde(default)]
    files: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
}

const FILES: [&str; 2] = ["aegis", "aegis-presence"];

fn history_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("self").join("history.json"))
}

fn read_history() -> History {
    history_path()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn hash_dir(dir: &Path) -> Result<std::collections::BTreeMap<String, String>> {
    let mut m = std::collections::BTreeMap::new();
    for f in FILES {
        let p = dir.join(f);
        if std::fs::symlink_metadata(&p).is_ok() {
            m.insert(f.to_string(), sha256_file(&p)?);
        }
    }
    Ok(m)
}

/// Record `previous` and `current`. `current` is hashed now when `fresh` (it was just
/// verified and installed); otherwise, like `previous`, its recorded hashes are kept and
/// only computed when none exist.
fn write_history(root: &Path, previous: Option<&str>, current: &str, fresh: bool) -> Result<()> {
    let p = history_path()?;
    if let Some(d) = p.parent() {
        aegis_core::paths::ensure_private_dir(d)?;
    }
    let old = read_history();
    let mut files = std::collections::BTreeMap::new();
    for (v, renew) in [(previous, false), (Some(current), fresh)] {
        let Some(v) = v else { continue };
        let m = match old.files.get(v) {
            Some(m) if !renew => m.clone(),
            _ => hash_dir(&root.join(v))?,
        };
        files.insert(v.to_string(), m);
    }
    let h = History {
        schema: "aegis.self-history.v1".into(),
        previous: previous.map(str::to_string),
        current: Some(current.into()),
        at: Some(aegis_core::paths::now_rfc3339()),
        files,
    };
    aegis_core::paths::write_atomic(&p, &serde_json::to_vec_pretty(&h)?)
}

/// The files of `version` are the ones recorded when it was installed.
fn verify_recorded(h: &History, root: &Path, version: &str) -> Result<()> {
    let Some(want) = h.files.get(version).filter(|m| m.contains_key("aegis")) else {
        return Err(Error::new(
            Code::Crypto,
            format!("no checksum was recorded for aegis {version}: not rolling back to it"),
        )
        .with_hint(format!(
            "`aegis self update --version {version}` installs it again, verified"
        )));
    };
    let got = hash_dir(&root.join(version))?;
    if &got != want {
        return Err(Error::new(
            Code::Crypto,
            format!(
                "{} changed since it was installed (its SHA-256 differs from the recorded one): refused",
                root.join(version).display()
            ),
        )
        .with_hint(format!(
            "`aegis self update --version {version}` installs it again, verified"
        )));
    }
    Ok(())
}

/// The version the bin link points at (`<root>/<version>/aegis`).
fn linked_version(link: &Path) -> Option<String> {
    let t = link.canonicalize().ok()?;
    let v = t.parent()?.file_name()?.to_str()?;
    install::canonical_version(v)
}

/// Point `link` at `target` atomically: a new symlink beside it, renamed over it.
fn swap_link(link: &Path, target: &Path) -> Result<()> {
    let tmp = link.with_file_name(format!(
        ".{}.aegis-swap-{}",
        link.file_name().and_then(|n| n.to_str()).unwrap_or("link"),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp)
        .map_err(|e| aegis_core::error::io_ctx(e, "cannot create link", &tmp))?;
    std::fs::rename(&tmp, link).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        aegis_core::error::io_ctx(e, "cannot replace", link)
    })
}

/// Move the bin links (aegis, and aegis-presence when the version has it) to `dir`.
fn point_links(link: &Path, dir: &Path) -> Result<()> {
    let presence = dir.join("aegis-presence");
    let presence_link = link.with_file_name("aegis-presence");
    swap_link(link, &dir.join("aegis"))?;
    if presence.is_file() {
        swap_link(&presence_link, &presence)?;
    }
    Ok(())
}

fn smoke(bin: &Path, version: &str) -> Result<()> {
    match install::version_of(bin) {
        Some(v) if v == version => Ok(()),
        got => Err(Error::new(
            Code::Io,
            format!(
                "{} does not run as aegis {version} (got {})",
                bin.display(),
                got.as_deref().unwrap_or("nothing")
            ),
        )),
    }
}

fn sha256_file(p: &Path) -> Result<String> {
    let mut f =
        std::fs::File::open(p).map_err(|e| aegis_core::error::io_ctx(e, "cannot read", p))?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).map_err(|e| aegis_core::error::io_ctx(e, "cannot read", p))?;
    Ok(hex::encode(h.finalize()))
}

/// The SHA-256 that `sums` (a SHA256SUMS file) lists for `name`.
fn listed_sum(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (h, f) = l.split_once(char::is_whitespace)?;
        let f = f.trim_start().trim_start_matches('*');
        (f == name && h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| h.to_ascii_lowercase())
    })
}

fn on_path(tool: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(tool))
            .find(|c| c.is_file())
    })
}

/// `gh attestation verify` when gh is installed and signed in; required with
/// AEGIS_REQUIRE_ATTESTATION=1.
fn attest(archive: &Path) -> Result<&'static str> {
    let required = std::env::var("AEGIS_REQUIRE_ATTESTATION").is_ok_and(|v| v == "1");
    let gh = on_path("gh");
    let signed_in = gh.as_ref().is_some_and(|g| {
        Command::new(g)
            .args(["auth", "status"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    let Some(gh) = gh.filter(|_| signed_in) else {
        if required {
            return Err(Error::denied(
                "AEGIS_REQUIRE_ATTESTATION=1, but `gh` is not installed or not signed in",
            )
            .with_hint("install gh and run `gh auth login`"));
        }
        return Ok("skipped (gh not installed or not signed in)");
    };
    let o = Command::new(gh)
        .args(["attestation", "verify"])
        .arg(archive)
        .args(["--repo", REPO])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::new(Code::Io, format!("cannot run gh: {}", e.kind())))?;
    if o.status.success() {
        Ok("verified (gh attestation verify)")
    } else {
        Err(Error::new(
            Code::Crypto,
            format!(
                "{} has no valid build provenance attestation from {REPO}: {}",
                archive.file_name().unwrap_or_default().to_string_lossy(),
                String::from_utf8_lossy(&o.stderr)
                    .lines()
                    .last()
                    .unwrap_or("")
            ),
        ))
    }
}

/// Download, verify and unpack `version` into a work directory in `root`; returns it and
/// the staged directory (`aegis`, and `aegis-presence` on macOS), smoke-tested.
fn fetch_release(
    root: &Path,
    version: &str,
    json: bool,
) -> std::result::Result<(tempfile::TempDir, PathBuf), Fetch2> {
    let triple = install::TRIPLE
        .ok_or_else(|| Error::unsupported("no release archive is published for this platform"))?;
    let name = format!("aegis-{version}-{triple}");
    let archive_name = format!("{name}.tar.gz");
    let base = format!("{}/v{version}", download_base());
    let tmp = tempfile::Builder::new()
        .prefix(".aegis-update-")
        .tempdir_in(root)
        .map_err(|e| aegis_core::error::io_ctx(e, "cannot create a work directory in", root))?;
    let sums_path = tmp.path().join("SHA256SUMS");
    let archive = tmp.path().join(&archive_name);
    say(json, &format!("downloading {base}/{archive_name}"));
    curl(&format!("{base}/SHA256SUMS"), Some(&sums_path), 60)?;
    curl(&format!("{base}/{archive_name}"), Some(&archive), 600)?;
    let sums = std::fs::read_to_string(&sums_path)
        .map_err(|e| aegis_core::error::io_ctx(e, "cannot read", &sums_path))?;
    let want = listed_sum(&sums, &archive_name).ok_or_else(|| {
        Error::new(
            Code::Crypto,
            format!("SHA256SUMS of v{version} does not list {archive_name}"),
        )
    })?;
    let got = sha256_file(&archive)?;
    if got != want {
        return Err(Error::new(
            Code::Crypto,
            format!(
                "{archive_name} does not match SHA256SUMS (sha256 {got}, expected {want}): refused"
            ),
        )
        .with_hint("nothing was installed; try again, and report it if it persists")
        .into());
    }
    say(json, &format!("sha256 ok ({archive_name})"));
    say(json, &format!("attestation: {}", attest(&archive)?));
    let x = tmp.path().join("x");
    std::fs::create_dir(&x).map_err(|e| aegis_core::error::io_ctx(e, "cannot create", &x))?;
    let st = Command::new("tar")
        .arg("-xzf")
        .arg(&archive)
        .arg("-C")
        .arg(&x)
        .stdin(Stdio::null())
        .status()
        .map_err(|e| Error::new(Code::Io, format!("cannot run tar: {}", e.kind())))?;
    if !st.success() {
        return Err(Error::new(Code::Io, format!("cannot unpack {archive_name}")).into());
    }
    // the archive's top directory must be a directory, not a link to somewhere else
    let top = x.join(&name);
    if !std::fs::symlink_metadata(&top).is_ok_and(|m| m.file_type().is_dir()) {
        return Err(Error::new(
            Code::Crypto,
            format!("{name}/ in {archive_name} is not a directory: refused"),
        )
        .into());
    }
    let stage = tmp.path().join("stage");
    std::fs::create_dir(&stage)
        .map_err(|e| aegis_core::error::io_ctx(e, "cannot create", &stage))?;
    for f in ["aegis", "aegis-presence"] {
        let src = x.join(&name).join(f);
        match std::fs::symlink_metadata(&src) {
            Ok(m) if m.file_type().is_file() => {
                let dst = stage.join(f);
                std::fs::rename(&src, &dst)
                    .map_err(|e| aegis_core::error::io_ctx(e, "cannot move", &src))?;
                std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| aegis_core::error::io_ctx(e, "cannot chmod", &dst))?;
            }
            Ok(_) => {
                return Err(Error::new(
                    Code::Crypto,
                    format!("{name}/{f} in the archive is not a regular file"),
                )
                .into());
            }
            Err(_) if f == "aegis" => {
                return Err(
                    Error::new(Code::Io, format!("{archive_name} has no {name}/aegis")).into(),
                );
            }
            Err(_) => {}
        }
    }
    smoke(&stage.join("aegis"), version)?;
    Ok((tmp, stage))
}

/// Move the staged directory to `<root>/<version>` (replacing a leftover of that version).
fn install_staged(root: &Path, version: &str, tmp: &Path, stage: &Path) -> Result<PathBuf> {
    let dest = root.join(version);
    if std::fs::symlink_metadata(&dest).is_ok() {
        let old = tmp.join("old");
        std::fs::rename(&dest, &old)
            .map_err(|e| aegis_core::error::io_ctx(e, "cannot move", &dest))?;
    }
    std::fs::rename(stage, &dest)
        .map_err(|e| aegis_core::error::io_ctx(e, "cannot install", &dest))?;
    Ok(dest)
}

enum Fetch2 {
    Net(Fetch),
    Err(Error),
}
impl From<Fetch> for Fetch2 {
    fn from(f: Fetch) -> Self {
        Fetch2::Net(f)
    }
}
impl From<Error> for Fetch2 {
    fn from(e: Error) -> Self {
        Fetch2::Err(e)
    }
}

fn say(json: bool, m: &str) {
    if json {
        eprintln!("{m}");
    } else {
        println!("{m}");
    }
}

/// Keep the current and the previous version (and the running one); remove the others.
fn prune(root: &Path, keep: &[&str]) {
    let running = install::detect()
        .exe
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(str::to_string);
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        let is_version_dir = install::parse_version(&n).is_some()
            && !n.starts_with('v')
            && e.file_type().is_ok_and(|t| t.is_dir())
            && e.path().join("aegis").is_file();
        if is_version_dir && !keep.contains(&n.as_str()) && running.as_deref() != Some(&n) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// After a swap: what still runs another version (the isolation gateway, a gateway of this
/// user), and how to bring it along. Prints only; never restarts anything.
fn after_swap(inst: &Install, home: &AegisHome, version: &str, json: bool) {
    if let Some(bin) = install::daemon_binary() {
        let v = install::version_of(&bin);
        if v.as_deref() != Some(version) {
            let fix = if install::parse_version(version) >= Some((2, 3, 0)) {
                format!("refresh it with\n  {}", install::refresh_command(inst))
            } else {
                format!("aegis {version} has no `isolation refresh`; it keeps running that binary")
            };
            say(
                json,
                &format!(
                    "the isolation gateway service runs {} ({}): {fix}",
                    bin.display(),
                    v.as_deref().unwrap_or("version unknown"),
                ),
            );
        }
    }
    if home.socket_path().exists() {
        say(
            json,
            "a gateway of this user may be running: restart `aegis gateway serve` to use the new version",
        );
    }
}

fn not_standalone(json: bool, inst: &Install, verb: &str, yes: bool) -> Result<i32> {
    let msg = match inst.method {
        Method::Homebrew if verb == "rollback" => "installed with Homebrew, which has no rollback: install the previous version as a standalone copy (docs/install.md) if you need it".to_string(),
        Method::Cargo if verb == "rollback" => "installed with cargo: reinstall the previous version with `cargo install --locked --force --git https://github.com/luisfarfan/aegis --tag v<version> aegis-cli --features aws`".to_string(),
        Method::System => format!(
            "{} is a root-owned copy: aegis does not update it (it never uses sudo itself). Either move to Homebrew (`brew install luisfarfan/tools/aegis`, then remove {}), or download and verify a release (docs/install.md) and run `sudo install -m 0755 aegis aegis-presence {}/`",
            inst.exe.display(),
            inst.exe.display(),
            inst.exe.parent().map(|p| p.display().to_string()).unwrap_or_default()
        ),
        Method::Unknown => format!(
            "cannot tell how {} was installed (a development build?): update it the way you installed it (docs/install.md)",
            inst.exe.display()
        ),
        _ => unreachable!("managed methods are handled by the caller"),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "method": inst.method, "changed": false, "instructions": msg,
            }))?
        );
    } else {
        println!("{msg}");
    }
    if yes && matches!(inst.method, Method::System | Method::Unknown) && verb == "update" {
        return Err(Error::unsupported(
            "nothing was changed: run the commands above yourself",
        ));
    }
    Ok(0)
}

/// Homebrew / cargo: print their command; run it with --yes (its exit code is ours).
fn managed(json: bool, inst: &Install, yes: bool, dry_run: bool) -> Result<i32> {
    let cmd = inst.update_command().unwrap_or_default();
    if !yes || dry_run {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({"method": inst.method, "changed": false, "update_command": cmd})
                )?
            );
        } else {
            println!(
                "aegis is installed with {}: update it with\n  {cmd}\n(`aegis self update --yes` runs it)",
                inst.method.as_str()
            );
        }
        return Ok(0);
    }
    aegis_core::admin::require_human("aegis self update --yes")?;
    let mut parts = cmd.split_whitespace();
    let prog = parts.next().unwrap_or_default();
    let st = Command::new(prog)
        .args(parts)
        .status()
        .map_err(|e| Error::new(Code::Io, format!("cannot run {prog}: {}", e.kind())))?;
    Ok(st.code().unwrap_or(1))
}

fn need_link(inst: &Install) -> Result<(PathBuf, PathBuf)> {
    let root = inst
        .root
        .clone()
        .ok_or_else(|| Error::internal("no root"))?;
    let link = inst.link.clone().ok_or_else(|| {
        Error::new(
            Code::NotFound,
            format!(
                "no bin link points into {}: expected ~/.local/bin/aegis -> {}/<version>/aegis",
                root.display(),
                root.display()
            ),
        )
        .with_hint("create it with `ln -s` (docs/install.md), then run this again")
    })?;
    Ok((root, link))
}

// ------------------------------------------------------------------ self update

pub fn cmd_update(
    json: bool,
    home: &AegisHome,
    version: Option<String>,
    dry_run: bool,
    yes: bool,
) -> Result<i32> {
    let inst = install::detect();
    match inst.method {
        Method::Homebrew | Method::Cargo => return managed(json, &inst, yes, dry_run),
        Method::System | Method::Unknown => return not_standalone(json, &inst, "update", yes),
        Method::Standalone => {}
    }
    if !dry_run {
        aegis_core::admin::require_human("aegis self update")?;
    }
    let (root, link) = need_link(&inst)?;
    if custom_source() {
        eprintln!(
            "note: release source overridden (AEGIS_RELEASES_API / AEGIS_RELEASES_URL): {}",
            download_base()
        );
    }
    let target = match version {
        Some(v) => install::canonical_version(&v)
            .ok_or_else(|| Error::invalid(format!("{v:?} is not a version (expected 2.3.0)")))?,
        None => match latest(true) {
            Ok((v, _, _)) => v,
            Err(Fetch::Offline(m)) => {
                return refuse(
                    json,
                    Refusal {
                        code: "Offline",
                        exit: EXIT_OFFLINE,
                        message: format!("cannot find the latest release: {m}"),
                        hint: Some("nothing was changed".into()),
                    },
                );
            }
            Err(Fetch::Failed(m)) => return Err(Error::new(Code::Provider, m)),
        },
    };
    let current = linked_version(&link);
    if current.as_deref() == Some(target.as_str())
        && smoke(&root.join(&target).join("aegis"), &target).is_ok()
    {
        let msg = format!("aegis is up to date ({target})");
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({"method": inst.method, "changed": false, "current": target, "message": msg})
                )?
            );
        } else {
            println!("{msg}");
        }
        return Ok(0);
    }
    if let Some(why) = active_use(home) {
        return refuse(
            json,
            Refusal {
                code: "Refused",
                exit: EXIT_REFUSED,
                message: format!("not updating while aegis is in use: {why}"),
                hint: Some("wait for it to finish, then run this again".into()),
            },
        );
    }
    let from = current.clone().unwrap_or_else(|| "?".into());
    if dry_run {
        let plan = json!({
            "method": inst.method, "changed": false, "dry_run": true,
            "from": current, "to": target,
            "download": format!("{}/v{target}/aegis-{target}-{}.tar.gz", download_base(), install::TRIPLE.unwrap_or("?")),
            "install_dir": root.join(&target), "link": link,
        });
        if json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            println!(
                "would update aegis {from} -> {target}: download, verify SHA256SUMS (and the attestation with gh), unpack into {}, then point {} at it",
                root.join(&target).display(),
                link.display()
            );
            println!("nothing was changed (dry run)");
        }
        return Ok(0);
    }
    crate::confirm(&format!("Update aegis {from} -> {target}?"), yes)?;
    let (tmp, stage) = match fetch_release(&root, &target, json) {
        Ok(d) => d,
        Err(Fetch2::Err(e)) => return Err(e),
        Err(Fetch2::Net(Fetch::Offline(m))) => {
            return refuse(
                json,
                Refusal {
                    code: "Offline",
                    exit: EXIT_OFFLINE,
                    message: format!("cannot download aegis {target}: {m}"),
                    hint: Some("nothing was changed".into()),
                },
            );
        }
        Err(Fetch2::Net(Fetch::Failed(m))) => return Err(Error::new(Code::Provider, m)),
    };
    if let Some(r) = schema_guard(home, &stage.join("aegis"), &target)? {
        return refuse(json, r);
    }
    let dir = install_staged(&root, &target, tmp.path(), &stage)?;
    drop(tmp);
    point_links(&link, &dir)?;
    write_history(&root, current.as_deref(), &target, true)?;
    let mut keep = vec![target.as_str()];
    if let Some(c) = current.as_deref() {
        keep.push(c);
    }
    prune(&root, &keep);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "method": inst.method, "changed": true, "previous": current, "current": target,
                "install_dir": dir, "link": link,
            }))?
        );
    } else {
        println!(
            "aegis {from} -> {target}: {} -> {}",
            link.display(),
            dir.join("aegis").display()
        );
        println!("`aegis self rollback` goes back to {from}");
    }
    after_swap(&inst, home, &target, json);
    Ok(0)
}

// ------------------------------------------------------------------ self rollback

pub fn cmd_rollback(json: bool, home: &AegisHome, dry_run: bool, yes: bool) -> Result<i32> {
    let inst = install::detect();
    if inst.method != Method::Standalone {
        return not_standalone(json, &inst, "rollback", false);
    }
    if !dry_run {
        aegis_core::admin::require_human("aegis self rollback")?;
    }
    let (root, link) = need_link(&inst)?;
    let h = read_history();
    let current = linked_version(&link);
    let Some(prev) = h
        .previous
        .as_deref()
        .and_then(install::canonical_version)
        .filter(|p| Some(p) != current.as_ref())
    else {
        return Err(
            Error::new(Code::NotFound, "no previous version to roll back to")
                .with_hint("`aegis self rollback` undoes the last `aegis self update`"),
        );
    };
    let dir = root.join(&prev);
    verify_recorded(&h, &root, &prev)?;
    smoke(&dir.join("aegis"), &prev).map_err(|e| {
        e.with_hint(format!(
            "the previous version is gone or broken: `aegis self update --version {prev}` installs it again"
        ))
    })?;
    if let Some(r) = schema_guard(home, &dir.join("aegis"), &prev)? {
        return refuse(json, r);
    }
    if let Some(why) = active_use(home) {
        return refuse(
            json,
            Refusal {
                code: "Refused",
                exit: EXIT_REFUSED,
                message: format!("not rolling back while aegis is in use: {why}"),
                hint: Some("wait for it to finish, then run this again".into()),
            },
        );
    }
    let from = current.clone().unwrap_or_else(|| "?".into());
    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({"method": inst.method, "changed": false, "dry_run": true, "from": current, "to": prev, "link": link})
                )?
            );
        } else {
            println!(
                "would point {} back at {} ({from} -> {prev}); nothing was changed (dry run)",
                link.display(),
                dir.join("aegis").display()
            );
        }
        return Ok(0);
    }
    crate::confirm(&format!("Roll aegis back {from} -> {prev}?"), yes)?;
    point_links(&link, &dir)?;
    write_history(&root, current.as_deref(), &prev, false)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"method": inst.method, "changed": true, "previous": current, "current": prev, "link": link})
            )?
        );
    } else {
        println!(
            "aegis {from} -> {prev}: {} -> {}",
            link.display(),
            dir.join("aegis").display()
        );
    }
    after_swap(&inst, home, &prev, json);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_lookup_is_exact() {
        let h = "a".repeat(64);
        let sums = format!(
            "{h}  aegis-2.3.0-aarch64-apple-darwin.tar.gz\n{}  *other.tar.gz\nzz  bad\n",
            "b".repeat(64)
        );
        assert_eq!(
            listed_sum(&sums, "aegis-2.3.0-aarch64-apple-darwin.tar.gz"),
            Some(h)
        );
        assert_eq!(listed_sum(&sums, "other.tar.gz"), Some("b".repeat(64)));
        assert_eq!(listed_sum(&sums, "aegis-2.3.0"), None);
        assert_eq!(listed_sum(&sums, "bad"), None);
    }

    #[test]
    fn aegis_run_detection() {
        assert!(is_aegis_run(&["aegis", "run", "--", "npm", "test"]));
        assert!(is_aegis_run(&[
            "/x/bin/aegis",
            "--json",
            "--home",
            "/h",
            "run",
            "x"
        ]));
        assert!(!is_aegis_run(&["aegis", "self", "update"]));
        assert!(!is_aegis_run(&["aegis", "--home", "run", "status"]));
        assert!(!is_aegis_run(&["npm", "run", "x"]));
        assert!(!is_aegis_run(&[]));
    }

    #[test]
    fn version_order() {
        assert!(newer("2.10.0", "2.9.9"));
        assert!(!newer("2.2.0", "2.3.0"));
        assert!(!newer("2.3.0", "2.3.0"));
        assert!(!newer("garbage", "2.3.0"));
    }
}
