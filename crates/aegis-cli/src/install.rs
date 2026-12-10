//! How this `aegis` is installed, and what else of AEGIS is installed beside it: the
//! isolation gateway's binary, the presence helper and AEGIS Studio (docs/install.md).
//!
//! Read-only and offline: `aegis doctor` and `aegis self` use it. It runs other AEGIS
//! binaries only with `--version` (or `--json version`), and reads no AEGIS_HOME data.

use aegis_core::ops::Check;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The root-owned copy `aegis isolation setup|refresh` installs for the gateway service.
pub const STABLE_DIR: &str = "/usr/local/libexec/aegis";

#[cfg(target_os = "macos")]
pub const DAEMON_FILE: &str = "/Library/LaunchDaemons/dev.aegis.gateway.plist";
#[cfg(not(target_os = "macos"))]
pub const DAEMON_FILE: &str = "/etc/systemd/system/aegis-gateway.service";

/// The release archive name of this build's platform.
pub const TRIPLE: Option<&str> = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    Some("aarch64-apple-darwin")
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    Some("x86_64-unknown-linux-gnu")
} else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    Some("aarch64-unknown-linux-gnu")
} else {
    None
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    /// A Homebrew formula (`brew install luisfarfan/tools/aegis`).
    Homebrew,
    /// `cargo install`.
    Cargo,
    /// `<root>/<version>/aegis` with a symlink in a bin directory (`aegis self update`).
    Standalone,
    /// A root-owned copy, such as the legacy `/usr/local/bin/aegis`: updated with sudo, by you.
    System,
    Unknown,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Homebrew => "homebrew",
            Method::Cargo => "cargo",
            Method::Standalone => "standalone",
            Method::System => "system",
            Method::Unknown => "unknown",
        }
    }
}

/// `a.b.c` (an optional leading `v`); anything else, prereleases included, is not a version
/// this tool installs.
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let mut it = s.split('.');
    let num = |p: Option<&str>| -> Option<u64> {
        let p = p?;
        if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let v = (num(it.next())?, num(it.next())?, num(it.next())?);
    it.next().is_none().then_some(v)
}

/// The canonical spelling of a version (`v2.3.0` → `2.3.0`), or None.
pub fn canonical_version(s: &str) -> Option<String> {
    parse_version(s).map(|(a, b, c)| format!("{a}.{b}.{c}"))
}

/// Classify a resolved binary path. Pure, for the tests.
pub fn classify(resolved: &Path, cargo_bin: Option<&Path>, owner_uid: Option<u32>) -> Method {
    let comps: Vec<&str> = resolved
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    if comps.iter().any(|c| *c == "Cellar" || *c == "Caskroom") {
        return Method::Homebrew;
    }
    if cargo_bin.is_some_and(|b| resolved.parent() == Some(b)) {
        return Method::Cargo;
    }
    if resolved.file_name().is_some_and(|n| n == "aegis")
        && resolved
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| parse_version(n).is_some() && !n.starts_with('v'))
    {
        return Method::Standalone;
    }
    if owner_uid == Some(0) {
        return Method::System;
    }
    Method::Unknown
}

#[derive(Debug, Clone)]
pub struct Install {
    pub method: Method,
    /// The path this binary was started from (a bin-directory symlink, usually).
    pub invoked: PathBuf,
    /// The binary itself, symlinks resolved.
    pub exe: PathBuf,
    /// Standalone: `<root>` of `<root>/<version>/aegis`.
    pub root: Option<PathBuf>,
    /// Standalone: the bin-directory symlink into `<root>`.
    pub link: Option<PathBuf>,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn cargo_bin() -> Option<PathBuf> {
    let base = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".cargo")))?;
    Some(base.join("bin").canonicalize().unwrap_or(base.join("bin")))
}

/// A symlink whose target is `<root>/<version>/aegis`.
fn link_into(link: &Path, root: &Path) -> bool {
    std::fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink())
        && link
            .canonicalize()
            .ok()
            .and_then(|t| t.parent()?.parent().map(Path::to_path_buf))
            .is_some_and(|r| r == root)
}

pub fn detect() -> Install {
    let invoked = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("aegis"));
    let exe = invoked.canonicalize().unwrap_or_else(|_| invoked.clone());
    let uid = std::fs::metadata(&exe).ok().map(|m| m.uid());
    let method = classify(&exe, cargo_bin().as_deref(), uid);
    let (root, link) = if method == Method::Standalone {
        let root = exe.parent().and_then(Path::parent).map(Path::to_path_buf);
        let link = root.as_ref().and_then(|r| {
            [
                Some(invoked.clone()),
                home_dir().map(|h| h.join(".local/bin/aegis")),
            ]
            .into_iter()
            .flatten()
            .find(|l| link_into(l, r))
        });
        (root, link)
    } else {
        (None, None)
    };
    Install {
        method,
        invoked,
        exe,
        root,
        link,
    }
}

impl Install {
    /// The path to type to run this aegis (what `sudo` should be given).
    pub fn command_path(&self) -> &Path {
        self.link.as_deref().unwrap_or(&self.invoked)
    }

    /// What updates this installation, as a command line (None: nothing we can name).
    pub fn update_command(&self) -> Option<String> {
        match self.method {
            Method::Homebrew => Some("brew upgrade luisfarfan/tools/aegis".into()),
            Method::Cargo => Some(
                "cargo install --locked --force --git https://github.com/luisfarfan/aegis aegis-cli --features aws"
                    .into(),
            ),
            Method::Standalone => Some("aegis self update".into()),
            Method::System => Some("brew install luisfarfan/tools/aegis".into()),
            Method::Unknown => None,
        }
    }
}

/// First line of `<bin> <args>` stdout, if it ran and succeeded.
pub fn run_line(bin: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()?
        .lines()
        .next()
        .map(|l| l.trim().to_string())
}

/// `aegis 2.3.0` → `2.3.0` (any `<name> <version>` line).
pub fn version_of(bin: &Path) -> Option<String> {
    run_line(bin, &["--version"])?
        .split_whitespace()
        .nth(1)
        .and_then(canonical_version)
}

/// The registry schema a release supports: what `aegis --json version` reports from 2.3.0
/// on, and the recorded value for earlier releases (registry/mod.rs `SCHEMA_VERSION` at
/// each tag).
pub fn schema_of_release(version: &str) -> Option<i64> {
    match parse_version(version)? {
        (1, 1..=2, _) => Some(3),
        (2, 0..=2, _) => Some(4),
        _ => None,
    }
}

/// The registry schema the binary at `bin` supports.
pub fn schema_of_binary(bin: &Path, version: &str) -> Option<i64> {
    let out = Command::new(bin)
        .args(["--json", "version"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let reported = out
        .status
        .success()
        .then(|| serde_json::from_slice::<serde_json::Value>(&out.stdout).ok())
        .flatten()
        .and_then(|v| v.get("registry_schema")?.as_i64());
    reported.or_else(|| schema_of_release(version))
}

// ------------------------------------------------------------------ gateway service

/// The binary the isolation gateway service runs, from its plist / unit file.
pub fn daemon_binary() -> Option<PathBuf> {
    daemon_binary_in(Path::new(DAEMON_FILE))
}

#[cfg(target_os = "macos")]
fn daemon_binary_in(file: &Path) -> Option<PathBuf> {
    if !file.exists() {
        return None;
    }
    let out = Command::new("/usr/bin/plutil")
        .args(["-extract", "ProgramArguments.0", "raw", "-o", "-"])
        .arg(file)
        .output()
        .ok()?;
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim();
    (out.status.success() && s.starts_with('/')).then(|| PathBuf::from(s))
}

#[cfg(not(target_os = "macos"))]
fn daemon_binary_in(file: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(file).ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let bin = line.split_whitespace().next()?;
    bin.starts_with('/').then(|| PathBuf::from(bin))
}

/// The command that refreshes the gateway's copy of aegis and restarts it.
pub fn refresh_command(inst: &Install) -> String {
    format!(
        "sudo {} isolation refresh --apply",
        inst.command_path().display()
    )
}

// ------------------------------------------------------------------ presence and Studio

fn presence_version(helper: &Path) -> Option<String> {
    version_of(helper)
}

/// `AEGIS Studio.app` in /Applications or ~/Applications, and its version.
#[cfg(target_os = "macos")]
pub fn studio() -> Option<(PathBuf, Option<String>)> {
    let candidates = [
        Some(PathBuf::from("/Applications/AEGIS Studio.app")),
        home_dir().map(|h| h.join("Applications/AEGIS Studio.app")),
    ];
    let app = candidates.into_iter().flatten().find(|p| p.is_dir())?;
    let v = run_line(
        Path::new("/usr/bin/plutil"),
        &[
            "-extract",
            "CFBundleShortVersionString",
            "raw",
            "-o",
            "-",
            &app.join("Contents/Info.plist").to_string_lossy(),
        ],
    )
    .and_then(|v| canonical_version(&v));
    Some((app, v))
}

// ------------------------------------------------------------------ doctor

fn check(name: &str, ok: Option<bool>, detail: String) -> Check {
    Check {
        name: name.into(),
        status: match ok {
            Some(true) => "ok",
            Some(false) => "fail",
            None => "warn",
        }
        .into(),
        detail,
    }
}

/// The installation section of `aegis doctor`: no network, a few `--version` runs.
pub fn checks() -> Vec<Check> {
    let inst = detect();
    let me = aegis_core::VERSION;
    let mut v = vec![check(
        "install.version",
        Some(true),
        format!(
            "aegis {me} (registry schema v{})",
            aegis_core::registry::SCHEMA_VERSION
        ),
    )];
    let how = match (inst.method, inst.update_command()) {
        (Method::Unknown, _) => "unknown: not Homebrew, cargo, a standalone layout or a root-owned copy (a development build?)".to_string(),
        (Method::System, _) => "system: a root-owned copy; you update it with sudo (docs/install.md), or move to Homebrew".to_string(),
        (m, Some(cmd)) => format!("{}: update with `{cmd}`", m.as_str()),
        (m, None) => m.as_str().to_string(),
    };
    v.push(check(
        "install.method",
        if inst.method == Method::Unknown {
            None
        } else {
            Some(true)
        },
        how,
    ));
    let path = match &inst.link {
        Some(l) => match l.canonicalize() {
            Ok(t) if t == inst.exe => format!("{} -> {}", l.display(), t.display()),
            Ok(t) => format!(
                "{} -> {} (this run: {})",
                l.display(),
                t.display(),
                inst.exe.display()
            ),
            Err(_) => inst.exe.display().to_string(),
        },
        None => inst.exe.display().to_string(),
    };
    v.push(check("install.path", Some(true), path));

    match daemon_binary() {
        None => v.push(check(
            "install.gateway_service",
            Some(true),
            "not set up (separate-user mode: `sudo aegis isolation setup --apply`)".into(),
        )),
        Some(bin) => {
            let ver = version_of(&bin);
            let stable = bin.starts_with(STABLE_DIR);
            let agree = ver.as_deref() == Some(me);
            let mut d = format!(
                "{} runs {} ({})",
                DAEMON_FILE,
                bin.display(),
                ver.as_deref().unwrap_or("version unknown")
            );
            if !agree {
                d.push_str(&format!(
                    "; this CLI is {me}: refresh it with `{}`",
                    refresh_command(&inst)
                ));
            } else if !stable {
                d.push_str(&format!(
                    "; a path that upgrades can remove: move it to {STABLE_DIR} with `{}`",
                    refresh_command(&inst)
                ));
            }
            v.push(check(
                "install.gateway_service",
                if agree && stable { Some(true) } else { None },
                d,
            ));
        }
    }

    if cfg!(target_os = "macos") {
        let beside = std::env::current_exe().ok();
        match aegis_core::owner_client::presence_helper(beside.as_deref()) {
            None => v.push(check(
                "install.presence_helper",
                None,
                "aegis-presence not found: `aegis owner` and Studio need it in separate-user mode"
                    .into(),
            )),
            Some(h) => {
                let ver = presence_version(&h);
                let agree = ver.as_deref() == Some(me);
                v.push(check(
                    "install.presence_helper",
                    if agree { Some(true) } else { None },
                    format!(
                        "{} ({})",
                        h.display(),
                        ver.map(|x| if x == me {
                            x
                        } else {
                            format!("{x}, CLI is {me}")
                        })
                        .unwrap_or_else(|| "version unknown: older than 2.3.0".into())
                    ),
                ));
            }
        }
    }

    #[cfg(target_os = "macos")]
    match studio() {
        None => v.push(check(
            "install.studio",
            Some(true),
            "AEGIS Studio not installed (optional: `brew install --cask luisfarfan/tools/aegis-studio`)".into(),
        )),
        Some((app, ver)) => {
            let agree = ver.as_deref() == Some(me);
            v.push(check(
                "install.studio",
                if agree { Some(true) } else { None },
                if agree {
                    format!("{} {me}", app.display())
                } else {
                    format!(
                        "{} {}: CLI is {me}; `brew upgrade --cask luisfarfan/tools/aegis-studio`",
                        app.display(),
                        ver.as_deref().unwrap_or("version unknown")
                    )
                },
            ));
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_strict() {
        assert_eq!(parse_version("2.3.0"), Some((2, 3, 0)));
        assert_eq!(parse_version("v10.0.12"), Some((10, 0, 12)));
        for bad in [
            "2.3",
            "2.3.0.1",
            "2.3.0-rc1",
            "../2.3.0",
            "2.3.x",
            "",
            "v",
            "2..0",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        assert_eq!(canonical_version("v2.3.0").as_deref(), Some("2.3.0"));
    }

    #[test]
    fn method_detection() {
        let cargo = Path::new("/u/.cargo/bin");
        let c = |p: &str, uid| classify(Path::new(p), Some(cargo), uid);
        assert_eq!(
            c("/opt/homebrew/Cellar/aegis/2.3.0/bin/aegis", Some(501)),
            Method::Homebrew
        );
        assert_eq!(
            c(
                "/home/linuxbrew/.linuxbrew/Cellar/aegis/2.3.0/bin/aegis",
                Some(1000)
            ),
            Method::Homebrew
        );
        assert_eq!(c("/u/.cargo/bin/aegis", Some(501)), Method::Cargo);
        assert_eq!(
            c("/u/.local/lib/aegis/2.3.0/aegis", Some(501)),
            Method::Standalone
        );
        // a v-prefixed or non-version directory is not the standalone layout
        assert_eq!(
            c("/u/.local/lib/aegis/v2.3.0/aegis", Some(501)),
            Method::Unknown
        );
        assert_eq!(
            c("/u/src/aegis/target/release/aegis", Some(501)),
            Method::Unknown
        );
        assert_eq!(c("/usr/local/bin/aegis", Some(0)), Method::System);
        assert_eq!(c("/usr/local/libexec/aegis/aegis", Some(0)), Method::System);
        assert_eq!(c("/usr/local/bin/aegis", Some(501)), Method::Unknown);
    }

    #[test]
    fn schemas_of_past_releases() {
        assert_eq!(schema_of_release("1.1.0"), Some(3));
        assert_eq!(schema_of_release("1.2.0"), Some(3));
        assert_eq!(schema_of_release("2.0.0"), Some(4));
        assert_eq!(schema_of_release("2.2.0"), Some(4));
        // from 2.3.0 on the binary reports it itself
        assert_eq!(schema_of_release("2.3.0"), None);
        assert_eq!(schema_of_release("0.9.0"), None);
    }
}

#[cfg(test)]
mod release_tests {
    #[test]
    fn presence_helper_version_matches_the_release() {
        let swift = include_str!("../../../presence/macos/aegis-presence.swift");
        assert!(
            swift.contains(&format!("let aegisVersion = \"{}\"", aegis_core::VERSION)),
            "bump aegisVersion in presence/macos/aegis-presence.swift with Cargo.toml"
        );
    }
}
