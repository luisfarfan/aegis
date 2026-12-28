//! Machine setup without wrapper scripts: `aegis isolation`, `aegis admin`, `aegis client`
//! (docs/isolation.md, docs/agent-integration.md).
//!
//! None of this adds a privilege. `isolation` runs the setup script the release already
//! ships, `admin` is `sudo -u <custodian> aegis …` spelled once, and `client` asks for a
//! session over the owner plane (Touch ID), or with `aegis session renew` as the vault's
//! user where there is none, and points the agent client at it.

use crate::cli::{ClientCmd, IsolationCmd};
use aegis_core::Result;
use aegis_core::error::{Code, Error};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Where separate-user mode lives on this platform (the setup scripts are the source).
pub struct Layout {
    pub custodian: &'static str,
    pub home: &'static str,
    pub socket: &'static str,
    script: &'static str,
}

#[cfg(target_os = "macos")]
pub const LAYOUT: Layout = Layout {
    custodian: "_aegis",
    home: "/var/aegis/home",
    socket: "/var/aegis-run/gateway.sock",
    script: include_str!("../../../lab/isolation/setup-macos.sh"),
};

#[cfg(not(target_os = "macos"))]
pub const LAYOUT: Layout = Layout {
    custodian: "aegis",
    home: "/var/lib/aegis/home",
    socket: "/run/aegis/gateway.sock",
    script: include_str!("../../../lab/isolation/setup-linux.sh"),
};

const MCP_NAME: &str = "aegis";

/// Where to go from a command that needs a vault, on a machine whose vault is the
/// custodian's.
pub const ISOLATED_HINT: &str = "the owner uses `aegis owner <command>` or Studio (Touch ID), or `aegis admin <command>` (sudo); an agent uses `aegis run -- <command>` and the MCP tools (docs/isolation.md)";

/// The vault of this machine is a custodian's, and no other home was named.
pub fn isolated(explicit_home: bool) -> bool {
    !explicit_home && Path::new(LAYOUT.socket).exists()
}

/// The answer of a gateway or an owner plane to a request of a later version.
pub fn is_unknown_request(message: &str) -> bool {
    message.contains("not a valid gateway request") || message.contains("not a valid owner request")
}

pub fn old_gateway() -> Error {
    Error::unsupported("the gateway is older than this aegis and cannot do this yet")
        .with_hint("the owner runs `sudo aegis isolation refresh --apply`")
}

pub(crate) fn exe() -> Result<PathBuf> {
    std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| Error::new(Code::Io, format!("cannot locate the aegis binary: {e}")))
}

/// The binary the custodian runs (`aegis admin`, sessions for clients, owner enrolment):
/// the root-owned copy of the gateway service when there is one, which is the gateway's
/// version and executable by the custodian whatever your home directory's mode; else this
/// one.
pub(crate) fn custodian_bin() -> Result<PathBuf> {
    let stable = Path::new(crate::install::STABLE_DIR).join("aegis");
    if stable.is_file() && aegis_core::paths::root_owned_chain(&stable) {
        Ok(stable)
    } else {
        exe()
    }
}

/// The path a client registration names: the bin link or the path aegis was started from
/// (`/opt/homebrew/bin/aegis`, `~/.local/bin/aegis`), not the versioned file behind it,
/// which an upgrade removes.
fn command_path() -> Result<PathBuf> {
    let p = crate::install::detect().command_path().to_path_buf();
    if p.is_absolute() && p.is_file() {
        Ok(p)
    } else {
        exe()
    }
}

fn user_exists(name: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(name) else {
        return false;
    };
    // SAFETY: getpwnam takes a NUL-terminated string; only the pointer is tested.
    !unsafe { libc::getpwnam(c.as_ptr()) }.is_null()
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

// ------------------------------------------------------------------------- isolation

/// The setup script's arguments for one `aegis isolation` invocation.
fn isolation_args(
    c: &IsolationCmd,
    bin: &Path,
    invoking_user: Option<String>,
) -> Result<Vec<OsString>> {
    let mut a: Vec<OsString> = Vec::new();
    let apply = match c {
        IsolationCmd::Setup {
            agent_user,
            owner_user,
            no_owner_plane,
            apply,
        } => {
            let owners = if *no_owner_plane {
                vec![]
            } else if owner_user.is_empty() {
                invoking_user.clone().into_iter().collect()
            } else {
                owner_user.clone()
            };
            for u in owners {
                a.push("--owner-user".into());
                a.push(u.into());
            }
            let users = if agent_user.is_empty() {
                vec![invoking_user.ok_or_else(|| {
                    Error::invalid(
                        "cannot tell which user your agents run as: pass --agent-user <name>",
                    )
                })?]
            } else {
                agent_user.clone()
            };
            for u in users {
                a.push("--agent-user".into());
                a.push(u.into());
            }
            a.push("--bin".into());
            a.push(bin.into());
            a.push("--version".into());
            a.push(aegis_core::VERSION.into());
            *apply
        }
        IsolationCmd::Refresh { apply } => {
            a.push("--refresh".into());
            a.push("--bin".into());
            a.push(bin.into());
            a.push("--version".into());
            a.push(aegis_core::VERSION.into());
            *apply
        }
        IsolationCmd::Remove { purge, apply } => {
            a.push("--remove".into());
            if *purge {
                a.push("--purge".into());
            }
            *apply
        }
    };
    if apply {
        a.push("--apply".into());
    }
    Ok(a)
}

/// Root's home: the script runs as root and must not read the caller's dotfiles.
#[cfg(target_os = "macos")]
const ROOT_HOME: &str = "/var/root";
#[cfg(not(target_os = "macos"))]
const ROOT_HOME: &str = "/root";
/// The only directories the setup script may take programs from.
pub(crate) const ROOT_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// `/bin/bash -s --` for the setup script, with none of the caller's environment: under
/// sudo (macOS keeps HOME and PATH) a planted `~/.curlrc`, `~/.local/bin/curl` or gh login
/// would otherwise steer the root download. The script resets the same things itself.
pub(crate) fn root_script_command() -> Command {
    let mut c = Command::new("/bin/bash");
    c.env_clear()
        .env("PATH", ROOT_PATH)
        .env("HOME", ROOT_HOME)
        .env("TMPDIR", "/tmp")
        .env("LC_ALL", "C")
        .current_dir("/")
        .args(["--noprofile", "--norc", "-s", "--"]);
    c
}

pub fn cmd_isolation(c: IsolationCmd) -> Result<i32> {
    aegis_core::admin::require_human("aegis isolation")?;
    let apply = matches!(
        c,
        IsolationCmd::Setup { apply: true, .. }
            | IsolationCmd::Refresh { apply: true }
            | IsolationCmd::Remove { apply: true, .. }
    );
    if apply && !is_root() {
        return Err(Error::denied("--apply changes the system and needs root")
            .with_hint("read the plan (run it without --apply), then repeat it under sudo"));
    }
    // Under sudo the agents' account is the one that invoked it, not root.
    let invoking = std::env::var("SUDO_USER")
        .ok()
        .or_else(|| std::env::var("USER").ok())
        .filter(|u| !u.is_empty() && u != "root");
    let args = isolation_args(&c, &exe()?, invoking)?;
    let mut child = root_script_command()
        .args(&args)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| Error::new(Code::Io, format!("cannot run bash: {e}")))?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(LAYOUT.script.as_bytes())
        .map_err(|e| {
            Error::new(
                Code::Io,
                format!("cannot hand the setup script to bash: {e}"),
            )
        })?;
    let status = child
        .wait()
        .map_err(|e| Error::new(Code::Io, format!("setup did not finish: {e}")))?;
    if status.success() && !apply {
        eprintln!("\nnothing was changed: this was the plan. Apply it with sudo and --apply.");
    }
    Ok(status.code().unwrap_or(1))
}

// ----------------------------------------------------------------------------- admin

/// `sudo -u <custodian> env AEGIS_HOME=<home> <aegis>`: sudo drops the caller's environment,
/// so no agent marker and no credential of the caller reaches the custodian.
pub(crate) fn custodian_command(bin: &Path) -> Command {
    let mut c = Command::new("sudo");
    c.arg("-u")
        .arg(LAYOUT.custodian)
        .arg("env")
        .arg(format!("AEGIS_HOME={}", LAYOUT.home))
        .arg(bin);
    c
}

pub(crate) fn require_custodian() -> Result<()> {
    if user_exists(LAYOUT.custodian) {
        return Ok(());
    }
    Err(Error::new(
        Code::NotInitialized,
        format!(
            "separate-user mode is not set up (no user '{}')",
            LAYOUT.custodian
        ),
    )
    .with_hint("sudo aegis isolation setup --apply"))
}

pub fn cmd_admin(json: bool, args: Vec<OsString>) -> Result<i32> {
    require_custodian()?;
    if args.is_empty() {
        return Err(Error::invalid("give the command to run as the custodian")
            .with_hint("for example: aegis admin status"));
    }
    let mut c = custodian_command(&custodian_bin()?);
    if json {
        c.arg("--json");
    }
    // exec: the password prompt, the terminal and the exit code are sudo's own.
    let e = c.args(args).exec();
    Err(Error::new(Code::Io, format!("cannot run sudo: {e}")))
}

// ---------------------------------------------------------------------------- client

/// Which vault a `client` command talks to.
enum Mode {
    /// Separate-user mode: sessions are created as the custodian, the client connects to
    /// the gateway socket.
    Isolated,
    /// Same-user mode on this home; `explicit` when it came from --home / AEGIS_HOME.
    Local { home: PathBuf, explicit: bool },
}

fn mode(home: &Path, explicit_home: bool) -> Mode {
    if isolated(explicit_home) {
        Mode::Isolated
    } else {
        Mode::Local {
            home: home.to_path_buf(),
            explicit: explicit_home,
        }
    }
}

pub(crate) fn config_dir() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(
            std::env::var_os("HOME").ok_or_else(|| Error::invalid("HOME is not set"))?,
        )
        .join(".config"),
    };
    Ok(base.join("aegis"))
}

fn valid_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(
            "a client name is 1-64 characters of a-z, 0-9, '-' and '_'",
        ))
    }
}

/// The agent CLI that registers MCP servers for a client name, if AEGIS knows one.
fn client_program(name: &str) -> Option<&'static str> {
    match name {
        "claude-code" => Some("claude"),
        "codex" => Some("codex"),
        _ => None,
    }
}

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(program).is_file()))
        .unwrap_or(false)
}

/// The command a client runs to reach AEGIS: `aegis mcp …`. It carries a path to the token
/// file, never the token.
fn mcp_command(bin: &Path, m: &Mode, token_file: &Path) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec![bin.into()];
    match m {
        Mode::Isolated => {
            a.extend(["mcp".into(), "--connect".into(), LAYOUT.socket.into()]);
        }
        Mode::Local { home, explicit } => {
            if *explicit {
                a.extend(["--home".into(), home.into()]);
            }
            a.push("mcp".into());
        }
    }
    a.extend(["--token-file".into(), token_file.into()]);
    a
}

/// The two argument lists that replace a client's registration: remove, then add.
fn registration(program: &str, mcp: &[OsString]) -> (Vec<OsString>, Vec<OsString>) {
    let s = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
    let (remove, mut add) = if program == "claude" {
        (
            s(&["mcp", "remove", MCP_NAME, "-s", "user"]),
            s(&["mcp", "add", "--scope", "user", MCP_NAME, "--"]),
        )
    } else {
        (
            s(&["mcp", "remove", MCP_NAME]),
            s(&["mcp", "add", MCP_NAME, "--"]),
        )
    };
    add.extend(mcp.iter().cloned());
    (remove, add)
}

struct Admin {
    bin: PathBuf,
    mode: Mode,
}

impl Admin {
    /// Run `aegis --json <args>` against the vault and parse its output. Stdout is
    /// captured (it may carry a session token); stderr and the terminal stay the user's.
    fn json(&self, args: &[&str]) -> Result<Value> {
        let mut c = match &self.mode {
            Mode::Isolated => custodian_command(&custodian_bin()?),
            Mode::Local { home, .. } => {
                let mut c = Command::new(&self.bin);
                c.arg("--home").arg(home);
                c
            }
        };
        let out = c
            .arg("--json")
            .args(args)
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| Error::new(Code::Io, format!("cannot run aegis {}: {e}", args[0])))?;
        let stdout = Zeroizing::new(out.stdout);
        if !out.status.success() {
            return Err(Error::new(
                Code::Internal,
                format!("`aegis {}` failed", args[..2.min(args.len())].join(" ")),
            ));
        }
        serde_json::from_slice(&stdout)
            .map_err(|_| Error::internal(format!("`aegis {}` did not print JSON", args[0])))
    }

    fn revoke_active(&self, name: &str) -> Result<usize> {
        let ids = active_sessions(&self.json(&["session", "list"])?, name);
        for id in &ids {
            self.json(&["session", "revoke", id])?;
        }
        Ok(ids.len())
    }
}

/// Write the token where only this user can read it, replacing the old one atomically.
fn write_token(dir: &Path, name: &str, token: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).map_err(|e| aegis_core::error::io_ctx(e, "create", dir))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| aegis_core::error::io_ctx(e, "restrict", dir))?;
    let path = dir.join(format!("{name}.token"));
    let tmp = dir.join(format!(".{name}.token.{}", std::process::id()));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(token.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(aegis_core::error::io_ctx(e, "write", &path));
    }
    Ok(path)
}

/// A session for each client, its token in the client's file: a new one, or the one it had
/// with a new token and the same approvals. One confirmation for all of them: Touch ID where
/// there is an owner plane, else sudo (separate-user) or nothing (this user's own vault).
fn issue(admin: &Admin, dir: &Path, names: &[String], ttl: &str) -> Result<Vec<Value>> {
    let plane = match admin.mode {
        Mode::Isolated => crate::owner_cmd::client_if_enrolled()?,
        Mode::Local { .. } => None,
    };
    let mut made = match plane {
        Some(c) => c
            .call(
                aegis_core::owner_api::Req::ClientIssue {
                    clients: names.to_vec(),
                    ttl_secs: aegis_core::policy::parse_duration(ttl)?,
                },
                &crate::owner_cmd::sign,
            )
            .map_err(crate::owner_cmd::plane_err)?,
        None => {
            let mut a = vec!["session", "renew", "--ttl", ttl];
            for n in names {
                a.extend(["--agent", n]);
            }
            admin.json(&a).map_err(|e| match admin.mode {
                Mode::Isolated => e.with_hint(
                    "if the custodian's aegis is older than this one: sudo aegis isolation refresh --apply",
                ),
                Mode::Local { .. } => e,
            })?
        }
    };
    let mut out = vec![];
    for v in made.as_array_mut().into_iter().flatten() {
        let Some(Value::String(token)) = v.get_mut("token").map(Value::take) else {
            return Err(Error::internal("no token in the new session"));
        };
        let token = Zeroizing::new(token);
        let name = v["client"].as_str().unwrap_or_default().to_string();
        // The name becomes a file name: only one this command asked for.
        if !names.contains(&name) {
            return Err(Error::internal("a session for another client was returned"));
        }
        out.push(json!({
            "client": name,
            "session": v["session"],
            "expires_at": v["expires_at"],
            "renewed": v["renewed"],
            "token_file": write_token(dir, &name, &token)?,
        }));
    }
    if out.len() != names.len() {
        return Err(Error::internal("a client did not get its session"));
    }
    Ok(out)
}

/// Revoke every live session of a client.
fn revoke(admin: &Admin, name: &str) -> Result<()> {
    use aegis_core::owner_api::Req;
    let plane = match admin.mode {
        Mode::Isolated => crate::owner_cmd::client_if_enrolled()?,
        Mode::Local { .. } => None,
    };
    let Some(c) = plane else {
        return admin.revoke_active(name).map(|_| ());
    };
    let call = |r| {
        c.call(r, &crate::owner_cmd::sign)
            .map_err(crate::owner_cmd::plane_err)
    };
    for id in active_sessions(&call(Req::Sessions {})?, name) {
        call(Req::SessionRevoke { id })?;
    }
    Ok(())
}

fn active_sessions(list: &Value, name: &str) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["principal"] == name && s["status"] == "active")
        .filter_map(|s| s["id"].as_str().map(str::to_string))
        .collect()
}

fn register(name: &str, mcp: &[OsString]) -> &'static str {
    let Some(program) = client_program(name) else {
        return "not registered: AEGIS does not know this client's CLI; point it at the MCP command yourself";
    };
    if !on_path(program) {
        return "not registered: the client's CLI is not on PATH";
    }
    let (remove, add) = registration(program, mcp);
    let quiet = |args: &[OsString]| {
        Command::new(program)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    quiet(&remove);
    if quiet(&add) {
        "registered"
    } else {
        "not registered: the client's CLI refused the MCP server"
    }
}

pub(crate) fn token_clients(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|f| f.strip_suffix(".token").map(str::to_string))
        .filter(|n| valid_name(n).is_ok())
        .collect();
    names.sort();
    names
}

fn show(json: bool, v: &Value) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(v)?);
        return Ok(());
    }
    for c in v.as_array().into_iter().flatten() {
        let text = |k: &str| c[k].as_str().unwrap_or("-").to_string();
        match c.get("removed") {
            Some(_) => println!("{}: sessions revoked, token deleted", text("client")),
            None => println!(
                "{}: session until {}, token in {}{}",
                text("client"),
                text("expires_at"),
                text("token_file"),
                c["mcp"]
                    .as_str()
                    .map(|m| format!(" ({m})"))
                    .unwrap_or_default()
            ),
        }
    }
    Ok(())
}

pub fn cmd_client(json: bool, home: &Path, explicit_home: bool, c: ClientCmd) -> Result<i32> {
    aegis_core::admin::require_human("aegis client")?;
    let m = mode(home, explicit_home);
    if matches!(m, Mode::Isolated) {
        require_custodian()?;
    }
    let admin = Admin {
        bin: exe()?,
        mode: m,
    };
    let dir = config_dir()?;
    let mut done = Vec::new();
    match c {
        ClientCmd::Add {
            name,
            ttl,
            no_register,
        } => {
            valid_name(&name)?;
            let mut v = issue(&admin, &dir, std::slice::from_ref(&name), &ttl)?.remove(0);
            if !no_register {
                let file = dir.join(format!("{name}.token"));
                v["mcp"] = json!(register(
                    &name,
                    &mcp_command(&command_path()?, &admin.mode, &file)
                ));
            }
            done.push(v);
        }
        ClientCmd::Renew { ttl } => {
            let names = token_clients(&dir);
            if names.is_empty() {
                return Err(
                    Error::not_found(format!("no client tokens in {}", dir.display()))
                        .with_hint("aegis client add claude-code"),
                );
            }
            done = issue(&admin, &dir, &names, &ttl)?;
        }
        ClientCmd::Remove { name } => {
            valid_name(&name)?;
            revoke(&admin, &name)?;
            let file = dir.join(format!("{name}.token"));
            match std::fs::remove_file(&file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(aegis_core::error::io_ctx(e, "delete", &file));
                }
                _ => {}
            }
            if let Some(p) = client_program(&name).filter(|p| on_path(p)) {
                let (remove, _) = registration(p, &[]);
                let _ = Command::new(p)
                    .args(remove)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            done.push(json!({"client": name, "removed": true}));
        }
    }
    show(json, &Value::Array(done))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(v: &[OsString]) -> Vec<String> {
        v.iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn isolation_setup_defaults_to_the_invoking_user_and_this_binary() {
        let c = IsolationCmd::Setup {
            agent_user: vec![],
            owner_user: vec![],
            no_owner_plane: false,
            apply: false,
        };
        let a = isolation_args(&c, Path::new("/usr/local/bin/aegis"), Some("dev".into())).unwrap();
        assert_eq!(
            strs(&a),
            [
                "--owner-user",
                "dev",
                "--agent-user",
                "dev",
                "--bin",
                "/usr/local/bin/aegis",
                "--version",
                aegis_core::VERSION
            ]
        );
        assert!(isolation_args(&c, Path::new("/x"), None).is_err());
    }

    #[test]
    fn the_owner_plane_can_be_left_out_or_given_to_another_user() {
        let mut c = IsolationCmd::Setup {
            agent_user: vec!["agent".into()],
            owner_user: vec![],
            no_owner_plane: true,
            apply: false,
        };
        let a = strs(&isolation_args(&c, Path::new("/x"), Some("dev".into())).unwrap());
        assert!(!a.contains(&"--owner-user".to_string()));
        if let IsolationCmd::Setup {
            owner_user,
            no_owner_plane,
            ..
        } = &mut c
        {
            *owner_user = vec!["luis".into()];
            *no_owner_plane = false;
        }
        let a = strs(&isolation_args(&c, Path::new("/x"), Some("dev".into())).unwrap());
        assert_eq!(a[..4], ["--owner-user", "luis", "--agent-user", "agent"]);
    }

    #[test]
    fn isolation_only_applies_when_asked() {
        let c = IsolationCmd::Remove {
            purge: true,
            apply: true,
        };
        let a = isolation_args(&c, Path::new("/x"), None).unwrap();
        assert_eq!(strs(&a), ["--remove", "--purge", "--apply"]);
        let c = IsolationCmd::Remove {
            purge: false,
            apply: false,
        };
        assert_eq!(
            strs(&isolation_args(&c, Path::new("/x"), None).unwrap()),
            ["--remove"]
        );
    }

    #[test]
    fn refresh_hands_over_this_binary() {
        let c = IsolationCmd::Refresh { apply: true };
        let a = isolation_args(
            &c,
            Path::new("/opt/homebrew/Cellar/aegis/2.3.0/bin/aegis"),
            None,
        )
        .unwrap();
        assert_eq!(
            strs(&a),
            [
                "--refresh",
                "--bin",
                "/opt/homebrew/Cellar/aegis/2.3.0/bin/aegis",
                "--version",
                aegis_core::VERSION,
                "--apply"
            ]
        );
    }

    #[test]
    fn the_scripts_install_a_root_owned_copy_for_the_service() {
        for script in [
            include_str!("../../../lab/isolation/setup-macos.sh"),
            include_str!("../../../lab/isolation/setup-linux.sh"),
        ] {
            assert!(script.contains(&format!("STABLE_DIR={}", crate::install::STABLE_DIR)));
            assert!(script.contains("--refresh) REFRESH=1"));
        }
    }

    /// The script's own functions, on service files as each version left them.
    #[cfg(target_os = "macos")]
    #[test]
    fn refresh_points_the_service_at_the_copy_and_keeps_its_arguments() {
        let start = LAYOUT.script.find("service_arg() {").unwrap();
        let end = LAYOUT.script.find("if [ $REFRESH = 1 ]; then").unwrap();
        let stable = format!("{}/aegis", crate::install::STABLE_DIR);
        let rest = [
            "gateway",
            "serve",
            "--socket",
            "/var/aegis-run/gateway.sock",
        ];
        let d = tempfile::tempdir().unwrap();
        let plist = d.path().join("service.plist");
        for (programs, ok_before) in [
            // before 2.3.0: the binary where it was installed
            (vec!["/usr/local/bin/aegis"], false),
            // after a 2.3.0 refresh on macOS 27: the old program left as an argument
            (vec![stable.as_str(), "/usr/local/bin/aegis"], false),
            (vec![stable.as_str()], true),
        ] {
            let args: String = programs
                .iter()
                .chain(&rest)
                .map(|a| format!("<string>{a}</string>"))
                .collect();
            std::fs::write(
                &plist,
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
                     <key>ProgramArguments</key><array>{args}</array></dict></plist>"
                ),
            )
            .unwrap();
            let script = format!(
                "set -euo pipefail\nSTABLE={stable}\n{}\n\
                 service_ok \"$1\" && echo before\npoint_service \"$1\"\nservice_ok \"$1\" && echo after\n\
                 plutil -extract ProgramArguments json -o - \"$1\"",
                &LAYOUT.script[start..end]
            );
            let o = Command::new("/bin/bash")
                .args(["-c", &script, "bash"])
                .arg(&plist)
                .output()
                .unwrap();
            let out = String::from_utf8(o.stdout).unwrap();
            assert!(
                o.status.success(),
                "{out}{}",
                String::from_utf8_lossy(&o.stderr)
            );
            assert_eq!(out.contains("before\n"), ok_before, "{programs:?}: {out}");
            assert!(out.contains("after\n"), "{programs:?}: {out}");
            let got: Vec<String> = serde_json::from_str(out.lines().last().unwrap()).unwrap();
            let mut want = vec![stable.as_str()];
            want.extend(rest);
            assert_eq!(got, want, "{programs:?}");
        }
    }

    /// The plan of the platform's setup script for a `--bin` the caller owns.
    fn plan_for_user_owned_bin(version: Option<&str>) -> (i32, String) {
        plan_with(root_script_command(), version)
    }

    fn plan_with(mut c: Command, version: Option<&str>) -> (i32, String) {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("aegis");
        std::fs::write(&bin, "#!/bin/sh\necho aegis 9.9.9\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string();
        c.args(["--agent-user", &user]);
        c.arg("--bin").arg(&bin);
        if let Some(v) = version {
            c.args(["--version", v]);
        }
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(LAYOUT.script.as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            !text.contains(&format!("{} {}", "-g wheel", bin.display()))
                && !text.contains(&format!("{} {}", "-g root", bin.display())),
            "a user-owned --bin must never be copied:\n{text}"
        );
        (o.status.code().unwrap_or(-1), text)
    }

    #[test]
    fn the_setup_script_gets_none_of_the_callers_environment() {
        let c = root_script_command();
        assert_eq!(c.get_program(), "/bin/bash");
        let envs: Vec<_> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let want = |k: &str, v: &str| envs.contains(&(k.to_string(), Some(v.to_string())));
        assert!(want("PATH", ROOT_PATH) && want("HOME", ROOT_HOME) && want("TMPDIR", "/tmp"));
        assert_eq!(envs.len(), 4, "{envs:?}");
        // and what bash actually sees: only those (plus the shell's own variables)
        let mut c = root_script_command();
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"/usr/bin/env\n")
            .unwrap();
        let out = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
        for line in out.lines() {
            let k = line.split('=').next().unwrap();
            assert!(
                [
                    "PATH", "HOME", "TMPDIR", "LC_ALL", "PWD", "SHLVL", "_", "OLDPWD"
                ]
                .contains(&k),
                "the caller's {k} reached the root script:\n{out}"
            );
        }
        assert!(out.contains(&format!("HOME={ROOT_HOME}\n")), "{out}");
    }

    #[test]
    fn the_scripts_ignore_a_poisoned_path_home_and_curlrc() {
        for script in [
            include_str!("../../../lab/isolation/setup-macos.sh"),
            include_str!("../../../lab/isolation/setup-linux.sh"),
        ] {
            assert!(script.contains("export PATH=/usr/bin:/bin:/usr/sbin:/sbin\n"));
            assert!(
                script.contains(
                    "unset CURL_HOME XDG_CONFIG_HOME GH_CONFIG_DIR GH_TOKEN GITHUB_TOKEN"
                )
            );
            assert!(script.contains("export HOME=/"));
            // -q must be curl's first argument for it to skip ~/.curlrc
            let calls: Vec<_> = script.match_indices("curl ").collect();
            assert!(!calls.is_empty());
            for (i, _) in calls {
                let rest = &script[i..];
                if rest.starts_with("curl -") {
                    assert!(rest.starts_with("curl -q "), "{}", &rest[..40]);
                }
            }
            // gh is never taken from PATH
            assert!(!script.contains("command -v gh"));
            assert!(script.contains("--version must be X.Y.Z"));
        }
        // An agent that controls the caller's environment: its programs first on PATH, an
        // exported function, a HOME with a .curlrc. None of it may run.
        let poison = tempfile::tempdir().unwrap();
        let marker = poison.path().join("ran");
        let bin = poison.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for tool in [
            "stat",
            "id",
            "uname",
            "find",
            "dirname",
            "basename",
            "curl",
            "install",
            "mktemp",
            "awk",
            "tar",
            "shasum",
            "sha256sum",
            "gh",
        ] {
            let f = bin.join(tool);
            std::fs::write(
                &f,
                format!("#!/bin/sh\necho {tool} >> {}\n", marker.display()),
            )
            .unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let home = poison.path().join("home");
        std::fs::create_dir(&home).unwrap();
        std::fs::write(
            home.join(".curlrc"),
            "insecure\nproxy = http://127.0.0.1:9\n",
        )
        .unwrap();
        let mut c = Command::new("/bin/bash");
        c.env("PATH", format!("{}:{ROOT_PATH}", bin.display()))
            .env("HOME", &home)
            .env("CURL_HOME", &home)
            .env("GH_CONFIG_DIR", &home)
            .env(
                "BASH_FUNC_stat%%",
                format!("() {{ echo fn >> {}; }}", marker.display()),
            )
            .args(["-s", "--"]);
        let (code, text) = plan_with(c, Some("9.9.9"));
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("service binary source: release v9.9.9"),
            "{text}"
        );
        assert!(
            !marker.exists(),
            "the caller's environment ran: {}",
            std::fs::read_to_string(&marker).unwrap_or_default()
        );
        // a version that is not X.Y.Z never reaches a URL or a path
        let (code, text) = plan_with(root_script_command(), Some("1.2.3/../../x"));
        assert_eq!(code, 1, "{text}");
        assert!(text.contains("--version must be X.Y.Z"), "{text}");
    }

    #[test]
    fn setup_never_copies_a_binary_the_caller_owns() {
        let (code, text) = plan_for_user_owned_bin(Some("9.9.9"));
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("service binary source: release v9.9.9"),
            "{text}"
        );
        assert!(text.contains("is not owned by root"), "{text}");
        assert!(text.contains("/v9.9.9/aegis-9.9.9-"), "{text}");
        // nothing to download from: refused
        let (code, text) = plan_for_user_owned_bin(None);
        assert_eq!(code, 1, "{text}");
        assert!(text.contains("refused"), "{text}");
    }

    #[test]
    fn the_custodian_never_inherits_the_callers_environment() {
        let c = custodian_command(Path::new("/usr/local/bin/aegis"));
        let args: Vec<_> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(c.get_program(), "sudo");
        assert_eq!(args[..2], ["-u".to_string(), LAYOUT.custodian.to_string()]);
        assert_eq!(args[2], "env");
        assert_eq!(args[3], format!("AEGIS_HOME={}", LAYOUT.home));
        assert!(
            !args
                .iter()
                .any(|a| a == "-E" || a.starts_with("--preserve-env"))
        );
    }

    #[test]
    fn the_mcp_command_carries_a_token_path_and_the_right_vault() {
        let bin = Path::new("/usr/local/bin/aegis");
        let tok = Path::new("/home/dev/.config/aegis/codex.token");
        let iso = strs(&mcp_command(bin, &Mode::Isolated, tok));
        assert_eq!(
            iso,
            [
                "/usr/local/bin/aegis",
                "mcp",
                "--connect",
                LAYOUT.socket,
                "--token-file",
                "/home/dev/.config/aegis/codex.token"
            ]
        );
        let local = |explicit| {
            strs(&mcp_command(
                bin,
                &Mode::Local {
                    home: "/data/aegis".into(),
                    explicit,
                },
                tok,
            ))
        };
        assert_eq!(local(false)[1], "mcp");
        assert_eq!(local(true)[1..4], ["--home", "/data/aegis", "mcp"]);
    }

    #[test]
    fn registration_is_user_scoped_in_claude_code() {
        let mcp = vec![OsString::from("aegis"), OsString::from("mcp")];
        let (remove, add) = registration("claude", &mcp);
        assert_eq!(strs(&remove), ["mcp", "remove", "aegis", "-s", "user"]);
        assert_eq!(
            strs(&add),
            [
                "mcp", "add", "--scope", "user", "aegis", "--", "aegis", "mcp"
            ]
        );
        let (remove, add) = registration("codex", &mcp);
        assert_eq!(strs(&remove), ["mcp", "remove", "aegis"]);
        assert_eq!(strs(&add), ["mcp", "add", "aegis", "--", "aegis", "mcp"]);
    }

    #[test]
    fn client_names_cannot_escape_the_token_directory() {
        for bad in ["", "../x", "a/b", "A", "a b", &"x".repeat(65)] {
            assert!(valid_name(bad).is_err(), "{bad}");
        }
        assert!(valid_name("claude-code").is_ok());
    }
}
