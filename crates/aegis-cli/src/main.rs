//! `aegis` — command-line interface (docs/cli.md).
//!
//! Conventions: `--json` prints machine-readable JSON on stdout; errors go to stderr (as
//! JSON with `--json`); exit codes are stable (see aegis_core::Code::exit_code). No command
//! prints a secret value.

mod agent_run;
mod cli;
mod human;
mod install;
mod owner_cmd;
mod selfcmd;
mod setup;

use aegis_core::Result;
use aegis_core::audit::{self, Actor};
use aegis_core::error::{Code, Error};
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use aegis_core::registry::model::{Access, PrincipalKind};
use aegis_core::secret::SecretValue;
use aegis_core::secret_type::SecretType;
use aegis_core::vault::{KeyBackend, Vault};
use clap::{CommandFactory, Parser};
use cli::*;
use serde::Serialize;
use serde_json::{Value, json};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub struct Ctx {
    pub json: bool,
    pub home: AegisHome,
    /// The home came from --home / AEGIS_HOME, not from the default location.
    pub explicit_home: bool,
}

impl Ctx {
    fn reg(&self) -> Result<Registry> {
        if let Err(e) = std::fs::read_dir(self.home.root())
            && e.kind() == std::io::ErrorKind::PermissionDenied
        {
            return Err(Error::denied(format!(
                "cannot access {} (permission denied)",
                self.home.root().display()
            ))
            .with_hint(setup::ISOLATED_HINT));
        }
        if !self.home.is_initialized() {
            if setup::isolated(self.explicit_home) {
                return Err(Error::new(
                    Code::NotInitialized,
                    "this machine's vault belongs to the custodian (separate-user mode); this command has no vault of its own to open",
                )
                .with_hint(setup::ISOLATED_HINT));
            }
            return Err(Error::new(Code::NotInitialized, "AEGIS is not initialized")
                .with_hint("run `aegis init`"));
        }
        Registry::open(&self.home)
    }
    fn vault(&self) -> Result<Vault> {
        Vault::unlock(&self.home)
    }
    fn emit<T: Serialize>(&self, v: &T, human: impl FnOnce(&T)) -> Result<()> {
        if self.json {
            let s = serde_json::to_string_pretty(v)?;
            println!("{s}");
        } else {
            human(v);
        }
        Ok(())
    }
}

fn main() {
    let args = Cli::parse();
    // Rust ignores SIGPIPE, so `aegis projects | head` would panic on a broken pipe.
    // Interactive commands get the default disposition and exit quietly like other Unix
    // tools. Long-running servers keep ignoring it: a client that disconnects must surface
    // as a write error, not kill the gateway or the MCP server.
    if !matches!(args.command, Command::Gateway(_) | Command::Mcp { .. }) {
        // SAFETY: called once at startup, before any thread is spawned.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    if std::env::var_os("AEGIS_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_env("AEGIS_LOG"))
            .with_writer(std::io::stderr)
            .try_init();
    }
    let json = args.json;
    let explicit_home = args.home.is_some();
    let code = match AegisHome::resolve(args.home.as_deref()) {
        Err(e) => report(json, &e),
        Ok(home) => {
            let ctx = Ctx {
                json,
                home,
                explicit_home,
            };
            match run(&ctx, args.command) {
                Ok(code) => code,
                Err(e) => report(json, &e),
            }
        }
    };
    std::process::exit(code);
}

fn report(json: bool, e: &Error) -> i32 {
    // never echo credential-looking input back (THREAT_MODEL T31)
    let mut e = e.clone();
    if !aegis_core::discovery::classify::detect_in_text(&e.message).is_empty() {
        e.message = "[message withheld: it contained a credential-like value]".into();
    }
    let e = &e;
    if json {
        eprintln!(
            "{}",
            json!({"error": {"code": format!("{:?}", e.code), "exit_code": e.code.exit_code(), "message": e.message, "hint": e.hint}})
        );
    } else {
        eprintln!("error: {}", e.message);
        if let Some(h) = &e.hint {
            eprintln!("hint: {h}");
        }
    }
    e.code.exit_code()
}

/// Commands that grant access or reveal key material must be run by a human. Same-user
/// processes are not a security boundary (THREAT_MODEL A1); this guard stops agents from
/// approving their own requests by accident or by instruction.
/// The manifest of an indexed project (`--project`), else `--manifest` or ./aegis.yaml.
fn project_manifest_or(
    reg: &Registry,
    project: Option<&str>,
    manifest: Option<&Path>,
) -> Result<PathBuf> {
    match project {
        Some(p) => {
            let id = aegis_core::ops::find_project(reg, p)?;
            aegis_core::ops::project_manifest(reg, id)
        }
        None => manifest_path(manifest),
    }
}

fn human_guard(what: &str) -> Result<()> {
    aegis_core::admin::require_human(what)
}

const VIA: aegis_core::admin::Via = aegis_core::admin::Via::Cli;

/// Print scan progress on stderr until the scan finishes: one status line on a terminal,
/// JSON lines with `--json`. Counts only, never paths or values.
fn progress_reporter(
    p: std::sync::Arc<aegis_core::discovery::ScanProgress>,
    json_lines: bool,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let tty = std::io::stderr().is_terminal();
        loop {
            let v = p.view();
            if json_lines {
                eprintln!("{}", json!({ "progress": v }));
            } else if tty {
                eprint!(
                    "\r{:<9} root {}/{}  files {}/{}   ",
                    v.phase, v.roots_done, v.roots_total, v.files_done, v.files_total
                );
            }
            if v.phase == "done" {
                if tty && !json_lines {
                    eprintln!();
                }
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    })
}

pub(crate) fn confirm(prompt: &str, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(Error::invalid(format!(
            "{prompt}: confirmation required; re-run with --yes"
        )));
    }
    eprint!("{prompt} [y/N] ");
    std::io::stderr().flush().ok();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    if matches!(s.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err(Error::invalid("aborted"))
    }
}

static INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn on_interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Install a SIGINT/SIGTERM handler once and report whether one arrived, so a command can
/// clean up (clear the clipboard) instead of dying.
pub(crate) fn interrupted() -> bool {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: the handler only stores to an atomic.
        unsafe {
            let h = on_interrupt as *const () as libc::sighandler_t;
            libc::signal(libc::SIGINT, h);
            libc::signal(libc::SIGTERM, h);
        }
    });
    INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Read a value from a file the owner named, byte for byte, without following symlinks.
fn read_value_file(p: &Path, max: usize) -> Result<SecretValue> {
    let f = aegis_core::paths::open_nofollow(p)
        .map_err(|e| aegis_core::error::io_ctx(e, "cannot open", p))?;
    let mut buf = Zeroizing::new(Vec::new());
    f.take(max as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(Error::invalid(format!(
            "{} is larger than {} KiB",
            p.display(),
            max / 1024
        )));
    }
    Ok(SecretValue::new(buf.to_vec()))
}

fn read_secret_input(prompt: &str, max: usize, trim_newline: bool) -> Result<SecretValue> {
    if std::io::stdin().is_terminal() {
        let v = rpassword::prompt_password(prompt).map_err(|e| {
            Error::new(Code::Io, format!("cannot read from terminal: {}", e.kind()))
        })?;
        let v = Zeroizing::new(v);
        if v.is_empty() {
            return Err(Error::invalid("empty value"));
        }
        return Ok(SecretValue::from_str_value(&v));
    }
    let mut buf = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(max as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(Error::invalid(format!(
            "value larger than {} KiB",
            max / 1024
        )));
    }
    if trim_newline && buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    if buf.is_empty() {
        return Err(Error::invalid("empty value on stdin"));
    }
    Ok(SecretValue::new(buf.to_vec()))
}

fn read_passphrase(
    file: Option<&Path>,
    prompt: &str,
    confirm_twice: bool,
) -> Result<Zeroizing<String>> {
    if let Some(f) = file {
        let s = Zeroizing::new(
            std::fs::read_to_string(f)
                .map_err(|e| aegis_core::error::io_ctx(e, "cannot read", f))?,
        );
        return Ok(Zeroizing::new(s.trim_end_matches(['\n', '\r']).to_string()));
    }
    if !std::io::stdin().is_terminal() {
        return Err(Error::invalid(
            "a passphrase is required: use --passphrase-file or run in a terminal",
        ));
    }
    let a = Zeroizing::new(
        rpassword::prompt_password(prompt)
            .map_err(|e| Error::new(Code::Io, format!("cannot read passphrase: {}", e.kind())))?,
    );
    if confirm_twice {
        let b = Zeroizing::new(
            rpassword::prompt_password("Repeat passphrase: ").map_err(|e| {
                Error::new(Code::Io, format!("cannot read passphrase: {}", e.kind()))
            })?,
        );
        if *a != *b {
            return Err(Error::invalid("passphrases do not match"));
        }
    }
    Ok(a)
}

fn kv_pairs(items: &[String], what: &str) -> Result<std::collections::BTreeMap<String, String>> {
    items
        .iter()
        .map(|s| {
            s.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .ok_or_else(|| Error::invalid(format!("{what} must be KEY=VALUE: {s}")))
        })
        .collect()
}

fn manifest_path(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let cwd = std::env::current_dir()?;
    aegis_core::manifest::find_manifest(&cwd).ok_or_else(|| {
        Error::not_found("no aegis.yaml found in this directory or its parents")
            .with_hint("create one with `aegis bind` or see docs/manifest-spec.md")
    })
}

fn run(ctx: &Ctx, cmd: Command) -> Result<i32> {
    match cmd {
        Command::Init {
            backend,
            force_file,
        } => cmd_init(ctx, backend, force_file),
        Command::Roots(c) => cmd_roots(ctx, c),
        Command::Scan {
            gitleaks,
            root,
            progress,
        } => {
            let mut reg = ctx.reg()?;
            let counters = std::sync::Arc::new(aegis_core::discovery::ScanProgress::default());
            let reporter = progress.then(|| progress_reporter(counters.clone(), ctx.json));
            let out =
                aegis_core::admin::scan(&ctx.home, &mut reg, gitleaks, root, Some(&counters), VIA);
            counters.finish();
            if let Some(h) = reporter {
                let _ = h.join();
            }
            ctx.emit(&out?, human::scan)?;
            Ok(0)
        }
        Command::Status => {
            let reg = ctx.reg()?;
            let o = aegis_core::ops::overview(&reg)?;
            ctx.emit(&o, human::pretty)?;
            Ok(0)
        }
        Command::Search {
            query,
            kind,
            project,
            env,
            provider,
            classification,
            limit,
        } => {
            let reg = ctx.reg()?;
            let q = aegis_core::registry::search::SearchQuery {
                text: query.join(" "),
                kind,
                project,
                environment: env,
                provider,
                classification,
                limit: Some(limit),
                ..Default::default()
            };
            let hits = reg.search(&q)?;
            ctx.emit(&hits, human::search)?;
            Ok(0)
        }
        Command::Projects { project, env } => {
            let reg = ctx.reg()?;
            match project {
                None => {
                    let p = aegis_core::ops::projects(&reg)?;
                    ctx.emit(&p, human::projects)?;
                }
                Some(sel) => {
                    let id = aegis_core::ops::find_project(&reg, &sel)?;
                    let d = aegis_core::ops::project_detail(&reg, id, env.as_deref())?;
                    ctx.emit(&d, human::project_detail)?;
                }
            }
            Ok(0)
        }
        Command::Project(c) => agent_run::cmd_project(ctx, c),
        Command::Describe { target, project } => {
            let reg = ctx.reg()?;
            if target.starts_with("aegis://") || target.contains("://") {
                let r = if target.starts_with("aegis://") {
                    aegis_core::manifest::normalize_ref(&target)?
                } else {
                    target
                };
                let d = aegis_core::secrets::describe(&reg, &r)?;
                ctx.emit(&d, human::pretty)?;
            } else {
                let d = aegis_core::ops::describe_variable(&reg, &target, project.as_deref())?;
                ctx.emit(&d, human::pretty)?;
            }
            Ok(0)
        }
        Command::Graph(c) => cmd_graph(ctx, c),
        Command::Findings {
            severity,
            limit,
            triage,
            status,
        } => {
            let reg = ctx.reg()?;
            if let Some(id) = triage {
                let status = status.ok_or_else(|| {
                    Error::invalid("--triage needs --status open|accepted|false_positive")
                })?;
                let f = aegis_core::admin::triage_finding(&reg, id, &status, VIA)?;
                ctx.emit(&f, |f| println!("finding {} is now {}", f.id, f.status))?;
                return Ok(0);
            }
            let f = aegis_core::ops::findings(&reg, severity.as_deref(), limit)?;
            ctx.emit(&f, human::findings)?;
            Ok(0)
        }
        Command::Security => {
            let reg = ctx.reg()?;
            let r = aegis_core::ops::security_report(&reg)?;
            ctx.emit(&r, human::pretty)?;
            Ok(0)
        }
        Command::Secret(c) => cmd_secret(ctx, c),
        Command::Import(c) => cmd_import(ctx, c),
        Command::Bind {
            key,
            reference,
            access,
            env,
            service,
            dir,
            project,
        } => {
            let access = Access::parse(&access)
                .ok_or_else(|| Error::invalid("access must be runtime, value or brokered"))?;
            // The manifest is a file of the project, not of the vault: without a vault of
            // this user's own (separate-user mode, CI) only the reference goes unchecked.
            if project.is_none() && !ctx.home.is_initialized() {
                let dir = match dir {
                    Some(d) => d,
                    None => std::env::current_dir()?,
                };
                let name = aegis_core::bootstrap::project_name(&dir);
                let out = aegis_core::ops::bind(
                    &dir,
                    &name,
                    &key,
                    &reference,
                    access,
                    env.as_deref(),
                    service.as_deref(),
                )?;
                ctx.emit(&out, human::pretty)?;
                eprintln!(
                    "note: whether {} exists was not checked; `aegis owner fill` asks for the values that are missing",
                    out.reference
                );
                return Ok(0);
            }
            let reg = ctx.reg()?;
            let dir = match (dir, project) {
                (_, Some(p)) => {
                    let id = aegis_core::ops::find_project(&reg, &p)?;
                    aegis_core::ops::project_dir(&reg, id, None)?
                }
                (Some(d), None) => d,
                (None, None) => std::env::current_dir()?,
            };
            let out = aegis_core::admin::bind(
                &reg,
                &dir,
                &key,
                &reference,
                access,
                env.as_deref(),
                service.as_deref(),
                VIA,
            )?;
            ctx.emit(&out, human::pretty)?;
            Ok(0)
        }
        Command::Validate {
            env,
            manifest,
            project,
        } => {
            let reg = ctx.reg()?;
            let path = project_manifest_or(&reg, project.as_deref(), manifest.as_deref())?;
            let v = aegis_core::ops::validate(&reg, &path, env.as_deref())?;
            let ok = v.ok;
            ctx.emit(&v, human::validation)?;
            Ok(if ok { 0 } else { 1 })
        }
        Command::Example { manifest, output } => {
            let path = manifest_path(manifest.as_deref())?;
            let m = aegis_core::manifest::load(&path)?;
            let text = aegis_core::manifest::generate_example(&m);
            match output {
                Some(o) => {
                    if o.exists() {
                        return Err(Error::conflict(format!("{} already exists", o.display())));
                    }
                    std::fs::write(&o, text)?;
                    if !ctx.json {
                        eprintln!("wrote {}", o.display());
                    } else {
                        println!("{}", json!({"written": o}));
                    }
                }
                None => print!("{text}"),
            }
            Ok(0)
        }
        Command::Run {
            env,
            profile,
            project,
            manifest,
            dry_run,
            connect,
            token_file,
            argv,
        } => cmd_run(
            ctx, env, profile, project, manifest, dry_run, connect, token_file, argv,
        ),
        Command::Providers(c) => cmd_providers(ctx, c),
        Command::Env(c) => cmd_env(ctx, c),
        Command::Identity(c) => cmd_identity(ctx, c),
        Command::Dest(c) => cmd_dest(ctx, c),
        Command::Sync(c) => cmd_sync(ctx, c),
        Command::Doctor {
            connect: Some(socket),
        } => {
            let checks = doctor_connect(&socket);
            let fail = checks.iter().any(|c| c.status == "fail");
            ctx.emit(&checks, human::doctor)?;
            Ok(if fail { 1 } else { 0 })
        }
        Command::Doctor { connect: None } => {
            let mut checks = install::checks();
            // In separate-user mode this user has no vault to examine: look at the
            // custodian's from outside, as an agent does.
            match agent_run::default_gateway(ctx) {
                Some(socket) => checks.extend(doctor_connect(&socket)),
                None => checks.extend(aegis_core::ops::doctor(&ctx.home)),
            }
            let fail = checks.iter().any(|c| c.status == "fail");
            ctx.emit(&checks, human::doctor)?;
            Ok(if fail { 1 } else { 0 })
        }
        Command::Key(c) => cmd_key(ctx, c),
        Command::Backup {
            out: None,
            verify: Some(file),
            ..
        } => {
            let reg = ctx.reg()?;
            let v = ctx.vault()?;
            let c = aegis_core::admin::verify_backup(&reg, &v, &file, VIA)?;
            let ok = c.readable_vault_files == c.vault_files;
            ctx.emit(&c, |c| {
                println!(
                    "{}: {} backup of {} ({} secrets, {} versions); {}/{} vault files decrypt with this vault",
                    file.display(),
                    c.manifest.format,
                    c.manifest.created_at,
                    c.manifest.secrets,
                    c.manifest.secret_versions,
                    c.readable_vault_files,
                    c.vault_files
                )
            })?;
            Ok(if ok { 0 } else { Code::Crypto.exit_code() })
        }
        Command::Backup {
            out: Some(out),
            verify: None,
            recipient,
        } => {
            let reg = ctx.reg()?;
            let v = ctx.vault()?;
            let m = aegis_core::admin::backup(&ctx.home, &reg, &v, &out, &recipient, VIA)?;
            ctx.emit(&m, |m| {
                println!(
                    "backup written to {} ({} secrets, {} versions, {} recipients)",
                    out.display(),
                    m.secrets,
                    m.secret_versions,
                    m.recipients.len()
                );
                println!("the identity is NOT included: keep `aegis key export` output separately");
            })?;
            Ok(0)
        }
        Command::Backup { .. } => Err(Error::invalid(
            "give exactly one of --out <file> (create) or --verify <file> (check)",
        )),
        Command::Restore {
            from,
            identity_export,
            identity_file,
            passphrase_file,
            backend,
        } => {
            human_guard("aegis restore")?;
            let identity = match (identity_export, identity_file) {
                (Some(exp), None) => {
                    let pass =
                        read_passphrase(passphrase_file.as_deref(), "Export passphrase: ", false)?;
                    let data = std::fs::read(&exp)
                        .map_err(|e| aegis_core::error::io_ctx(e, "cannot read", &exp))?;
                    let plain = aegis_core::vault::decrypt_with_passphrase(&pass, &data)?;
                    Zeroizing::new(
                        String::from_utf8(plain.to_vec()).map_err(|_| {
                            Error::new(Code::Crypto, "export is not a valid identity")
                        })?,
                    )
                }
                (None, Some(f)) => Zeroizing::new(
                    std::fs::read_to_string(&f)
                        .map_err(|e| aegis_core::error::io_ctx(e, "cannot read", &f))?,
                ),
                _ => {
                    return Err(Error::invalid(
                        "give exactly one of --identity-export or --identity-file",
                    ));
                }
            };
            let backend = KeyBackend::parse(&backend)
                .ok_or_else(|| Error::invalid("backend must be file or keychain"))?;
            let r = aegis_core::backup::restore(&ctx.home, &from, identity.trim(), backend)?;
            ctx.emit(&r, |r| {
                println!(
                    "restored {} files into {}; {} secrets / {} versions verified with a new vault identity",
                    r.restored_files, r.home, r.verified_secrets, r.verified_versions
                );
                println!(
                    "permissions were not restored: {} sessions revoked, {} access requests expired, {} run profiles and {} devices to re-approve",
                    r.revoked_sessions, r.expired_requests, r.revoked_profiles, r.suspended_devices
                );
                if let Some(p) = &r.policy_sha256 {
                    println!("the restored policy is {}…; review it before issuing sessions (`aegis policy show`)", &p[..12]);
                }
                println!("export the new identity now: `aegis key export`");
            })?;
            Ok(0)
        }
        Command::Device(c) => cmd_device(ctx, c),
        Command::Session(c) => cmd_session(ctx, c),
        Command::Access(c) => cmd_access(ctx, c),
        Command::Profile(c) => cmd_profile(ctx, c),
        Command::Policy(c) => cmd_policy(ctx, c),
        Command::Service(c) => cmd_service(ctx, c),
        Command::Gateway(c) => cmd_gateway(ctx, c),
        Command::Mcp {
            token_file,
            connect,
        } => {
            // A token file others can read is refused now; a missing one may appear later
            // (`aegis client renew`), and until then every call says what to do.
            match token_file.as_deref().filter(|f| f.exists()) {
                Some(f) => {
                    aegis_core::session::read_token_file(f)?;
                }
                None => {
                    if let Some(f) = &token_file {
                        eprintln!("aegis mcp: {} does not exist yet", f.display());
                    }
                }
            }
            let token = match token_file {
                Some(_) => None,
                None => std::env::var(aegis_core::session::TOKEN_ENV)
                    .ok()
                    .map(Zeroizing::new),
            };
            if token.is_none() && token_file.is_none() {
                eprintln!(
                    "aegis mcp: no session token (--token-file or AEGIS_SESSION_TOKEN); every tool call will be denied"
                );
            }
            let mut server = match connect.or_else(|| agent_run::default_gateway(ctx)) {
                Some(socket) => aegis_mcp::Server::connect(socket, token),
                None => aegis_mcp::Server::new(ctx.home.clone(), token),
            };
            if let Some(f) = token_file {
                server = server.with_token_file(f);
            }
            server.run_stdio()?;
            Ok(0)
        }
        Command::Audit(c) => cmd_audit(ctx, c),
        Command::Isolation(c) => setup::cmd_isolation(c),
        Command::Admin { args } => setup::cmd_admin(ctx.json, args),
        Command::Client(c) => setup::cmd_client(ctx.json, ctx.home.root(), ctx.explicit_home, c),
        Command::Owner(c) => owner_cmd::cmd_owner(ctx, c),
        Command::Version => {
            let v = json!({"name": "aegis", "version": aegis_core::VERSION, "registry_schema": aegis_core::registry::SCHEMA_VERSION, "mcp_protocols": aegis_mcp::supported_versions()});
            ctx.emit(&v, |_| println!("aegis {}", aegis_core::VERSION))?;
            Ok(0)
        }
        Command::SelfCmd(SelfCmd::Check { refresh }) => selfcmd::cmd_check(ctx.json, refresh),
        Command::SelfCmd(SelfCmd::Update {
            version,
            dry_run,
            yes,
        }) => selfcmd::cmd_update(ctx.json, &ctx.home, version, dry_run, yes),
        Command::SelfCmd(SelfCmd::Rollback { dry_run, yes }) => {
            selfcmd::cmd_rollback(ctx.json, &ctx.home, dry_run, yes)
        }
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "aegis", &mut std::io::stdout());
            Ok(0)
        }
    }
}

fn cmd_init(ctx: &Ctx, backend: Option<String>, force_file: bool) -> Result<i32> {
    if ctx.home.is_initialized() {
        return Err(Error::conflict(format!(
            "AEGIS is already initialized at {}",
            ctx.home.root().display()
        )));
    }
    if setup::isolated(ctx.explicit_home) {
        return Err(Error::conflict(
            "this machine already has a vault, held by the custodian (separate-user mode); a second one here would hide it from your commands",
        )
        .with_hint("name a directory if you do want another vault: aegis --home <dir> init"));
    }
    let backend = match backend.as_deref() {
        Some(b) => Some(
            KeyBackend::parse(b)
                .ok_or_else(|| Error::invalid("backend must be file or keychain"))?,
        ),
        None => None,
    };
    let out = aegis_core::admin::init(&ctx.home, backend, force_file, VIA)?;
    let backend = KeyBackend::parse(out.backend).unwrap_or(KeyBackend::File);
    ctx.emit(&out, |_| {
        println!("initialized AEGIS at {}", ctx.home.root().display());
        println!("identity backend: {}", backend.as_str());
        if backend == KeyBackend::File {
            println!("note: file identity is readable by any process of your user (see THREAT_MODEL A1); prefer --backend keychain");
        }
        println!("next: `aegis roots add <dir>` then `aegis scan`; back up your identity with `aegis key export`");
    })?;
    Ok(0)
}

fn cmd_roots(ctx: &Ctx, c: RootsCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        RootsCmd::Add {
            path,
            exclude,
            force,
        } => {
            let r = aegis_core::admin::add_root(&reg, &path, &exclude, force, VIA)?;
            ctx.emit(&r, |r| println!("added root {}", r.path))?;
        }
        RootsCmd::List => {
            let r = aegis_core::discovery::list_roots(&reg)?;
            ctx.emit(&r, |rs| {
                for r in rs {
                    println!(
                        "{}\tlast scan: {}",
                        r.path,
                        r.last_scan.as_deref().unwrap_or("never")
                    );
                }
            })?;
        }
        RootsCmd::Remove { path } => {
            aegis_core::admin::remove_root(&reg, &path, VIA)?;
            ctx.emit(&json!({"removed": path}), |_| {
                println!(
                    "removed root {} (indexed data is purged on next scan)",
                    path.display()
                )
            })?;
        }
    }
    Ok(0)
}

fn cmd_graph(ctx: &Ctx, c: GraphCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        GraphCmd::Impact { reference } => {
            let r = aegis_core::manifest::normalize_ref(&reference)?;
            let i = aegis_core::graph::impact(&reg, &r)?;
            ctx.emit(&i, human::impact)?;
        }
        GraphCmd::Export { focus, limit } => {
            let g = aegis_core::graph::export(&reg, focus.as_deref(), limit)?;
            ctx.emit(&g, |g| {
                println!("{}", serde_json::to_string_pretty(g).unwrap_or_default())
            })?;
        }
        GraphCmd::Duplicates => {
            let d = aegis_core::graph::duplicates(&reg)?;
            ctx.emit(&d, human::pretty)?;
        }
        GraphCmd::Conflicts => {
            let d = aegis_core::graph::conflicts(&reg)?;
            ctx.emit(&d, human::pretty)?;
        }
        GraphCmd::Collisions => {
            let d = aegis_core::graph::name_collisions(&reg)?;
            ctx.emit(&d, human::pretty)?;
        }
    }
    Ok(0)
}

fn cmd_secret(ctx: &Ctx, c: SecretCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        SecretCmd::Put {
            reference,
            description,
            secret_type,
            from_file,
        } => {
            human_guard("aegis secret put")?;
            let r = aegis_core::manifest::normalize_ref(&reference)?;
            let ty = match secret_type.as_deref() {
                Some(t) => Some(SecretType::parse(t).ok_or_else(|| {
                    Error::invalid(format!("unknown type '{t}'"))
                        .with_hint("types: generic, api_key, token, password, connection_string, service_account_json, certificate, private_key, file")
                })?),
                None => None,
            };
            let effective = match ty {
                Some(t) => t,
                None => aegis_core::secrets::type_of(&reg, &r)?.unwrap_or_default(),
            };
            let v = ctx.vault()?;
            let (value, source) = match &from_file {
                Some(p) => (read_value_file(p, effective.max_len())?, "file"),
                None => (
                    read_secret_input(
                        &format!("Value for {r}: "),
                        effective.max_len(),
                        !effective.is_file_like(),
                    )?,
                    "manual",
                ),
            };
            let (view, version) =
                aegis_core::secrets::put_typed(&reg, &v, &r, &value, ty, source, None)?;
            drop(value);
            if let Some(d) = description {
                aegis_core::secrets::update_metadata(&reg, &r, Some(&d), None, None, None)?;
            }
            reg.rebuild_search_index()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "secret.write",
                Some(&r),
                "ok",
                json!({"version": version, "type": view.secret_type, "source": source}),
            );
            ctx.emit(&json!({"ref": view.reference, "version": version}), |_| {
                println!("stored {} (version {version})", view.reference)
            })?;
        }
        SecretCmd::History { reference } => {
            let d = aegis_core::secrets::describe(&reg, &reference)?;
            ctx.emit(
                &json!({"ref": d.secret.reference, "type": d.secret.secret_type, "current_version": d.secret.current_version, "versions": d.versions}),
                |_| {
                    println!("{} ({})", d.secret.reference, d.secret.secret_type);
                    for v in &d.versions {
                        let cur = if Some(v.version) == d.secret.current_version { "*" } else { " " };
                        println!(
                            "{cur} v{:<4} {}  group {}  {}",
                            v.version,
                            v.created_at,
                            v.value_group.as_deref().unwrap_or("-"),
                            v.source.as_deref().unwrap_or("-")
                        );
                    }
                },
            )?;
        }
        SecretCmd::Rollback { reference, to, yes } => {
            human_guard("aegis secret rollback")?;
            let r = aegis_core::manifest::normalize_ref(&reference)?;
            confirm(
                &format!("Make version {to} of {r} current again (stored as a new version)?"),
                yes,
            )?;
            let v = ctx.vault()?;
            let (view, version) = aegis_core::secrets::rollback(&reg, &v, &r, to)?;
            reg.rebuild_search_index()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "secret.rollback",
                Some(&r),
                "ok",
                json!({"from_version": to, "version": version}),
            );
            ctx.emit(
                &json!({"ref": view.reference, "version": version, "restored": to}),
                |_| {
                    println!(
                        "{} is now version {version} (copy of version {to})",
                        view.reference
                    )
                },
            )?;
        }
        SecretCmd::Delete {
            reference,
            force,
            yes,
        } => {
            human_guard("aegis secret delete")?;
            let r = aegis_core::manifest::normalize_ref(&reference)?;
            let s = aegis_core::secrets::get(&reg, &r)?;
            let what = if s.provider == aegis_core::secrets::VAULT_PROVIDER {
                "Every stored version is destroyed. This cannot be undone (a backup can restore it)."
            } else {
                "Only the link is removed; the provider item is not touched."
            };
            confirm(&format!("Delete {r}? {what}"), yes)?;
            let vault = if s.provider == aegis_core::secrets::VAULT_PROVIDER {
                Some(ctx.vault()?)
            } else {
                None
            };
            let deps = aegis_core::secrets::delete(&reg, vault.as_ref(), &r, force)?;
            reg.rebuild_search_index()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "secret.delete",
                Some(&r),
                "ok",
                json!({"forced": force && !deps.is_empty(), "bindings": deps.bindings, "destinations": deps.destinations}),
            );
            ctx.emit(
                &json!({"ref": r, "deleted": true, "dependents": deps}),
                |_| println!("deleted {r}"),
            )?;
        }
        SecretCmd::Reveal {
            reference,
            at_version: version,
        } => {
            human_guard("aegis secret reveal")?;
            if !std::io::stdout().is_terminal() || ctx.json {
                return Err(Error::denied(
                    "`secret reveal` prints only to a terminal",
                )
                .with_hint("use `aegis secret copy` or `aegis run`; values are never written to pipes, files or --json"));
            }
            let r = aegis_core::manifest::normalize_ref(&reference)?;
            let v = ctx.vault()?;
            let value = aegis_core::secrets::read_vault_version(&reg, &v, &r, version)?;
            let text = value
                .expose_str()
                .filter(|s| !s.contains('\0'))
                .ok_or_else(|| {
                    Error::invalid("binary values are not printed")
                        .with_hint("inject it with `as: file` in aegis.yaml")
                })?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "secret.reveal",
                Some(&r),
                "ok",
                json!({"version": version}),
            );
            let mut out = std::io::stdout().lock();
            out.write_all(text.as_bytes())?;
            if !text.ends_with('\n') {
                out.write_all(b"\n")?;
            }
            out.flush()?;
        }
        SecretCmd::Copy {
            reference,
            at_version: version,
            clear_after,
        } => {
            human_guard("aegis secret copy")?;
            let r = aegis_core::manifest::normalize_ref(&reference)?;
            let v = ctx.vault()?;
            let value = aegis_core::secrets::read_vault_version(&reg, &v, &r, version)?;
            drop(v);
            let copied =
                aegis_core::clipboard::copy(&value, std::time::Duration::from_secs(clear_after))?;
            drop(value);
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "secret.copy",
                Some(&r),
                "ok",
                json!({"version": version, "clear_after_s": clear_after}),
            );
            eprintln!(
                "copied {r}; the clipboard is cleared in {clear_after}s (Ctrl-C clears it now)"
            );
            let outcome = copied.wait_and_clear(interrupted)?;
            ctx.emit(
                &json!({"ref": r, "clipboard": outcome}),
                |_| match outcome {
                    aegis_core::clipboard::Outcome::Cleared => println!("clipboard cleared"),
                    aegis_core::clipboard::Outcome::Replaced => {
                        println!("clipboard left alone: something else was copied since")
                    }
                },
            )?;
        }
        SecretCmd::List {
            namespace,
            env,
            provider,
            limit,
        } => {
            let l = aegis_core::secrets::list(
                &reg,
                &aegis_core::secrets::SecretFilter {
                    namespace,
                    environment: env,
                    provider,
                    limit: Some(limit),
                },
            )?;
            ctx.emit(&l, human::secrets)?;
        }
        SecretCmd::Link {
            reference,
            provider,
            id,
        } => {
            let view = aegis_core::admin::link(&reg, &reference, &provider, &id, VIA)?;
            ctx.emit(
                &json!({"ref": view.reference, "provider": provider, "external_id": id}),
                |_| println!("linked {} -> {provider}:{id}", view.reference),
            )?;
        }
        SecretCmd::Share { namespace, project } => {
            aegis_core::admin::share(&reg, &namespace, &project, VIA)?;
            ctx.emit(&json!({"namespace": namespace, "project": project}), |_| {
                println!("project {project} may now use refs of namespace {namespace}")
            })?;
        }
        SecretCmd::Unshare { namespace, project } => {
            human_guard("aegis secret unshare")?;
            aegis_core::admin::unshare(&reg, &namespace, &project, VIA)?;
            ctx.emit(
                &json!({"namespace": namespace, "project": project, "removed": true}),
                |_| println!("withdrew namespace {namespace} from project {project}"),
            )?;
        }
        SecretCmd::Shares => {
            ctx.emit(&aegis_core::grants::list(&reg)?, human::pretty)?;
        }
        SecretCmd::Meta {
            reference,
            description,
            tag,
            alias,
            classification,
        } => {
            human_guard("aegis secret meta")?;
            let r = aegis_core::manifest::normalize_ref(&reference)?;
            let cls = match classification {
                Some(c) => Some(
                    aegis_core::registry::model::Classification::parse(&c)
                        .ok_or_else(|| Error::invalid("unknown classification"))?,
                ),
                None => None,
            };
            let tags = if tag.is_empty() {
                None
            } else {
                Some(tag.as_slice())
            };
            let aliases = if alias.is_empty() {
                None
            } else {
                Some(alias.as_slice())
            };
            let s = aegis_core::secrets::update_metadata(
                &reg,
                &r,
                description.as_deref(),
                tags,
                aliases,
                cls,
            )?;
            reg.rebuild_search_index()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "secret.metadata",
                Some(&r),
                "ok",
                json!({}),
            );
            ctx.emit(&s, human::pretty)?;
        }
    }
    Ok(0)
}

fn cmd_import(ctx: &Ctx, c: ImportCmd) -> Result<i32> {
    match c {
        ImportCmd::Mcp {
            file,
            namespace,
            env,
            fields,
            dry_run,
            yes,
        } => {
            human_guard("aegis import mcp")?;
            let preview = aegis_core::importers::preview_mcp(&file, &namespace, &env)?;
            if dry_run {
                ctx.emit(&preview, |p| {
                    for f in p {
                        println!(
                            "{:<12} {}:{}  ->  {}{}",
                            f.holds,
                            f.server,
                            f.field,
                            f.reference,
                            f.detector
                                .as_deref()
                                .map(|d| format!("  ({d})"))
                                .unwrap_or_default()
                        );
                    }
                })?;
                return Ok(0);
            }
            let n = if fields.is_empty() {
                preview.iter().filter(|f| f.holds == "credential").count()
            } else {
                fields.len()
            };
            confirm(
                &format!(
                    "Import {n} value(s) from {} into the vault (the file stays as it is)?",
                    file.display()
                ),
                yes,
            )?;
            let reg = ctx.reg()?;
            let v = ctx.vault()?;
            let items =
                aegis_core::importers::import_mcp(&reg, &v, &file, &namespace, &env, &fields)?;
            reg.rebuild_search_index()?;
            ctx.emit(&json!({"items": items}), |_| {
                for i in &items {
                    println!("{}  ->  {} (version {})", i.key, i.reference, i.version);
                }
                println!("the configuration still holds the values: replace them, e.g. by running the server through `aegis run`");
            })?;
            Ok(0)
        }
        ImportCmd::File {
            file,
            reference,
            secret_type,
            yes,
        } => {
            human_guard("aegis import file")?;
            let ty = secret_type
                .as_deref()
                .map(|t| {
                    aegis_core::secret_type::SecretType::parse(t)
                        .ok_or_else(|| Error::invalid(format!("unknown type '{t}'")))
                })
                .transpose()?;
            confirm(
                &format!(
                    "Store {} as a new version of {reference} (the file stays as it is)?",
                    file.display()
                ),
                yes,
            )?;
            let reg = ctx.reg()?;
            let v = ctx.vault()?;
            let item = aegis_core::importers::import_file(&reg, &v, &file, &reference, ty)?;
            reg.rebuild_search_index()?;
            let ty = aegis_core::secrets::get(&reg, &item.reference)?.secret_type;
            ctx.emit(&json!({"ref": item.reference, "version": item.version, "type": ty, "source_file": item.source_file}), |_| {
                println!("{} is now {} (version {}, type {ty})", item.source_file, item.reference, item.version);
            })?;
            Ok(0)
        }
        ImportCmd::Dotenv {
            file,
            map,
            namespace,
            env,
            keys,
            dry_run,
            yes,
        } => {
            if !dry_run {
                human_guard("aegis import")?;
            }
            let reg = ctx.reg()?;
            let v = ctx.vault()?;
            if namespace.is_some() && env.is_none() {
                return Err(Error::invalid("--namespace requires --env"));
            }
            let mapping = aegis_core::admin::import_mapping(
                &file,
                kv_pairs(&map, "--map")?.into_iter().collect(),
                namespace.as_deref(),
                env.as_deref(),
                &keys,
            )?;
            if !dry_run {
                confirm(
                    &format!(
                        "import {} keys from {} into the vault (the file is not modified)",
                        mapping.len(),
                        file.display()
                    ),
                    yes,
                )?;
            }
            let items = aegis_core::admin::import_dotenv(&reg, &v, &file, &mapping, dry_run, VIA)?;
            ctx.emit(&json!({"dry_run": dry_run, "items": items}), |_| {
                for i in &items {
                    println!("{}{} -> {} (v{}, {} occurrences linked)", if dry_run { "[dry-run] " } else { "" }, i.key, i.reference, i.version, i.linked_occurrences);
                }
                if !dry_run {
                    println!("the original file was not modified; remove it yourself once your projects use `aegis run`");
                }
            })?;
            Ok(0)
        }
    }
}

/// Value of a runtime ref: the vault, a provider read, or an OpenBao lease of this run.
/// A dry run never obtains a lease (it would create a credential upstream).
fn fetch_value(
    reg: &Registry,
    vault: &mut Option<Vault>,
    home: &AegisHome,
    leases: &mut aegis_core::providers::leases::LeaseRun,
    dry_run: bool,
    r: &str,
) -> Result<SecretValue> {
    match aegis_core::secrets::remote_target(reg, r)? {
        None => {
            if vault.is_none() {
                *vault = Some(Vault::unlock(home)?);
            }
            aegis_core::secrets::read_vault_value(reg, vault.as_ref().unwrap(), r)
        }
        Some((provider, ext)) => {
            let cfg = aegis_core::providers::get(reg, &provider)?;
            if aegis_core::providers::leases::is_lease(&ext) {
                if dry_run {
                    return Ok(SecretValue::from_str_value(
                        "(dynamic credential, not issued in a dry run)",
                    ));
                }
                return leases.fetch(reg, &provider, &cfg, &ext);
            }
            aegis_core::providers::block_on(aegis_core::providers::read(&cfg, &ext))?
        }
    }
}

fn is_agent_context() -> bool {
    !aegis_core::runtime::agent_markers_present().is_empty()
        || std::env::var_os(aegis_core::session::TOKEN_ENV).is_some()
}

#[allow(clippy::too_many_arguments)]
fn cmd_run(
    ctx: &Ctx,
    env: Option<String>,
    profile: Option<String>,
    project: Option<String>,
    manifest: Option<PathBuf>,
    dry_run: bool,
    connect: Option<PathBuf>,
    token_file: Option<PathBuf>,
    argv: Vec<String>,
) -> Result<i32> {
    if is_agent_context() || connect.is_some() || token_file.is_some() {
        let connect = connect.or_else(|| agent_run::default_gateway(ctx));
        return match profile {
            Some(p) => cmd_run_agent(
                ctx,
                env,
                p,
                project,
                manifest,
                dry_run,
                connect,
                token_file.as_deref(),
                argv,
            ),
            None => agent_run::run_project(
                ctx,
                env.as_deref(),
                project.as_deref(),
                manifest.as_deref(),
                dry_run,
                connect.as_deref(),
                token_file.as_deref(),
                &argv,
            ),
        };
    }
    let reg = ctx.reg()?;
    let path = manifest_path(manifest.as_deref())?;
    let mut resolved = aegis_core::manifest::resolve(&path, env.as_deref())?;
    let prof = match &profile {
        Some(p) => Some(
            aegis_core::manifest::load(&path)?
                .profiles
                .get(p)
                .cloned()
                .ok_or_else(|| {
                    Error::not_found(format!(
                        "profile '{p}' is not defined in {}",
                        path.display()
                    ))
                })?,
        ),
        None => None,
    };
    if let (None, Some(pe)) = (
        env.as_ref(),
        prof.as_ref().and_then(|p| p.environment.clone()),
    ) {
        resolved = aegis_core::manifest::resolve(&path, Some(&pe))?;
    }
    let argv = match (
        argv.is_empty(),
        prof.as_ref().and_then(|p| p.command.clone()),
    ) {
        (true, Some(c)) => c,
        (true, None) if dry_run => vec![],
        (true, None) => {
            return Err(Error::invalid(
                "no command given: aegis run [--env E] -- <command> [args…]",
            ));
        }
        (false, _) => argv,
    };
    if let Some(err) = resolved.errors().next() {
        return Err(Error::invalid(format!(
            "manifest has errors: {} ({})",
            err.message, err.code
        ))
        .with_hint("run `aegis validate`"));
    }
    // Refs outside the project's namespace need a human share (ADR 0016).
    let runtime_refs: Vec<&str> = resolved
        .entries
        .iter()
        .filter(|e| {
            prof.as_ref()
                .and_then(|p| p.keys.as_ref())
                .is_none_or(|k| k.contains(&e.key))
        })
        .filter_map(|e| match &e.resolution {
            aegis_core::manifest::Resolution::Ref {
                reference,
                access: aegis_core::registry::model::Access::Runtime,
                ..
            } => Some(reference.as_str()),
            _ => None,
        })
        .collect();
    if let Err(e) = check_or_offer_shares(&reg, &resolved.project, &runtime_refs) {
        let _ = audit::record(
            &reg,
            &Actor::human(),
            "runtime.inject",
            Some(&resolved.project),
            "denied",
            json!({"environment": resolved.environment, "reason": e.message}),
        );
        return Err(e);
    }
    let mut vault = None;
    let mut leases = aegis_core::providers::leases::LeaseRun::new(Actor::human());
    let plan = match aegis_core::runtime::plan(&resolved, prof.as_ref(), |r| {
        fetch_value(&reg, &mut vault, &ctx.home, &mut leases, dry_run, r)
    }) {
        Ok(p) => p,
        Err(e) => {
            leases.revoke_all(&reg);
            return Err(e);
        }
    };
    let details = json!({"environment": plan.environment, "injected": plan.injected, "skipped_brokered": plan.skipped_brokered, "command": argv.first(), "dry_run": dry_run});
    let _ = audit::record(
        &reg,
        &Actor::human(),
        "runtime.inject",
        Some(&plan.project),
        "ok",
        details,
    );
    finish_run(ctx, reg, vault, leases, plan, &argv, dry_run)
}

/// ADR 0016: refs outside the project's namespace need a human share. At a terminal the
/// human is asked once per namespace; elsewhere the run is refused with the command to run.
fn check_or_offer_shares(reg: &Registry, project: &str, refs: &[&str]) -> Result<()> {
    let Err(e) = aegis_core::grants::check_refs(reg, project, refs.iter().copied()) else {
        return Ok(());
    };
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(e);
    }
    let mut foreign: Vec<String> = vec![];
    for r in refs {
        let ns = aegis_core::manifest::parse_ref(r)?.namespace;
        if ns != project
            && !aegis_core::grants::is_shared(reg, &ns, project)?
            && !foreign.contains(&ns)
        {
            foreign.push(ns);
        }
    }
    eprintln!(
        "aegis: project '{project}' wants secrets of namespace(s): {}",
        foreign.join(", ")
    );
    eprint!("Allow this project to use them from now on? [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim(), "y" | "Y" | "yes") {
        return Err(e);
    }
    for ns in &foreign {
        aegis_core::grants::share(reg, ns, project, &Actor::human().name)?;
        let _ = audit::record(
            reg,
            &Actor::human(),
            "secret.share",
            Some(ns),
            "ok",
            json!({"project": project, "via": "run prompt"}),
        );
    }
    Ok(())
}

fn finish_run(
    ctx: &Ctx,
    reg: Registry,
    vault: Option<Vault>,
    leases: aegis_core::providers::leases::LeaseRun,
    plan: aegis_core::runtime::RunPlan,
    argv: &[String],
    dry_run: bool,
) -> Result<i32> {
    if dry_run {
        ctx.emit(&plan, human::run_plan)?;
        return Ok(0);
    }
    drop(vault);
    if !leases.is_empty() || plan.needs_cleanup() {
        // Dynamic credentials: stay alive until the command exits, then revoke them.
        let code = aegis_core::runtime::supervise(plan, argv);
        let n = leases.count();
        let failed = leases.revoke_all(&reg);
        if failed > 0 {
            eprintln!(
                "aegis: {failed} of {n} lease(s) could not be revoked; run `aegis providers leases --revoke`"
            );
        }
        return code;
    }
    drop(reg);
    match aegis_core::runtime::exec(plan, argv)? {}
}

/// `aegis run` from an agent session (ADR 0012): the approved snapshot is the only authority.
/// The manifest in the working tree is read only to fill in defaults (project name,
/// profile environment); it never adds or changes what is injected.
#[allow(clippy::too_many_arguments)]
fn cmd_run_agent(
    ctx: &Ctx,
    env: Option<String>,
    profile: String,
    project: Option<String>,
    manifest: Option<PathBuf>,
    dry_run: bool,
    connect: Option<PathBuf>,
    token_file: Option<&Path>,
    argv: Vec<String>,
) -> Result<i32> {
    let local = manifest_path(manifest.as_deref())
        .ok()
        .and_then(|p| aegis_core::manifest::load(&p).ok());
    let project = project
        .or_else(|| local.as_ref().map(|m| m.project.clone()))
        .ok_or_else(|| Error::invalid("give --project (no aegis.yaml found here)"))?;
    let env = env
        .or_else(|| {
            local
                .as_ref()
                .and_then(|m| m.profiles.get(&profile))
                .and_then(|p| p.environment.clone())
        })
        .ok_or_else(|| Error::invalid("give --env"))?;
    let token = agent_run::token(token_file)?;
    if let Some(socket) = connect {
        return cmd_run_agent_remote(&socket, &token, &project, &profile, &env, dry_run, &argv);
    }
    let reg = ctx.reg().map_err(|e| {
        if e.code == Code::NotInitialized {
            e.with_hint("an agent on another OS user must use --connect <gateway socket> (or AEGIS_GATEWAY_SOCKET)")
        } else {
            e
        }
    })?;
    refuse_if_isolation_required(&reg)?;
    let s = aegis_core::session::authenticate(&reg, &token)?;
    let actor = Actor {
        kind: s.kind,
        name: s.principal.clone(),
        session_id: Some(s.id.clone()),
    };
    let p = match aegis_core::profiles::authorize_agent_run(
        &reg, &s, &project, &profile, &env, &argv,
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = audit::record(
                &reg,
                &actor,
                "runtime.inject",
                Some(&project),
                "denied",
                json!({"profile": profile, "environment": env, "reason": e.message}),
            );
            return Err(e);
        }
    };
    let mut vault = None;
    let mut leases = aegis_core::providers::leases::LeaseRun::new(actor.clone());
    let plan = match aegis_core::runtime::plan_snapshot(&p, |r| {
        fetch_value(&reg, &mut vault, &ctx.home, &mut leases, dry_run, r)
    }) {
        Ok(p) => p,
        Err(e) => {
            leases.revoke_all(&reg);
            return Err(e);
        }
    };
    let _ = audit::record(
        &reg,
        &actor,
        "runtime.inject",
        Some(&p.project),
        "ok",
        json!({"profile": p.profile, "environment": p.environment, "snapshot": p.sha256, "injected": plan.injected, "dry_run": dry_run}),
    );
    let argv = p.command.clone();
    finish_run(ctx, reg, vault, leases, plan, &argv, dry_run)
}

/// This process runs as the vault's own user, so a policy that requires isolation refuses it.
fn refuse_if_isolation_required(reg: &Registry) -> Result<()> {
    if aegis_core::policy::active(reg)
        .map(|p| p.require_isolation)
        .unwrap_or(true)
    {
        return Err(Error::denied(
            "the policy requires separate-user isolation: run as the agent's own OS user with --connect <gateway socket>",
        ));
    }
    Ok(())
}

/// The result of an agent-plane request, or its error with the matching exit code.
fn plane_result(r: std::result::Result<aegis_gateway::PlaneResponse, String>) -> Result<Value> {
    let resp = r.map_err(Error::unsupported)?;
    match (resp.ok, resp.result, resp.error) {
        (true, Some(v), _) => Ok(v),
        (_, _, Some(e)) if e.code == "denied" => Err(Error::denied(e.message)),
        (_, _, Some(e)) if e.code == "not_found" => Err(Error::not_found(e.message)),
        (_, _, Some(e)) => Err(Error::invalid(format!("{} ({})", e.message, e.code))),
        _ => Err(Error::internal("invalid response from the gateway")),
    }
}

/// Agent on another OS user (ADR 0014): the gateway authorizes the approved profile and
/// returns its variables; this process never opens `AEGIS_HOME`.
fn cmd_run_agent_remote(
    socket: &Path,
    token: &str,
    project: &str,
    profile: &str,
    env: &str,
    dry_run: bool,
    argv: &[String],
) -> Result<i32> {
    let mut v = plane_result(aegis_gateway::client::plane(
        socket,
        &aegis_gateway::PlaneRequest::Run {
            session_token: token.to_string(),
            project: project.into(),
            profile: profile.into(),
            environment: env.into(),
            argv: argv.to_vec(),
        },
        std::time::Duration::from_secs(60),
    ))?;
    let command: Vec<String> = serde_json::from_value(v["command"].take()).unwrap_or_default();
    let inherit: Option<Vec<String>> =
        serde_json::from_value(v["inherit_env"].take()).unwrap_or(None);
    let mut vars = vec![];
    if let Some(Value::Object(m)) = v.get_mut("vars").map(Value::take) {
        for (k, val) in m {
            if let Value::String(mut s) = val {
                vars.push((k, SecretValue::from_str_value(&s)));
                zeroize::Zeroize::zeroize(&mut s);
            }
        }
    }
    let inherited = aegis_core::runtime::inherited_names(inherit.as_deref());
    let plan = aegis_core::runtime::RunPlan::from_parts(
        v["project"].as_str().unwrap_or(project).to_string(),
        v["environment"].as_str().unwrap_or(env).to_string(),
        vars,
        inherited,
    );
    if dry_run {
        println!(
            "project {} / {} (via gateway, separate user)",
            plan.project, plan.environment
        );
        println!("would inject: {}", plan.injected.join(", "));
        return Ok(0);
    }
    match aegis_core::runtime::exec(plan, &command)? {}
}

/// `aegis doctor --connect`: what an agent on another OS user can and cannot reach.
fn doctor_connect(socket: &Path) -> Vec<aegis_core::ops::Check> {
    let mut v = vec![];
    let c = |n: &str, ok: Option<bool>, d: String| aegis_core::ops::Check {
        name: n.into(),
        status: match ok {
            Some(true) => "ok",
            Some(false) => "fail",
            None => "warn",
        }
        .into(),
        detail: d,
    };
    let (token, no_token) = match agent_run::token(None) {
        Ok(t) => (Some(t.to_string()), String::new()),
        Err(e) => (
            None,
            match e.hint {
                Some(h) => format!("{}: {h}", e.message),
                None => e.message,
            },
        ),
    };
    let hello = aegis_gateway::client::plane(
        socket,
        &aegis_gateway::PlaneRequest::Hello {
            session_token: token.clone(),
        },
        std::time::Duration::from_secs(10),
    );
    let h = match hello {
        Ok(r) if r.ok => r.result.unwrap_or_default(),
        Ok(r) => {
            let e = r
                .error
                .map(|e| format!("{} ({})", e.message, e.code))
                .unwrap_or_default();
            v.push(c("gateway", Some(false), e));
            return v;
        }
        Err(e) => {
            v.push(c("gateway", Some(false), e));
            return v;
        }
    };
    v.push(c(
        "gateway",
        Some(true),
        format!(
            "{} (aegis {})",
            socket.display(),
            h["version"].as_str().unwrap_or("?")
        ),
    ));
    let separate = h["isolation"] == "separate-user";
    v.push(c(
        "isolation",
        Some(separate),
        if separate {
            format!(
                "separate-user: this process is uid {}, the gateway uid {}",
                h["peer_uid"], h["gateway_uid"]
            )
        } else {
            "same-user: this process runs as the gateway's user and could read the vault directly"
                .into()
        },
    ));
    if let Some(home) = h["home"].as_str() {
        let home = Path::new(home);
        let probes = [
            home.to_path_buf(),
            home.join("keys"),
            home.join("registry.db"),
            home.join("vault"),
        ];
        let readable: Vec<String> = probes
            .iter()
            .filter(|p| {
                if p.is_dir() {
                    std::fs::read_dir(p).is_ok()
                } else {
                    std::fs::File::open(p).is_ok()
                }
            })
            .map(|p| p.display().to_string())
            .collect();
        v.push(c(
            "home_unreachable",
            Some(readable.is_empty()),
            if readable.is_empty() {
                "AEGIS_HOME, keys, registry and vault are not readable by this user".into()
            } else {
                format!("readable by this user: {}", readable.join(", "))
            },
        ));
    }
    v.push(c(
        "require_isolation",
        if h["require_isolation"] == true {
            Some(true)
        } else {
            None
        },
        if h["require_isolation"] == true {
            "the policy refuses agent requests from the gateway's own user".into()
        } else {
            "the policy does not set `require_isolation: true`; same-user agents are still served"
                .into()
        },
    ));
    match (&token, h.get("session")) {
        (None, _) => v.push(c("session", None, no_token)),
        (Some(_), Some(s)) if s["valid"] == true => v.push(c(
            "session",
            Some(true),
            format!(
                "{} {} until {}",
                s["kind"].as_str().unwrap_or(""),
                s["principal"].as_str().unwrap_or(""),
                s["expires_at"].as_str().unwrap_or("")
            ),
        )),
        (Some(_), Some(s)) => v.push(c(
            "session",
            Some(false),
            s["error"].as_str().unwrap_or("invalid").to_string(),
        )),
        _ => v.push(c("session", Some(false), "no answer".into())),
    }
    v
}

fn cmd_env(ctx: &Ctx, c: EnvCmd) -> Result<i32> {
    use aegis_core::manifest::Resolution;
    let reg = ctx.reg()?;
    match c {
        EnvCmd::Export {
            env,
            manifest,
            out,
            allow_production,
            yes,
        } => {
            human_guard("aegis env export")?;
            let path = manifest_path(manifest.as_deref())?;
            let resolved = aegis_core::manifest::resolve(&path, env.as_deref())?;
            if !resolved.is_ok() {
                let msgs: Vec<String> = resolved.errors().map(|i| i.message.clone()).collect();
                return Err(Error::invalid(format!(
                    "manifest does not resolve: {}",
                    msgs.join("; ")
                )));
            }
            let target = aegis_core::envfile::target(&out)?;
            confirm(
                &format!(
                    "Write the {} values of {} to {} (plaintext, mode 0600)?",
                    resolved.environment,
                    resolved.project,
                    target.display()
                ),
                yes,
            )?;
            let v = ctx.vault()?;
            let fp = v.fingerprinter()?;
            let mut source = aegis_core::destinations::source(&reg, &v);
            let (mut values, mut left_out) = (vec![], vec![]);
            for e in &resolved.entries {
                if e.as_file {
                    left_out.push(e.key.clone());
                    continue;
                }
                match &e.resolution {
                    Resolution::Value { value } | Resolution::Default { value } => {
                        values.push((e.key.clone(), None, SecretValue::from_str_value(value)))
                    }
                    Resolution::Ref {
                        access: aegis_core::registry::model::Access::Brokered,
                        ..
                    }
                    | Resolution::Missing => left_out.push(e.key.clone()),
                    Resolution::Ref { reference, .. } => {
                        let (val, _) = source(reference)?;
                        values.push((e.key.clone(), Some(reference.clone()), val));
                    }
                }
            }
            drop(source);
            let r = aegis_core::envfile::export(
                &reg,
                &fp,
                &resolved,
                values,
                left_out,
                &out,
                allow_production,
                "human",
            )?;
            ctx.emit(&r, |r| {
                println!(
                    "wrote {} ({} keys, mode 0600); `aegis env status` tracks it, `aegis env clean` removes it",
                    r.file.path,
                    r.file.keys.len()
                );
                if !r.left_out.is_empty() {
                    println!("left out: {}", r.left_out.join(", "));
                }
            })?;
            Ok(0)
        }
        EnvCmd::Status => {
            human_guard("aegis env status")?;
            let v = ctx.vault()?;
            let fp = v.fingerprinter()?;
            let st = aegis_core::envfile::status(
                &reg,
                &fp,
                aegis_core::destinations::source(&reg, &v).as_mut(),
            )?;
            ctx.emit(&st, |st| {
                if st.is_empty() {
                    println!("no generated files");
                }
                for f in st {
                    println!(
                        "{:<8} {}  ({} {}){}",
                        f.state,
                        f.file.path,
                        f.file.project,
                        f.file.environment,
                        if f.changed.is_empty() {
                            String::new()
                        } else {
                            format!("  changed: {}", f.changed.join(", "))
                        }
                    );
                }
            })?;
            Ok(if st.iter().all(|f| f.state == "current") {
                0
            } else {
                1
            })
        }
        EnvCmd::Clean { path, force, yes } => {
            human_guard("aegis env clean")?;
            confirm(
                &match &path {
                    Some(p) => format!("Overwrite and remove {}?", p.display()),
                    None => "Overwrite and remove every .env file AEGIS generated?".into(),
                },
                yes,
            )?;
            let fp = ctx.vault()?.fingerprinter()?;
            let done = aegis_core::envfile::clean(&reg, &fp, path.as_deref(), force)?;
            ctx.emit(&done, |r| {
                for c in r {
                    match &c.detail {
                        Some(d) => println!("{}  {}  ({d})", c.result, c.path),
                        None => println!("{}  {}", c.result, c.path),
                    }
                }
                if r.is_empty() {
                    println!("no generated files");
                }
            })?;
            Ok(if done.iter().any(|c| c.result == "skipped") {
                1
            } else {
                0
            })
        }
    }
}

/// Where a new identity token goes: a private file or the terminal, once. Never a pipe, a
/// log or JSON output. Checked and prepared before the identity exists, so that a bad path
/// fails before any token is issued.
struct TokenSink {
    file: Option<(PathBuf, PathBuf, std::fs::File)>,
    delivered: bool,
}

impl TokenSink {
    /// `replace`: the file may already exist (rotation writes over the previous token).
    fn new(ctx: &Ctx, file: Option<&Path>, replace: bool) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let Some(p) = file else {
            if ctx.json || !std::io::stdout().is_terminal() {
                return Err(Error::invalid(
                    "the token is shown only on a terminal; pass --token-file to write it to a private file",
                ));
            }
            return Ok(Self {
                file: None,
                delivered: false,
            });
        };
        let p = aegis_core::envfile::target(p)?;
        match std::fs::symlink_metadata(&p) {
            Ok(m) if !m.is_file() => {
                return Err(Error::invalid(format!(
                    "{} is not a regular file",
                    p.display()
                )));
            }
            Ok(_) if !replace => {
                return Err(Error::conflict(format!(
                    "{} already exists; choose another path",
                    p.display()
                )));
            }
            _ => {}
        }
        aegis_core::envfile::refuse_tracked(&p)?;
        let tmp = p.with_file_name(format!(
            ".{}.aegis-tmp",
            p.file_name().unwrap_or_default().to_string_lossy()
        ));
        let _ = std::fs::remove_file(&tmp);
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| aegis_core::error::io_ctx(e, "cannot create", &tmp))?;
        Ok(Self {
            file: Some((p, tmp, f)),
            delivered: false,
        })
    }

    fn deliver(&mut self, issued: &aegis_core::session::IssuedSession) -> Result<()> {
        if let Some((p, tmp, f)) = &mut self.file {
            f.write_all(issued.token.as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|e| aegis_core::error::io_ctx(e, "cannot write", tmp))?;
            std::fs::rename(&*tmp, &*p)
                .map_err(|e| aegis_core::error::io_ctx(e, "cannot write", p))?;
        } else {
            let s = &issued.session;
            println!(
                "{} ({}) until {}",
                s.principal,
                s.kind.as_str(),
                s.expires_at
            );
            println!(
                "token (shown once; AEGIS keeps only its hash):\n{}",
                issued.token.as_str()
            );
        }
        self.delivered = true;
        Ok(())
    }

    fn report(&self, ctx: &Ctx, issued: &aegis_core::session::IssuedSession) -> Result<()> {
        let Some((p, _, _)) = &self.file else {
            return Ok(());
        };
        let s = &issued.session;
        ctx.emit(&json!({"identity": s.principal, "kind": s.kind, "session": s.id, "expires_at": s.expires_at, "token_file": p.display().to_string()}), |_| {
            println!("{} ({}) until {}; token in {} (mode 0600)", s.principal, s.kind.as_str(), s.expires_at, p.display())
        })
    }
}

impl Drop for TokenSink {
    fn drop(&mut self) {
        if let Some((_, tmp, _)) = &self.file
            && !self.delivered
        {
            let _ = std::fs::remove_file(tmp);
        }
    }
}

fn cmd_identity(ctx: &Ctx, c: IdentityCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        IdentityCmd::Add {
            name,
            kind,
            ttl,
            project,
            env,
            service,
            unscoped,
            token_file,
        } => {
            if project.is_empty() && env.is_empty() && service.is_empty() && !unscoped {
                return Err(Error::invalid(
                    "an identity needs a scope (--project, --env or --service); --unscoped for one that reaches everything the policy allows",
                ));
            }
            let mut sink = TokenSink::new(ctx, token_file.as_deref(), false)?;
            let scope = aegis_core::session::Scope {
                projects: project,
                environments: env,
                services: service,
            };
            let ttl = aegis_core::policy::parse_duration_up_to(&ttl, 90)?;
            let issued = aegis_core::identities::add(&reg, &name, &kind, ttl, scope, &mut |i| {
                sink.deliver(i)
            })?;
            sink.report(ctx, &issued)?;
        }
        IdentityCmd::Rotate { name, token_file } => {
            let mut sink = TokenSink::new(ctx, token_file.as_deref(), true)?;
            let issued = aegis_core::identities::rotate(&reg, &name, &mut |i| sink.deliver(i))?;
            sink.report(ctx, &issued)?;
        }
        IdentityCmd::Remove { name, yes } => {
            confirm(
                &format!("Revoke identity {name}? Pipelines using it stop at once"),
                yes,
            )?;
            let n = aegis_core::identities::remove(&reg, &name)?;
            ctx.emit(&json!({"identity": name, "revoked_sessions": n}), |_| {
                println!("{name} revoked")
            })?;
        }
        IdentityCmd::List { all } => {
            let ids = aegis_core::identities::list(&reg, all)?;
            ctx.emit(&ids, |ids| {
                if ids.is_empty() {
                    println!("no machine identities");
                }
                for s in ids {
                    println!(
                        "{:<24} {:<4} {:<8} until {}  {}",
                        s.principal,
                        s.kind.as_str(),
                        s.status,
                        s.expires_at,
                        s.id
                    );
                }
            })?;
        }
    }
    Ok(0)
}

fn cmd_dest(ctx: &Ctx, c: DestCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        DestCmd::Add {
            reference,
            provider,
            item,
        } => {
            let d = aegis_core::admin::add_destination(&reg, &reference, &provider, &item, VIA)?;
            ctx.emit(&d, |d| {
                println!(
                    "{} will be deployed to {}:{} (run `aegis sync plan`, then `aegis sync apply`)",
                    d.reference, d.provider, d.item
                )
            })?;
        }
        DestCmd::List {
            reference,
            provider,
        } => {
            let ds =
                aegis_core::destinations::list(&reg, reference.as_deref(), provider.as_deref())?;
            ctx.emit(&ds, |ds| {
                if ds.is_empty() {
                    println!("no destinations");
                }
                for d in ds {
                    println!(
                        "{}  ->  {}:{}  [{}{}]",
                        d.reference,
                        d.provider,
                        d.item,
                        d.status,
                        d.pushed_at
                            .as_deref()
                            .map(|t| format!(", last push {t}"))
                            .unwrap_or_default()
                    );
                }
            })?;
        }
        DestCmd::Remove { provider, item } => {
            let d = aegis_core::admin::remove_destination(&reg, &provider, &item, VIA)?;
            ctx.emit(&d, |d| {
                println!(
                    "{}:{} is no longer tracked; its value stays there",
                    d.provider, d.item
                )
            })?;
        }
    }
    Ok(0)
}

fn cmd_sync(ctx: &Ctx, c: SyncCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        SyncCmd::Plan {
            reference,
            provider,
        } => {
            human_guard("aegis sync plan")?;
            let v = ctx.vault()?;
            let plan =
                aegis_core::admin::sync_plan(&reg, &v, reference.as_deref(), provider.as_deref())?;
            ctx.emit(&plan, |p| {
                if p.is_empty() {
                    println!("no destinations");
                }
                for i in p {
                    println!(
                        "{:<9} {}  ->  {}:{}  {}",
                        serde_json::to_value(i.state)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_default(),
                        i.destination.reference,
                        i.destination.provider,
                        i.destination.item,
                        i.detail
                    );
                }
            })?;
            Ok(0)
        }
        SyncCmd::Apply {
            reference,
            provider,
            overwrite_conflicts,
            yes,
        } => {
            human_guard("aegis sync apply")?;
            let scope = match (&reference, &provider) {
                (Some(r), Some(p)) => format!("{p} destinations of {r}"),
                (Some(r), None) => format!("every destination of {r}"),
                (None, Some(p)) => format!("every {p} destination"),
                (None, None) => "every destination".into(),
            };
            confirm(
                &format!(
                    "Push source values to {scope}{}?",
                    if overwrite_conflicts {
                        ", replacing values changed upstream"
                    } else {
                        ""
                    }
                ),
                yes,
            )?;
            let v = ctx.vault()?;
            let out = aegis_core::admin::sync_apply(
                &reg,
                &v,
                reference.as_deref(),
                provider.as_deref(),
                overwrite_conflicts,
                VIA,
            )?;
            let failed = out.iter().any(|o| o.outcome == "error");
            ctx.emit(&out, |o| {
                for i in o {
                    println!(
                        "{:<7} {}  ->  {}:{}  {}",
                        i.outcome, i.reference, i.provider, i.item, i.detail
                    );
                }
            })?;
            Ok(if failed { 1 } else { 0 })
        }
    }
}

fn cmd_providers(ctx: &Ctx, c: ProvidersCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        ProvidersCmd::Add {
            name,
            config,
            kind,
            path,
        } => {
            human_guard("aegis providers add")?;
            let cfg: aegis_core::providers::ProviderConfig = match (config, kind) {
                (Some(f), None) => {
                    let text = if f.as_os_str() == "-" {
                        let mut s = String::new();
                        std::io::stdin().take(64 * 1024).read_to_string(&mut s)?;
                        s
                    } else {
                        std::fs::read_to_string(&f)
                            .map_err(|e| aegis_core::error::io_ctx(e, "cannot read", &f))?
                    };
                    serde_norway::from_str(&text).map_err(|e| {
                        Error::invalid(format!(
                            "invalid provider config: {}",
                            aegis_core::redact::parse_error(&e.to_string())
                        ))
                    })?
                }
                (None, Some(k)) => {
                    let p = path.ok_or_else(|| Error::invalid("--path is required with --kind"))?;
                    let p = std::fs::canonicalize(&p)
                        .map_err(|e| aegis_core::error::io_ctx(e, "cannot resolve", &p))?;
                    match k.as_str() {
                        "dotenv" => aegis_core::providers::ProviderConfig::Dotenv {
                            path: p.display().to_string(),
                        },
                        "sops" => aegis_core::providers::ProviderConfig::Sops {
                            path: p.display().to_string(),
                        },
                        _ => {
                            return Err(Error::invalid(
                                "--kind shorthand supports dotenv and sops; use --config for remote providers",
                            ));
                        }
                    }
                }
                _ => {
                    return Err(Error::invalid(
                        "give --config <file> or --kind dotenv|sops --path <file>",
                    ));
                }
            };
            aegis_core::admin::add_provider(&reg, &name, &cfg, VIA)?;
            ctx.emit(&json!({"added": name, "kind": cfg.kind(), "capabilities": aegis_core::providers::capabilities(cfg.kind())}), |_| println!("added provider {name} ({})", cfg.kind()))?;
        }
        ProvidersCmd::List => {
            let l = aegis_core::providers::list(&reg)?;
            ctx.emit(&l, human::providers)?;
        }
        ProvidersCmd::Sync { name } => {
            let out = aegis_core::admin::sync_providers(&reg, name.as_deref(), VIA)?;
            ctx.emit(&out, human::pretty)?;
        }
        ProvidersCmd::Check { name } => {
            let n = aegis_core::admin::check_provider(&reg, &name)?;
            ctx.emit(&json!({"provider": name, "ok": true, "items": n}), |_| {
                println!("{name}: ok ({n} items visible)")
            })?;
        }
        ProvidersCmd::Caps { kind } => {
            let kinds = match kind {
                Some(k) => vec![k],
                None => [
                    "aegis-vault",
                    "dotenv",
                    "sops",
                    "aws-ssm",
                    "aws-secrets-manager",
                    "github",
                    "cloudflare",
                    "openbao",
                ]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            };
            let caps: Vec<_> = kinds
                .iter()
                .map(|k| aegis_core::providers::capabilities(k))
                .collect();
            ctx.emit(&caps, human::pretty)?;
        }
        ProvidersCmd::Leases { all, revoke } => {
            use aegis_core::providers::leases;
            if revoke {
                let (ok, failed) = aegis_core::admin::revoke_leases(&reg, VIA)?;
                ctx.emit(&json!({"revoked": ok, "failed": failed}), |_| {
                    println!("revoked {ok} lease(s); {failed} could not be revoked")
                })?;
                if failed > 0 {
                    return Ok(Code::Provider.exit_code());
                }
            } else {
                let l = leases::list(&reg, !all)?;
                ctx.emit(&l, human::pretty)?;
            }
        }
        ProvidersCmd::Remove { name } => {
            aegis_core::admin::remove_provider(&reg, &name, VIA)?;
            ctx.emit(&json!({"removed": name}), |_| {
                println!("removed provider {name} (remote data untouched)")
            })?;
        }
    }
    Ok(0)
}

fn cmd_key(ctx: &Ctx, c: KeyCmd) -> Result<i32> {
    human_guard("aegis key")?;
    let reg = ctx.reg()?;
    match c {
        KeyCmd::Rotate { yes } => {
            confirm("re-encrypt every vault value to a new identity", yes)?;
            let mut v = ctx.vault()?;
            let r = v.rotate()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "key.rotate",
                None,
                "ok",
                json!({"reencrypted": r.reencrypted, "verified": r.verified, "resumed": r.resumed}),
            );
            ctx.emit(&r, |r| {
                if r.resumed {
                    println!("completed an interrupted rotation");
                }
                println!("rotated identity; {} files re-encrypted and verified. Export the new identity (`aegis key export`); old identities stay until `aegis key retire`", r.reencrypted)
            })?;
        }
        KeyCmd::Retire { yes } => {
            confirm(
                "delete retired identities (backups encrypted to them become unreadable)",
                yes,
            )?;
            let mut v = ctx.vault()?;
            let n = v.retire_old_identities()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "key.retire",
                None,
                "ok",
                json!({"retired": n}),
            );
            ctx.emit(&json!({"retired": n}), |_| {
                println!("retired {n} old identities")
            })?;
        }
        KeyCmd::Export {
            out,
            passphrase_file,
        } => {
            if out.exists() {
                return Err(Error::conflict(format!("{} already exists", out.display())));
            }
            let v = ctx.vault()?;
            let pass = read_passphrase(
                passphrase_file.as_deref(),
                "Export passphrase (min 12 chars): ",
                true,
            )?;
            let data = v.export_identity(&pass)?;
            aegis_core::paths::write_atomic(&out, &data)?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "key.export",
                Some(&out.display().to_string()),
                "ok",
                json!({}),
            );
            ctx.emit(&json!({"written": out}), |_| {
                println!(
                    "identity exported (passphrase-encrypted) to {}",
                    out.display()
                )
            })?;
        }
        KeyCmd::Recipient => {
            let v = ctx.vault()?;
            let r = v.recipient().to_string();
            ctx.emit(&json!({"recipient": r}), |_| println!("{r}"))?;
        }
    }
    Ok(0)
}

fn parse_ttl(s: &str) -> Result<i64> {
    aegis_core::policy::parse_duration(s)
}

fn cmd_device(ctx: &Ctx, c: DeviceCmd) -> Result<i32> {
    use aegis_core::devices;
    let reg = ctx.reg()?;
    match c {
        DeviceCmd::Card { name } => {
            let v = Vault::unlock(&ctx.home)?;
            let c = devices::card(&reg, &v, name.as_deref(), VIA)?;
            ctx.emit(&c, |c| {
                println!("device      {} ({})", c.name, c.id);
                println!("fingerprint {}", c.fingerprint);
                println!();
                println!("Card for `aegis device add` on your other device (public keys only):");
                println!("{}", c.card);
            })?;
        }
        DeviceCmd::Add { name, card, yes } => {
            human_guard("aegis device add")?;
            let text = if card == "-" {
                let mut s = String::new();
                std::io::stdin().take(64 * 1024).read_to_string(&mut s)?;
                s
            } else if card.starts_with("aegis-device-card/") {
                card
            } else {
                std::fs::read_to_string(&card)
                    .map_err(|e| aegis_core::error::io_ctx(e, "cannot read", Path::new(&card)))?
            };
            let fp = devices::fingerprint_of_card(&text)?;
            confirm(
                &format!("Does the other device show fingerprint {fp}?"),
                yes,
            )?;
            let d = devices::add(&reg, &name, text.trim(), VIA)?;
            ctx.emit(&d, |d| {
                println!("added device {} (fingerprint {})", d.name, d.fingerprint);
                println!(
                    "nothing flows yet: `aegis device grant {} aegis://namespace/environment/*`",
                    d.name
                );
            })?;
        }
        DeviceCmd::List => ctx.emit(&devices::list(&reg)?, human::pretty)?,
        DeviceCmd::Grant { name, pattern } => {
            ctx.emit(&devices::grant(&reg, &name, &pattern, VIA)?, human::pretty)?
        }
        DeviceCmd::Ungrant { name, pattern } => ctx.emit(
            &devices::ungrant(&reg, &name, &pattern, VIA)?,
            human::pretty,
        )?,
        DeviceCmd::Revoke { name, yes } => {
            confirm(
                &format!("Revoke device '{name}'? Nothing will flow to or from it again"),
                yes,
            )?;
            let r = devices::revoke(&reg, &name, VIA)?;
            ctx.emit(&r, |r| {
                println!("revoked {}", r.device);
                if !r.known_refs.is_empty() {
                    println!("It already received these values and cannot be made to forget them.");
                    println!("Rotate them upstream if the device is lost or no longer trusted:");
                    for x in &r.known_refs {
                        println!("  {x}");
                    }
                }
            })?;
        }
        DeviceCmd::Export { name, out, only } => {
            let v = Vault::unlock(&ctx.home)?;
            let e = devices::export(&reg, &v, &name, only.as_deref(), &out, VIA)?;
            ctx.emit(&e, |e| {
                println!(
                    "wrote package #{} for {} with {} values: {}",
                    e.seq,
                    e.device,
                    e.refs.len(),
                    e.path
                );
                println!("it is encrypted to {} and signed by this device", e.device);
            })?;
        }
        DeviceCmd::Import {
            file,
            prefer,
            dry_run,
        } => {
            let v = Vault::unlock(&ctx.home)?;
            let p = devices::Prefer::parse(prefer.as_deref())?;
            let r = devices::import(&reg, &v, &file, p, dry_run, VIA)?;
            ctx.emit(&r, |r| {
                println!(
                    "package #{} from {}{}",
                    r.seq,
                    r.from,
                    if r.dry_run {
                        " (dry run: nothing written)"
                    } else {
                        ""
                    }
                );
                for e in &r.entries {
                    println!(
                        "  {:<10} {}{}",
                        e.action,
                        e.reference,
                        e.reason
                            .as_deref()
                            .map(|x| format!("  ({x})"))
                            .unwrap_or_default()
                    );
                }
            })?;
        }
    }
    Ok(0)
}

fn cmd_session(ctx: &Ctx, c: SessionCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        SessionCmd::Create {
            agent,
            ci,
            ttl,
            project,
            env,
            service,
            note,
        } => {
            human_guard("aegis session create")?;
            let (kind, name) = match (agent, ci) {
                (Some(a), None) => (PrincipalKind::Agent, a),
                (None, Some(c)) => (PrincipalKind::Ci, c),
                _ => return Err(Error::invalid("give exactly one of --agent or --ci")),
            };
            let scope = aegis_core::session::Scope {
                projects: project,
                environments: env,
                services: service,
            };
            let issued = aegis_core::session::create(
                &reg,
                kind,
                &name,
                parse_ttl(&ttl)?,
                scope,
                &Actor::human().name,
                note.as_deref(),
            )?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "session.create",
                Some(&issued.session.id),
                "ok",
                json!({"principal": name, "kind": kind.as_str(), "expires_at": issued.session.expires_at}),
            );
            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"session": issued.session, "token": issued.token.as_str()})
                    )?
                );
            } else {
                eprintln!(
                    "session {} for {} {} (expires {})",
                    issued.session.id,
                    kind.as_str(),
                    name,
                    issued.session.expires_at
                );
                eprintln!(
                    "the token is shown once; give it to the agent's MCP config as AEGIS_SESSION_TOKEN:"
                );
                println!("{}", issued.token.as_str());
            }
        }
        SessionCmd::Renew { agents, ttl } => {
            let l = aegis_core::admin::issue_clients(&reg, &agents, parse_ttl(&ttl)?, VIA)?;
            // The same shape as the owner plane's answer: `aegis client` reads either.
            let v: Vec<Value> = l
                .iter()
                .map(|(i, renewed)| {
                    json!({"client": i.session.principal, "session": i.session.id, "expires_at": i.session.expires_at, "renewed": renewed, "token": i.token.as_str()})
                })
                .collect();
            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                for (i, _) in &l {
                    eprintln!(
                        "session {} of {} until {}",
                        i.session.id, i.session.principal, i.session.expires_at
                    );
                    println!("{}", i.token.as_str());
                }
            }
        }
        SessionCmd::List { all } => {
            let l = aegis_core::session::list(&reg, all)?;
            ctx.emit(&l, human::sessions)?;
        }
        SessionCmd::Revoke { id } => {
            let s = aegis_core::admin::revoke_session(&reg, &id, VIA)?;
            ctx.emit(&s, |s| {
                println!(
                    "revoked session {} ({}). Upstream credentials are not rotated by this.",
                    s.id, s.principal
                )
            })?;
        }
    }
    Ok(0)
}

fn cmd_profile(ctx: &Ctx, c: ProfileCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        ProfileCmd::Approve {
            name,
            env,
            manifest,
            project,
            dry_run,
            expect_sha256,
            yes,
        } => {
            if !dry_run {
                human_guard("aegis profile approve")?;
            }
            let path = project_manifest_or(&reg, project.as_deref(), manifest.as_deref())?;
            let p = aegis_core::profiles::snapshot(
                &reg,
                &path,
                &name,
                env.as_deref(),
                &Actor::human().name,
            )?;
            if dry_run {
                ctx.emit(&p, human::pretty)?;
                return Ok(0);
            }
            if let Some(sha) = expect_sha256
                && sha != p.sha256
            {
                return Err(Error::conflict(
                    "the profile changed since it was reviewed; review it again",
                ));
            }
            confirm(
                &format!(
                    "approve profile '{}' of {} ({}) for agents: command `{}`, {} reference(s): {}",
                    p.profile,
                    p.project,
                    p.environment,
                    p.command.join(" "),
                    p.mapping.iter().filter(|m| m.reference.is_some()).count(),
                    p.mapping
                        .iter()
                        .filter_map(|m| m.reference.as_deref())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                yes,
            )?;
            let p = aegis_core::admin::approve_profile(&reg, &p, VIA)?;
            ctx.emit(&p, |p| {
                println!(
                    "approved {} ({} / {} / {}), snapshot {}",
                    p.id,
                    p.project,
                    p.profile,
                    p.environment,
                    &p.sha256[..12]
                );
                println!("later edits to aegis.yaml change nothing until you approve again");
            })?;
        }
        ProfileCmd::List => {
            let l = aegis_core::profiles::list(&reg)?;
            ctx.emit(&l, |l| {
                if l.is_empty() {
                    println!("no approved profiles");
                }
                for p in l {
                    println!(
                        "{}  {}/{}/{}  `{}`  {} ref(s)  {}",
                        p.id,
                        p.project,
                        p.profile,
                        p.environment,
                        p.command.join(" "),
                        p.mapping.iter().filter(|m| m.reference.is_some()).count(),
                        if p.revoked_at.is_some() {
                            "revoked"
                        } else {
                            "active"
                        }
                    );
                }
            })?;
        }
        ProfileCmd::Revoke { id } => {
            // revoking only reduces access: no human guard needed
            aegis_core::admin::revoke_profile(&reg, &id, VIA)?;
            ctx.emit(&json!({"revoked": id}), |_| println!("revoked {id}"))?;
        }
    }
    Ok(0)
}

fn cmd_access(ctx: &Ctx, c: AccessCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        AccessCmd::List { status, session } => {
            let l =
                aegis_core::session::list_requests(&reg, session.as_deref(), status.as_deref())?;
            ctx.emit(&l, human::requests)?;
        }
        AccessCmd::Approve { id, ttl, yes } => {
            human_guard("aegis access approve")?;
            let ttl = parse_ttl(&ttl)?;
            let r = aegis_core::session::get_request(&reg, &id)?;
            confirm(
                &format!(
                    "approve {} for {ttl}s",
                    aegis_core::admin::describe_request(&r)
                ),
                yes,
            )?;
            let r = aegis_core::admin::approve_request(&reg, &id, ttl, VIA)?;
            ctx.emit(&r, |r| {
                println!("approved {} ({} {})", r.id, r.operation, r.target)
            })?;
        }
        AccessCmd::Deny { id, yes: _ } => {
            // denying only reduces access (no human guard)
            let r = aegis_core::admin::deny_request(&reg, &id, VIA)?;
            ctx.emit(&r, |r| println!("denied {}", r.id))?;
        }
    }
    Ok(0)
}

fn read_file(p: &Path) -> Result<String> {
    let meta = std::fs::metadata(p).map_err(|e| aegis_core::error::io_ctx(e, "cannot read", p))?;
    if meta.len() > 1024 * 1024 {
        return Err(Error::invalid(format!(
            "{} is larger than 1 MiB",
            p.display()
        )));
    }
    std::fs::read_to_string(p).map_err(|e| aegis_core::error::io_ctx(e, "cannot read", p))
}

fn cmd_policy(ctx: &Ctx, c: PolicyCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        PolicyCmd::Apply { file } => {
            human_guard("aegis policy apply")?;
            let content = read_file(&file)?;
            let a = aegis_core::admin::apply_policy(&reg, &content, VIA)?;
            ctx.emit(&a, |a| {
                println!("applied policy {} ({} rules)", &a.sha256[..12], a.rules)
            })?;
        }
        PolicyCmd::Show => {
            let info = aegis_core::policy::active_info(&reg)?;
            let p = aegis_core::policy::active(&reg)?;
            ctx.emit(&json!({"applied": info, "policy": p}), |v| {
                println!(
                    "{}",
                    serde_norway::to_string(&v["policy"]).unwrap_or_default()
                )
            })?;
        }
        PolicyCmd::Test { suite, policy } => {
            let p = match policy {
                Some(f) => aegis_core::policy::Policy::parse(&read_file(&f)?)?,
                None => aegis_core::policy::active(&reg)?,
            };
            let results = aegis_core::policy::run_tests(&p, &read_file(&suite)?)?;
            let failed = results.iter().filter(|r| !r.passed).count();
            ctx.emit(&results, |rs| {
                for r in rs {
                    println!(
                        "{} {} ({})",
                        if r.passed { "PASS" } else { "FAIL" },
                        r.name,
                        r.decision.reason
                    );
                }
                println!("{} passed, {failed} failed", rs.len() - failed);
            })?;
            return Ok(if failed > 0 { 1 } else { 0 });
        }
    }
    Ok(0)
}

fn cmd_service(ctx: &Ctx, c: ServiceCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        ServiceCmd::Apply { file } => {
            human_guard("aegis service apply")?;
            let m: aegis_core::services::ServiceManifest =
                serde_norway::from_str(&read_file(&file)?).map_err(|e| {
                    Error::invalid(format!(
                        "invalid service manifest: {}",
                        aegis_core::redact::parse_error(&e.to_string())
                    ))
                })?;
            if !aegis_core::secrets::exists(
                &reg,
                &aegis_core::manifest::normalize_ref(&m.credential.reference)?,
            )? {
                return Err(Error::not_found(format!(
                    "credential {} is not in the registry",
                    m.credential.reference
                )));
            }
            let sha = aegis_core::services::apply(&reg, &m)?;
            reg.rebuild_search_index()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "service.apply",
                Some(&m.name),
                "ok",
                json!({"sha256": sha, "allow_private_network": m.allow_private_network, "allow_insecure_http": m.allow_insecure_http}),
            );
            ctx.emit(&json!({"service": m.name, "sha256": sha}), |_| {
                println!("applied service {}", m.name);
                if m.allow_private_network || m.allow_insecure_http {
                    println!("warning: test-only flags enabled (private network / plain HTTP)");
                }
            })?;
        }
        ServiceCmd::List => {
            let l: Vec<Value> = aegis_core::services::list(&reg)?
                .iter()
                .map(|m| m.summary())
                .collect();
            ctx.emit(&l, |l| {
                for s in l {
                    println!(
                        "{}\t{}\t{}",
                        s["name"].as_str().unwrap_or(""),
                        s["environment"].as_str().unwrap_or(""),
                        s["base_url"].as_str().unwrap_or("")
                    );
                }
            })?;
        }
        ServiceCmd::Describe { name } => {
            let m = aegis_core::services::get(&reg, &name)?;
            let mut s = m.summary();
            s["credential"] = json!({"ref": m.credential.reference, "scheme": m.credential.scheme});
            s["limits"] = serde_json::to_value(&m.limits)?;
            ctx.emit(&s, human::pretty)?;
        }
        ServiceCmd::Remove { name } => {
            human_guard("aegis service remove")?;
            if !aegis_core::services::remove(&reg, &name)? {
                return Err(Error::not_found("service not found"));
            }
            reg.rebuild_search_index()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "service.remove",
                Some(&name),
                "ok",
                json!({}),
            );
            ctx.emit(&json!({"removed": name}), |_| {
                println!("removed service {name}")
            })?;
        }
    }
    Ok(0)
}

fn cmd_gateway(ctx: &Ctx, c: GatewayCmd) -> Result<i32> {
    match c {
        GatewayCmd::Serve {
            allow_weak_isolation,
            socket,
            allow_user,
            allow_uid,
            owner_socket,
            owner_user,
        } => {
            human_guard("aegis gateway serve")?;
            ctx.reg()?;
            let mut uids = allow_uid;
            for u in &allow_user {
                uids.push(uid_of(u)?);
            }
            let shared = !uids.is_empty();
            let socket = socket.unwrap_or_else(|| ctx.home.socket_path());
            if shared && socket.starts_with(ctx.home.root()) {
                return Err(Error::invalid(
                    "--allow-user/--allow-uid need --socket outside AEGIS_HOME (e.g. /var/run/aegis/gateway.sock)",
                ));
            }
            let gw = aegis_gateway::server::Gateway::new(aegis_gateway::server::GatewayConfig {
                home: ctx.home.clone(),
                allow_weak_isolation,
                allowed_uids: uids.clone(),
                max_connections: 64,
                shared_socket: shared,
            })?;
            let gw = match &owner_socket {
                Some(p) => {
                    if p.starts_with(ctx.home.root()) {
                        return Err(Error::invalid("--owner-socket must be outside AEGIS_HOME"));
                    }
                    let mut owners = vec![];
                    for u in &owner_user {
                        owners.push(uid_of(u)?);
                    }
                    eprintln!(
                        "aegis owner plane on {} (owner uids: {}; every request needs presence)",
                        p.display(),
                        owners
                            .iter()
                            .map(u32::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    gw.with_owner_plane(p.clone(), owners)
                }
                None => gw,
            };
            let (home, sock) = (ctx.home.clone(), socket.clone());
            let gw = gw.with_tool_handler(std::sync::Arc::new(move |token, tool, args| {
                aegis_mcp::execute_tool(home.clone(), sock.clone(), token, tool, args)
            }));
            let iso = gw.isolation();
            eprintln!(
                "aegis gateway listening on {} (key storage: {:?}; agent users: {})",
                socket.display(),
                iso,
                if shared {
                    uids.iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    "none (same user only)".into()
                }
            );
            if !shared {
                eprintln!(
                    "warning: agents running as your own user are not isolated from the vault, keychain or not (docs/isolation.md)."
                );
                if !allow_weak_isolation {
                    eprintln!(
                        "         services with `sensitivity: high` are refused to same-user callers (override: --allow-weak-isolation)."
                    );
                }
            }
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let reg = ctx.reg()?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "gateway.start",
                Some(&socket.display().to_string()),
                "ok",
                json!({"key_storage": format!("{iso:?}"), "agent_uids": uids}),
            );
            rt.block_on(gw.serve(&socket, async {
                let _ = tokio::signal::ctrl_c().await;
            }))?;
            let _ = audit::record(&reg, &Actor::human(), "gateway.stop", None, "ok", json!({}));
            Ok(0)
        }
        GatewayCmd::Invoke {
            service,
            operation,
            param,
            query,
            header,
            body,
            socket,
        } => {
            let token = std::env::var(aegis_core::session::TOKEN_ENV)
                .map_err(|_| Error::denied("AEGIS_SESSION_TOKEN is not set"))?;
            let body = body.map(|b| serde_json::from_str(&b).unwrap_or(Value::String(b)));
            let req = aegis_gateway::InvokeRequest {
                session_token: token,
                service,
                operation,
                path_params: kv_pairs(&param, "--param")?,
                query: kv_pairs(&query, "--query")?,
                headers: kv_pairs(&header, "--header")?,
                body,
            };
            let socket = socket.unwrap_or_else(|| ctx.home.socket_path());
            let resp =
                aegis_gateway::client::invoke(&socket, &req, std::time::Duration::from_secs(60))
                    .map_err(Error::unsupported)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(if resp.ok { 0 } else { 1 })
        }
    }
}

fn uid_of(user: &str) -> Result<u32> {
    let name = std::ffi::CString::new(user).map_err(|_| Error::invalid("invalid user name"))?;
    // SAFETY: getpwnam takes a NUL-terminated string and returns a pointer into static
    // storage (or NULL); we read one field immediately.
    let pw = unsafe { libc::getpwnam(name.as_ptr()) };
    if pw.is_null() {
        return Err(Error::not_found(format!("no local user '{user}'")));
    }
    Ok(unsafe { (*pw).pw_uid })
}

fn cmd_audit(ctx: &Ctx, c: AuditCmd) -> Result<i32> {
    let reg = ctx.reg()?;
    match c {
        AuditCmd::List {
            action,
            session,
            outcome,
            limit,
        } => {
            let ev = audit::query(
                &reg,
                &audit::AuditQuery {
                    action,
                    session_id: session,
                    outcome,
                    since_id: None,
                    limit: Some(limit),
                },
            )?;
            ctx.emit(&ev, human::audit)?;
            Ok(0)
        }
        AuditCmd::Verify => {
            let r = audit::verify_chain(&reg)?;
            let valid = r.valid;
            ctx.emit(&r, |r| {
                if r.valid {
                    println!("audit chain valid ({} events)", r.events)
                } else {
                    println!("audit chain BROKEN at event {:?}", r.first_broken_id)
                }
            })?;
            Ok(if valid { 0 } else { 1 })
        }
    }
}
