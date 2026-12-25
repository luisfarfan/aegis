//! Runtime Injector: execute a *trusted* application with the configuration its manifest
//! resolves, without writing a `.env` file.
//!
//! * Only `value`/`default` entries and `access: runtime` refs are injected. `brokered`
//!   refs are **never** injected — they are only usable through the gateway.
//! * The parent environment is cleared; only an allowlist is inherited.
//! * No shell is involved: the command is executed directly (`execvp`).
//! * Environment injection is **not** an isolation boundary against the code that
//!   receives it (THREAT_MODEL T3). When an agent environment is detected, `aegis run`
//!   refuses unless a profile pins the exact command and sets `allow_agents: true`.

use crate::error::{Code, Error, Result};
use crate::manifest::{Profile, Resolution, Resolved, ValueType};
use crate::registry::model::Access;
use crate::secret::SecretValue;
use serde::Serialize;

pub const DEFAULT_INHERIT: &[&str] = &[
    "PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "SHELL", "TZ",
];

/// Environment variables that indicate the caller is an AI coding agent or an AEGIS
/// agent session. **A speed bump, not a boundary**: a same-user process can unset any of
/// them (THREAT_MODEL A1/T14). It stops agents that follow instructions or act by
/// accident; an agent that must not reach the vault runs as another OS user (ADR 0014).
pub const AGENT_MARKERS: &[&str] = &[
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
// Only per-process variables that agent harnesses set for the commands they launch.
// Configuration variables a human may export in a shell profile (CLAUDE_CODE_USE_BEDROCK,
// an editor's terminal markers, …) are deliberately not markers.

pub fn agent_markers_present() -> Vec<&'static str> {
    AGENT_MARKERS
        .iter()
        .copied()
        .filter(|k| std::env::var_os(k).is_some())
        .collect()
}

#[derive(Debug, Serialize)]
pub struct RunPlan {
    pub project: String,
    pub environment: String,
    pub injected: Vec<String>,
    pub skipped_brokered: Vec<String>,
    pub skipped_optional_missing: Vec<String>,
    pub inherited: Vec<String>,
    /// Keys injected as a path to a private file holding the value (`as: file`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub as_files: Vec<String>,
    #[serde(skip)]
    vars: Vec<(String, SecretValue)>,
    #[serde(skip)]
    files: Vec<(String, SecretValue)>,
}

/// Guard against agents using `aegis run` to read credentials (spec §15).
pub fn check_agent_guard(profile: Option<&Profile>, argv: &[String]) -> Result<()> {
    let markers = agent_markers_present();
    if markers.is_empty() {
        return Ok(());
    }
    match profile {
        Some(p) if p.allow_agents && p.command.as_deref() == Some(argv) => Ok(()),
        Some(p) if p.allow_agents => Err(Error::denied("agent environment detected: this profile only allows its pinned command")),
        _ => Err(Error::denied(format!(
            "agent environment detected ({}): `aegis run` refuses to inject secrets into agent-launched commands",
            markers.join(", ")
        ))
        .with_hint("use a profile with a pinned `command` and `allow_agents: true`, or brokered services via the gateway")),
    }
}

/// Build the environment. `fetch(ref)` returns the value for a runtime ref (vault or
/// provider); authorization happens in the caller.
pub fn plan(
    resolved: &Resolved,
    profile: Option<&Profile>,
    mut fetch: impl FnMut(&str) -> Result<SecretValue>,
) -> Result<RunPlan> {
    if !resolved.is_ok() {
        let msgs: Vec<String> = resolved.errors().map(|i| i.message.clone()).collect();
        return Err(Error::invalid(format!(
            "manifest does not resolve: {}",
            msgs.join("; ")
        )));
    }
    let keys = profile.and_then(|p| p.keys.clone());
    let mut plan = RunPlan {
        project: resolved.project.clone(),
        environment: resolved.environment.clone(),
        injected: vec![],
        skipped_brokered: vec![],
        skipped_optional_missing: vec![],
        inherited: vec![],
        as_files: vec![],
        vars: vec![],
        files: vec![],
    };
    for e in &resolved.entries {
        if let Some(k) = &keys
            && !k.contains(&e.key)
        {
            continue;
        }
        let value = match &e.resolution {
            Resolution::Value { value } | Resolution::Default { value } => {
                SecretValue::from_str_value(value)
            }
            Resolution::Ref {
                access: Access::Brokered,
                ..
            } => {
                plan.skipped_brokered.push(e.key.clone());
                continue;
            }
            Resolution::Ref { reference, .. } => match fetch(reference) {
                Err(err) if !e.required && err.code == Code::NotFound => {
                    plan.skipped_optional_missing.push(e.key.clone());
                    continue;
                }
                v => v?,
            },
            Resolution::Missing => {
                plan.skipped_optional_missing.push(e.key.clone());
                continue;
            }
        };
        if e.as_file {
            // Any bytes: the child reads the file, nothing goes through the environment.
            plan.injected.push(e.key.clone());
            plan.as_files.push(e.key.clone());
            plan.files.push((e.key.clone(), value));
            continue;
        }
        let s = value
            .expose_str()
            .ok_or_else(|| Error::invalid(format!("{}: value is not valid UTF-8", e.key)))?;
        if s.contains('\0') {
            return Err(Error::invalid(format!("{}: value contains NUL", e.key)));
        }
        if let Some(t) = e.value_type.as_deref().and_then(|t| {
            serde_json::from_value::<ValueType>(serde_json::Value::String(t.into())).ok()
        }) && !t.check(s)
        {
            return Err(Error::invalid(format!(
                "{}: resolved value is not a valid {}",
                e.key,
                t.as_str()
            )));
        }
        plan.injected.push(e.key.clone());
        plan.vars.push((e.key.clone(), value));
    }
    let inherit: Vec<String> = profile
        .and_then(|p| p.inherit_env.clone())
        .unwrap_or_else(|| DEFAULT_INHERIT.iter().map(|s| s.to_string()).collect());
    plan.inherited = inherit
        .into_iter()
        .filter(|k| std::env::var_os(k).is_some() && !plan.injected.contains(k))
        .collect();
    Ok(plan)
}

/// Build the environment of an approved profile snapshot (agent runs). `fetch(ref)` returns
/// the value; every ref was authorized by `profiles::authorize_agent_run`.
pub fn plan_snapshot(
    p: &crate::profiles::ApprovedProfile,
    mut fetch: impl FnMut(&str) -> Result<SecretValue>,
) -> Result<RunPlan> {
    let mut plan = RunPlan {
        project: p.project.clone(),
        environment: p.environment.clone(),
        injected: vec![],
        skipped_brokered: vec![],
        skipped_optional_missing: vec![],
        inherited: vec![],
        as_files: vec![],
        vars: vec![],
        files: vec![],
    };
    for e in &p.mapping {
        let value = match (&e.value, &e.reference) {
            (Some(v), None) => SecretValue::from_str_value(v),
            (None, Some(r)) => fetch(r)?,
            _ => return Err(Error::internal("corrupt profile snapshot")),
        };
        let s = value
            .expose_str()
            .ok_or_else(|| Error::invalid(format!("{}: value is not valid UTF-8", e.key)))?;
        if s.contains('\0') {
            return Err(Error::invalid(format!("{}: value contains NUL", e.key)));
        }
        if let Some(t) = e.value_type.as_deref().and_then(|t| {
            serde_json::from_value::<ValueType>(serde_json::Value::String(t.into())).ok()
        }) && !t.check(s)
        {
            return Err(Error::invalid(format!(
                "{}: resolved value is not a valid {}",
                e.key,
                t.as_str()
            )));
        }
        plan.injected.push(e.key.clone());
        plan.vars.push((e.key.clone(), value));
    }
    let inherit: Vec<String> = p
        .inherit_env
        .clone()
        .unwrap_or_else(|| DEFAULT_INHERIT.iter().map(|s| s.to_string()).collect());
    plan.inherited = inherit
        .into_iter()
        .filter(|k| std::env::var_os(k).is_some() && !plan.injected.contains(k))
        .collect();
    Ok(plan)
}

/// Names of the parent variables a run inherits: the profile's list or the default
/// allowlist, limited to what is set in this process.
pub fn inherited_names(list: Option<&[String]>) -> Vec<String> {
    list.map(<[String]>::to_vec)
        .unwrap_or_else(|| DEFAULT_INHERIT.iter().map(|s| s.to_string()).collect())
        .into_iter()
        .filter(|k| std::env::var_os(k).is_some())
        .collect()
}

impl RunPlan {
    /// The variables to inject (for transfer from the custodian to the agent-side runner).
    pub fn into_vars(self) -> Vec<(String, SecretValue)> {
        self.vars
    }
    /// Whether the run needs files that must be removed when the command exits, so the
    /// caller has to supervise instead of `exec`.
    pub fn needs_cleanup(&self) -> bool {
        !self.files.is_empty()
    }
    pub fn from_parts(
        project: String,
        environment: String,
        vars: Vec<(String, SecretValue)>,
        inherited: Vec<String>,
    ) -> Self {
        let injected: Vec<String> = vars.iter().map(|(k, _)| k.clone()).collect();
        let inherited = inherited
            .into_iter()
            .filter(|k| !injected.contains(k))
            .collect();
        RunPlan {
            project,
            environment,
            injected,
            skipped_brokered: vec![],
            skipped_optional_missing: vec![],
            inherited,
            as_files: vec![],
            vars,
            files: vec![],
        }
    }
}

/// The private files of one run: a 0700 directory with one 0600 file per `as: file` key.
/// Dropping it overwrites and removes them.
pub struct RunFiles {
    dir: Option<std::path::PathBuf>,
    paths: Vec<(String, std::path::PathBuf)>,
}

impl RunFiles {
    fn create(files: &[(String, SecretValue)]) -> Result<Self> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        if files.is_empty() {
            return Ok(Self {
                dir: None,
                paths: vec![],
            });
        }
        let dir = std::env::temp_dir().join(format!("aegis-run-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| crate::error::io_ctx(e, "cannot create", &dir))?;
        let mut out = Self {
            dir: Some(dir.clone()),
            paths: vec![],
        };
        for (i, (key, v)) in files.iter().enumerate() {
            // The key names a variable, not a path: never use it in the file name.
            let p = dir.join(format!("{i}.secret"));
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&p)
                .map_err(|e| crate::error::io_ctx(e, "cannot create", &p))?;
            out.paths.push((key.clone(), p.clone()));
            f.write_all(v.expose())
                .and_then(|_| f.sync_all())
                .map_err(|e| crate::error::io_ctx(e, "cannot write", &p))?;
        }
        Ok(out)
    }

    pub fn paths(&self) -> &[(String, std::path::PathBuf)] {
        &self.paths
    }
}

impl Drop for RunFiles {
    fn drop(&mut self) {
        use std::io::Write;
        for (_, p) in &self.paths {
            if let Ok(m) = std::fs::symlink_metadata(p)
                && m.is_file()
            {
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p) {
                    let _ = f.write_all(&vec![0u8; m.len() as usize]);
                    let _ = f.sync_all();
                }
                let _ = std::fs::remove_file(p);
            }
        }
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_dir(d);
        }
    }
}

fn build_command(plan: &RunPlan, argv: &[String]) -> Result<(std::process::Command, RunFiles)> {
    let files = RunFiles::create(&plan.files)?;
    let mut cmd = build_env_command(plan, argv)?;
    for (k, p) in files.paths() {
        cmd.env(k, p);
    }
    Ok((cmd, files))
}

fn build_env_command(plan: &RunPlan, argv: &[String]) -> Result<std::process::Command> {
    let (prog, args) = argv
        .split_first()
        .ok_or_else(|| Error::invalid("no command given"))?;
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args);
    cmd.env_clear();
    for k in &plan.inherited {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    for (k, v) in &plan.vars {
        cmd.env(k, v.expose_str().unwrap_or_default());
    }
    cmd.env("AEGIS_PROJECT", &plan.project);
    cmd.env("AEGIS_ENVIRONMENT", &plan.environment);
    Ok(cmd)
}

/// Replace the current process with the command (Unix `execvp`): signals and exit codes
/// are the child's own; nothing is left behind (no temp files). Core dumps are disabled.
pub fn exec(plan: RunPlan, argv: &[String]) -> Result<std::convert::Infallible> {
    use std::os::unix::process::CommandExt;
    crate::paths::set_no_core_dumps();
    if plan.needs_cleanup() {
        return Err(Error::internal(
            "a run with `as: file` entries must be supervised, not exec'd",
        ));
    }
    let mut cmd = build_env_command(&plan, argv)?;
    drop(plan);
    let e = cmd.exec();
    Err(Error::new(
        Code::Io,
        format!("cannot execute {}: {}", argv[0], e.kind()),
    ))
}

/// Spawn and wait (used by tests and by callers that must outlive the child).
pub fn spawn_wait(plan: RunPlan, argv: &[String]) -> Result<i32> {
    let (mut cmd, _files) = build_command(&plan, argv)?;
    drop(plan);
    let status = cmd.status().map_err(|e| {
        Error::new(
            Code::Io,
            format!("cannot execute {}: {}", argv[0], e.kind()),
        )
    })?;
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

static SUPERVISED_CHILD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = SUPERVISED_CHILD.load(std::sync::atomic::Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: kill(2) is async-signal-safe; pid is our own child.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

/// Run the command as a child and stay alive until it exits, for runs that hold resources
/// that must be released afterwards (OpenBao leases). Terminal signals (SIGINT, SIGQUIT)
/// reach the child through the process group and are ignored here; SIGTERM and SIGHUP sent
/// to this process are forwarded to the child. The caller cleans up after this returns.
/// SIGKILL cannot be handled: leases of a killed run stay recorded as outstanding.
pub fn supervise(plan: RunPlan, argv: &[String]) -> Result<i32> {
    use std::os::unix::process::ExitStatusExt;
    crate::paths::set_no_core_dumps();
    let (mut cmd, _files) = build_command(&plan, argv)?;
    drop(plan);
    let mut child = cmd.spawn().map_err(|e| {
        Error::new(
            Code::Io,
            format!("cannot execute {}: {}", argv[0], e.kind()),
        )
    })?;
    SUPERVISED_CHILD.store(child.id() as i32, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: installing process-wide dispositions; the handler only calls kill(2).
    let saved = unsafe {
        let h = forward_signal as *const () as libc::sighandler_t;
        [
            (libc::SIGINT, libc::signal(libc::SIGINT, libc::SIG_IGN)),
            (libc::SIGQUIT, libc::signal(libc::SIGQUIT, libc::SIG_IGN)),
            (libc::SIGTERM, libc::signal(libc::SIGTERM, h)),
            (libc::SIGHUP, libc::signal(libc::SIGHUP, h)),
        ]
    };
    let status = child.wait();
    SUPERVISED_CHILD.store(0, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: restoring the dispositions saved above.
    unsafe {
        for (sig, old) in saved {
            libc::signal(sig, old);
        }
    }
    let status = status.map_err(|e| Error::new(Code::Io, format!("wait failed: {}", e.kind())))?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::resolve;

    #[test]
    fn as_file_entries_get_a_private_file_removed_after_the_run() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("aegis.yaml");
        std::fs::write(
            &p,
            "version: 1\nproject: app\nconfiguration:\n  GOOGLE_APPLICATION_CREDENTIALS: {ref: aegis://app/dev/sa, access: runtime, as: file}\n",
        )
        .unwrap();
        let r = resolve(&p, None).unwrap();
        // Binary and multiline content survives byte for byte.
        let bytes = b"{\"type\":\"service_account\"}\n\x00\xffAEGIS-CANARY-file01".to_vec();
        let b2 = bytes.clone();
        let plan = plan(&r, None, move |_| Ok(SecretValue::new(b2.clone()))).unwrap();
        assert_eq!(plan.as_files, vec!["GOOGLE_APPLICATION_CREDENTIALS"]);
        assert!(plan.needs_cleanup());
        assert!(!serde_json::to_string(&plan).unwrap().contains("CANARY"));
        let out = t.path().join("out");
        let script = format!(
            "cp \"$GOOGLE_APPLICATION_CREDENTIALS\" {o}.copy; stat -f %Lp \"$GOOGLE_APPLICATION_CREDENTIALS\" > {o}.mode 2>/dev/null || stat -c %a \"$GOOGLE_APPLICATION_CREDENTIALS\" > {o}.mode; echo \"$GOOGLE_APPLICATION_CREDENTIALS\" > {o}.path",
            o = out.display()
        );
        let code = spawn_wait(plan, &["/bin/sh".into(), "-c".into(), script]).unwrap();
        assert_eq!(code, 0);
        assert_eq!(std::fs::read(out.with_extension("copy")).unwrap(), bytes);
        assert_eq!(
            std::fs::read_to_string(out.with_extension("mode"))
                .unwrap()
                .trim(),
            "600"
        );
        let path = std::fs::read_to_string(out.with_extension("path")).unwrap();
        let path = std::path::Path::new(path.trim());
        assert!(!path.exists(), "the file is removed when the run ends");
        assert!(!path.parent().unwrap().exists(), "and so is its directory");
    }

    #[test]
    fn exec_refuses_runs_that_need_cleanup() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("aegis.yaml");
        std::fs::write(
            &p,
            "version: 1\nproject: app\nconfiguration:\n  K: {ref: aegis://app/dev/k, access: runtime, as: file}\n",
        )
        .unwrap();
        let r = resolve(&p, None).unwrap();
        let plan = plan(&r, None, |_| Ok(SecretValue::from_str_value("x"))).unwrap();
        assert!(exec(plan, &["/usr/bin/true".into()]).is_err());
    }

    #[test]
    fn run_injects_only_authorized() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("aegis.yaml");
        std::fs::write(
            &p,
            "version: 1\nproject: app\nconfiguration:\n  APP_ENV: {value: development}\n  DB_URL: {ref: aegis://app/dev/db, access: runtime}\n  GEMINI_API_KEY: {ref: aegis://shared/dev/gemini, access: brokered, service: gemini}\n",
        )
        .unwrap();
        let r = resolve(&p, None).unwrap();
        let mut fetched = vec![];
        let plan = plan(&r, None, |rf| {
            fetched.push(rf.to_string());
            Ok(SecretValue::from_str_value("AEGIS-CANARY-db00000001"))
        })
        .unwrap();
        assert_eq!(plan.injected, vec!["APP_ENV", "DB_URL"]);
        assert_eq!(plan.skipped_brokered, vec!["GEMINI_API_KEY"]);
        assert_eq!(fetched, vec!["aegis://app/development/db"]);
        assert!(!serde_json::to_string(&plan).unwrap().contains("CANARY"));
        // child sees injected values, not the parent's arbitrary env
        let out = t.path().join("out.txt");
        let code = spawn_wait(
            plan,
            &[
                "/bin/sh".into(),
                "-c".into(),
                format!("env > {}", out.display()),
            ],
        )
        .unwrap();
        assert_eq!(code, 0);
        let env = std::fs::read_to_string(out).unwrap();
        assert!(env.contains("DB_URL=AEGIS-CANARY-db00000001"));
        assert!(!env.contains("GEMINI_API_KEY"));
        assert!(!env.contains("CARGO_PKG_NAME")); // parent env cleared
    }

    #[test]
    fn run_no_shell() {
        // argv goes straight to execvp: shell metacharacters reach the child verbatim
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("argv.txt");
        let r = Resolved {
            project: "p".into(),
            environment: "development".into(),
            manifest: "-".into(),
            entries: vec![],
            issues: vec![],
        };
        let plan = plan(&r, None, |_| unreachable!()).unwrap();
        let script = format!("printf '%s' \"$1\" > {}", out.display());
        let code = spawn_wait(
            plan,
            &[
                "/bin/sh".into(),
                "-c".into(),
                script,
                "sh".into(),
                "$(touch pwned); `id` | ; && $HOME".into(),
            ],
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "$(touch pwned); `id` | ; && $HOME"
        );
        assert!(!std::path::Path::new("pwned").exists());
    }

    #[test]
    fn supervised_runs_forward_exit_codes_and_sigterm() {
        let plan = RunPlan::from_parts("p".into(), "development".into(), vec![], vec![]);
        assert_eq!(
            supervise(plan, &["/bin/sh".into(), "-c".into(), "exit 5".into()]).unwrap(),
            5
        );
        // The child is killed by SIGTERM sent to it: 128 + 15.
        let plan = RunPlan::from_parts("p".into(), "development".into(), vec![], vec![]);
        assert_eq!(
            supervise(
                plan,
                &["/bin/sh".into(), "-c".into(), "kill -TERM $$".into()]
            )
            .unwrap(),
            143
        );
    }

    #[test]
    fn exit_codes_propagate() {
        let r = Resolved {
            project: "p".into(),
            environment: "development".into(),
            manifest: "-".into(),
            entries: vec![],
            issues: vec![],
        };
        let plan = plan(&r, None, |_| unreachable!()).unwrap();
        assert_eq!(
            spawn_wait(plan, &["/bin/sh".into(), "-c".into(), "exit 7".into()]).unwrap(),
            7
        );
    }

    #[test]
    fn guard_logic() {
        let p = Profile {
            command: Some(vec!["pytest".into()]),
            allow_agents: true,
            ..Default::default()
        };
        // markers depend on the test environment; only assert the pure branches
        if agent_markers_present().is_empty() {
            assert!(check_agent_guard(None, &["env".into()]).is_ok());
        } else {
            assert!(check_agent_guard(None, &["env".into()]).is_err());
            assert!(check_agent_guard(Some(&p), &["pytest".into()]).is_ok());
            assert!(check_agent_guard(Some(&p), &["env".into()]).is_err());
        }
    }
}
