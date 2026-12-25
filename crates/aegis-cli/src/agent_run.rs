//! What `aegis run` needs when an agent runs it: whose session, which gateway, and the
//! development values of a project the owner allowed (ADR 0024). `aegis project` is here
//! too: the manifest is what makes that run possible.

use crate::cli::ProjectCmd;
use crate::{Ctx, manifest_path, setup};
use aegis_core::Result;
use aegis_core::audit::{self, Actor};
use aegis_core::error::{Code, Error};
use aegis_core::manifest::{Resolution, Resolved};
use aegis_core::registry::model::Access;
use aegis_core::secret::SecretValue;
use aegis_core::session::TOKEN_ENV;
use base64::Engine;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// The agent client this process runs under, by the markers its harness sets.
fn client_of_this_agent() -> Option<&'static str> {
    let m = aegis_core::runtime::agent_markers_present();
    let any = |p: &str| m.iter().any(|k| k.starts_with(p));
    if any("CLAUDE") {
        Some("claude-code")
    } else if any("CODEX_") {
        Some("codex")
    } else {
        None
    }
}

/// The client token files this process could use: its own client's, else every one.
pub fn token_files() -> Vec<PathBuf> {
    let Ok(dir) = setup::config_dir() else {
        return vec![];
    };
    if let Some(c) = client_of_this_agent() {
        let own = dir.join(format!("{c}.token"));
        if own.exists() {
            return vec![own];
        }
    }
    setup::token_clients(&dir)
        .into_iter()
        .map(|c| dir.join(format!("{c}.token")))
        .collect()
}

/// The session token of this agent: `--token-file`, `AEGIS_SESSION_TOKEN`, else the token
/// file `aegis client add` wrote for it.
pub fn token(file: Option<&Path>) -> Result<Zeroizing<String>> {
    if let Some(f) = file {
        return aegis_core::session::read_token_file(f);
    }
    if let Some(t) = std::env::var(TOKEN_ENV).ok().filter(|t| !t.is_empty()) {
        return Ok(Zeroizing::new(t));
    }
    match token_files().as_slice() {
        [one] => aegis_core::session::read_token_file(one),
        [] => Err(
            Error::denied("this agent has no AEGIS session").with_hint(format!(
                "the owner of this machine creates it with `aegis client add {}`",
                client_of_this_agent().unwrap_or("<client>")
            )),
        ),
        many => Err(Error::denied(
            "cannot tell which AEGIS session is this agent's: give --token-file",
        )
        .with_hint(
            many.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
        )),
    }
}

/// The gateway an agent on this machine uses when none was named: separate-user mode's,
/// unless this user has a vault of its own.
pub fn default_gateway(ctx: &Ctx) -> Option<PathBuf> {
    (setup::isolated(ctx.explicit_home) && !ctx.home.is_initialized())
        .then(|| PathBuf::from(setup::LAYOUT.socket))
}

/// The `aegis.yaml` an agent runs with, or how to get one.
fn manifest_for_run(explicit: Option<&Path>) -> Result<PathBuf> {
    manifest_path(explicit).map_err(|e| {
        if e.code == Code::NotFound {
            e.with_hint("create it with `aegis project init` and commit it")
        } else {
            e
        }
    })
}

/// The refs a run injects, once each.
fn runtime_refs(r: &Resolved) -> Vec<String> {
    let mut v: Vec<String> = vec![];
    for e in &r.entries {
        if let Resolution::Ref {
            reference,
            access: Access::Runtime,
            ..
        } = &e.resolution
            && !v.contains(reference)
        {
            v.push(reference.clone());
        }
    }
    v
}

/// Refs of the manifest that have no value yet: an error if the project requires one, a note
/// for the others, which the program will run without.
fn check_missing(r: &Resolved, missing: &[String]) -> Result<()> {
    let (mut required, mut optional) = (vec![], vec![]);
    for e in &r.entries {
        if let Resolution::Ref {
            reference,
            access: Access::Runtime,
            ..
        } = &e.resolution
            && missing.contains(reference)
        {
            if e.required {
                required.push(reference.clone());
            } else {
                optional.push(e.key.as_str());
            }
        }
    }
    if !required.is_empty() {
        return Err(aegis_core::grants::missing_error(&required));
    }
    if !optional.is_empty() {
        eprintln!(
            "aegis: running without {} (no value stored; the owner adds them with `aegis owner fill`)",
            optional.join(", ")
        );
    }
    Ok(())
}

/// `aegis run [--env E] -- <command>` from an agent: any command, with the development
/// values of a project the owner allowed. The manifest comes from this working tree, so a
/// worktree runs with its own; what it may ask for is decided by the custodian.
#[allow(clippy::too_many_arguments)]
pub fn run_project(
    ctx: &Ctx,
    env: Option<&str>,
    project: Option<&str>,
    manifest: Option<&Path>,
    dry_run: bool,
    connect: Option<&Path>,
    token_file: Option<&Path>,
    argv: &[String],
) -> Result<i32> {
    if argv.is_empty() && !dry_run {
        return Err(Error::invalid(
            "no command given: aegis run [--env E] -- <command> [args…]",
        ));
    }
    let path = manifest_for_run(manifest)?;
    let resolved = aegis_core::manifest::resolve(&path, env)?;
    if let Some(err) = resolved.errors().next() {
        return Err(Error::invalid(format!(
            "manifest has errors: {} ({})",
            err.message, err.code
        ))
        .with_hint("run `aegis validate`"));
    }
    let project = project.unwrap_or(&resolved.project);
    let refs = runtime_refs(&resolved);
    let token = token(token_file)?;
    let Some(socket) = connect else {
        return run_project_local(ctx, project, &resolved, &refs, &token, dry_run, argv);
    };
    let v = crate::plane_result(aegis_gateway::client::plane(
        socket,
        &aegis_gateway::PlaneRequest::RunProject {
            session_token: token.to_string(),
            project: project.into(),
            environment: resolved.environment.clone(),
            refs,
        },
        std::time::Duration::from_secs(60),
    ))
    .map_err(|e| {
        // A gateway from before this request existed cannot parse it.
        if crate::setup::is_unknown_request(&e.message) {
            crate::setup::old_gateway()
        } else {
            e
        }
    })?;
    let missing: Vec<String> = serde_json::from_value(v["missing"].clone()).unwrap_or_default();
    check_missing(&resolved, &missing)?;
    let values = values_of(v)?;
    let plan = aegis_core::runtime::plan(&resolved, None, |r| {
        values
            .get(r)
            .cloned()
            .ok_or_else(|| Error::not_found(format!("{r} has no stored value")))
    })?;
    drop(values);
    if dry_run {
        ctx.emit(&plan, crate::human::run_plan)?;
        return Ok(0);
    }
    if plan.needs_cleanup() {
        return aegis_core::runtime::supervise(plan, argv);
    }
    match aegis_core::runtime::exec(plan, argv)? {}
}

fn values_of(mut v: Value) -> Result<BTreeMap<String, SecretValue>> {
    let mut out = BTreeMap::new();
    if let Some(Value::Object(m)) = v.get_mut("values_b64").map(Value::take) {
        for (r, b) in m {
            if let Value::String(mut s) = b {
                let bytes = base64::engine::general_purpose::STANDARD.decode(&s);
                zeroize::Zeroize::zeroize(&mut s);
                let bytes = bytes.map_err(|_| Error::internal("invalid value encoding"))?;
                out.insert(r, SecretValue::new(bytes));
            }
        }
    }
    Ok(out)
}

/// The same run where the vault is this user's own (no custodian): the same checks, then
/// the vault is read here.
fn run_project_local(
    ctx: &Ctx,
    project: &str,
    resolved: &Resolved,
    refs: &[String],
    token: &str,
    dry_run: bool,
    argv: &[String],
) -> Result<i32> {
    let reg = ctx.reg()?;
    crate::refuse_if_isolation_required(&reg)?;
    let s = aegis_core::session::authenticate(&reg, token)?;
    let actor = Actor {
        kind: s.kind,
        name: s.principal.clone(),
        session_id: Some(s.id.clone()),
    };
    let allowed =
        aegis_core::grants::authorize_project_run(&reg, &s, project, &resolved.environment, refs)
            .and_then(|(env, refs)| {
                let (refs, missing) = aegis_core::grants::stored(&reg, &refs)?;
                check_missing(resolved, &missing)?;
                Ok((env, refs))
            });
    let (env, refs) = match allowed {
        Ok(x) => x,
        Err(e) => {
            let _ = audit::record(
                &reg,
                &actor,
                "runtime.inject",
                Some(project),
                "denied",
                json!({"grant": "project", "environment": resolved.environment, "reason": e.message}),
            );
            return Err(e);
        }
    };
    let mut vault = None;
    let mut leases = aegis_core::providers::leases::LeaseRun::new(actor.clone());
    let plan = match aegis_core::runtime::plan(resolved, None, |r| {
        crate::fetch_value(&reg, &mut vault, &ctx.home, &mut leases, dry_run, r)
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
        Some(project),
        "ok",
        json!({"grant": "project", "environment": env, "refs": refs, "dry_run": dry_run}),
    );
    crate::finish_run(ctx, reg, vault, leases, plan, argv, dry_run)
}

// ---------------------------------------------------------------- aegis project

pub fn cmd_project(ctx: &Ctx, c: ProjectCmd) -> Result<i32> {
    use aegis_core::bootstrap;
    let root = |dir: Option<PathBuf>| -> Result<PathBuf> {
        match dir {
            Some(d) => std::fs::canonicalize(&d)
                .map_err(|e| aegis_core::error::io_ctx(e, "cannot open", &d)),
            None => bootstrap::project_root(&std::env::current_dir()?),
        }
    };
    match c {
        ProjectCmd::Init {
            dir,
            name,
            env,
            refs,
            dry_run,
        } => {
            let dir = root(dir)?;
            let refs: BTreeMap<String, String> =
                crate::kv_pairs(&refs, "--ref")?.into_iter().collect();
            let (made, text) = bootstrap::init(&dir, name.as_deref(), &env, &refs, dry_run)?;
            ctx.emit(
                &json!({"written": !dry_run, "project": made, "content": text}),
                |_| {
                    if dry_run {
                        print!("{text}");
                        return;
                    }
                    println!(
                        "wrote {} ({} credential(s) by reference, no values)",
                        made.manifest,
                        made.keys.len()
                    );
                    if !made.left_out.is_empty() {
                        println!(
                            "left without a reference, because their names say production: {}",
                            made.left_out.join(", ")
                        );
                    }
                    println!("review it and commit it; then the owner runs, once:");
                    println!(
                        "  aegis owner allow     agents may use its {} values (--all: every project's)",
                        made.environment
                    );
                    println!("  aegis owner fill      store the missing values (--from .env takes them from a file)");
                },
            )?;
            Ok(0)
        }
        ProjectCmd::Check { dir } => {
            let dir = root(dir)?;
            let c = bootstrap::check(&dir)?;
            ctx.emit(&c, |c| {
                for e in &c.errors {
                    println!("error: {e}");
                }
                match (&c.manifest, c.undeclared.is_empty()) {
                    (_, true) if !c.ok => {}
                    (Some(m), true) => println!("ok: {m} declares every credential the project uses"),
                    (None, true) => println!("ok: no aegis.yaml, and the project names no credentials"),
                    (None, false) => {
                        println!("no aegis.yaml, and the project uses these credentials:");
                    }
                    (Some(m), false) => println!("{m} does not declare:"),
                }
                for f in &c.undeclared {
                    println!("  {}  ({})", f.key, f.files.join(", "));
                }
                if c.manifest.is_none() && !c.undeclared.is_empty() {
                    println!("create it with `aegis project init`");
                } else if !c.undeclared.is_empty() {
                    println!("add each one with `aegis bind <VARIABLE> aegis://<namespace>/development/<name>`, or declare it unmanaged: `<VARIABLE>: {{required: false}}`");
                }
            })?;
            Ok(if c.ok { 0 } else { 1 })
        }
    }
}
