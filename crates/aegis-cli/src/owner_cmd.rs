//! `aegis owner`: the owner's side of the owner plane (ADR 0019), and the custodian's key
//! enrollment.
//!
//! The presence key is handled by `aegis-presence` (macOS, Secure Enclave): this binary
//! never sees the private key. It hands the helper the challenge and the custodian's
//! description of the request; the helper asks for Touch ID and returns the signature.

use crate::Ctx;
use crate::cli::OwnerCmd;
use crate::setup::{custodian_command, exe, require_custodian};
use aegis_core::Result;
use aegis_core::audit::{self, Actor};
use aegis_core::error::{Code, Error};
use aegis_core::fleet;
use aegis_core::grants::ALL_PROJECTS;
use aegis_core::owner::{self, KeyKind};
use aegis_core::owner_api::{FillItem, MAX_FILL, Req, ValuePurpose};
use aegis_core::registry::Registry;
use aegis_gateway::client::OwnerClient;
use base64::Engine;
use serde_json::json;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn key_file() -> Result<PathBuf> {
    aegis_core::owner_client::key_file().map_err(|m| Error::new(Code::Io, m))
}

fn owner_socket() -> PathBuf {
    aegis_core::owner_client::owner_socket()
}

/// The presence helper: `AEGIS_PRESENCE_HELPER`, or `aegis-presence` next to this binary.
fn helper() -> Result<PathBuf> {
    aegis_core::owner_client::presence_helper(exe().ok().as_deref()).ok_or_else(|| {
        Error::new(
            Code::Unsupported,
            "the presence helper (aegis-presence) is not installed next to aegis",
        )
        .with_hint(
            "the macOS release archive ships it; presence keys need a Mac with a Secure Enclave",
        )
    })
}

/// Sign through the helper, which prompts for Touch ID with `summary` as the reason.
pub(crate) fn sign(message: &str, summary: &str) -> std::result::Result<String, String> {
    let h = helper().map_err(|e| e.message)?;
    let key = key_file().map_err(|e| e.message)?;
    aegis_core::owner_client::helper_sign(&h, &key, message, summary)
}

fn client() -> Result<OwnerClient> {
    let s = owner_socket();
    if !s.exists() {
        return Err(Error::new(
            Code::NotInitialized,
            format!("no owner plane at {}", s.display()),
        )
        .with_hint("sudo aegis isolation setup --apply (it serves the owner plane for you)"));
    }
    let mut c = OwnerClient::new(s);
    c.login(&sign).map_err(Error::denied)?;
    Ok(c)
}

pub(crate) fn plane_err(m: String) -> Error {
    if crate::setup::is_unknown_request(&m) {
        crate::setup::old_gateway()
    } else {
        Error::new(Code::Denied, m)
    }
}

/// The owner plane, if this machine serves one and this user has a presence key; the caller
/// has another way otherwise.
pub(crate) fn client_if_enrolled() -> Result<Option<OwnerClient>> {
    if owner_socket().exists() && key_file()?.exists() && helper().is_ok() {
        client().map(Some)
    } else {
        Ok(None)
    }
}

/// The owner's requests, wherever the vault is: over the owner plane, or directly in this
/// user's own vault, where there is no boundary to cross.
enum Owner<'a> {
    Plane(OwnerClient),
    Local(&'a Ctx),
}

impl<'a> Owner<'a> {
    fn open(ctx: &'a Ctx) -> Result<Self> {
        let named_plane = std::env::var_os("AEGIS_OWNER_SOCKET").is_some_and(|v| !v.is_empty());
        if ctx.home.is_initialized() && !named_plane {
            ctx.reg()?;
            Ok(Owner::Local(ctx))
        } else {
            client().map(Owner::Plane)
        }
    }

    fn call(&self, req: Req) -> Result<serde_json::Value> {
        match self {
            Owner::Plane(c) => c.call(req, &sign).map_err(plane_err),
            Owner::Local(ctx) => {
                aegis_core::owner_api::dispatch(&ctx.home, req, aegis_core::admin::Via::Cli)
                    .map_err(|m| Error::new(Code::Denied, m))
            }
        }
    }
}

/// The manifest found from here, resolved for `env`; none is not an error.
fn local_manifest(env: Option<&str>) -> Result<Option<aegis_core::manifest::Resolved>> {
    aegis_core::manifest::find_manifest(&std::env::current_dir()?)
        .map(|p| aegis_core::manifest::resolve(&p, env))
        .transpose()
}

fn refs_of(r: &aegis_core::manifest::Resolved) -> Vec<(String, String)> {
    r.entries
        .iter()
        .filter_map(|e| match &e.resolution {
            aegis_core::manifest::Resolution::Ref { reference, .. } => {
                Some((e.key.clone(), reference.clone()))
            }
            _ => None,
        })
        .collect()
}

fn requests_of(owner: &Owner) -> Result<Vec<aegis_core::session::AccessRequest>> {
    serde_json::from_value(owner.call(Req::Requests {})?)
        .map_err(|_| Error::internal("unexpected answer to the list of requests"))
}

/// A value `owner fill` looks for: its reference, the variable that needs it here (if any)
/// and why it is asked for.
struct Wanted {
    reference: String,
    key: Option<String>,
    why: String,
}

/// `aegis owner fill`: every missing value, typed without echo or taken from a dotenv file,
/// stored together with one confirmation.
fn fill(ctx: &Ctx, only: &[String], from: Option<&Path>, yes: bool) -> Result<i32> {
    aegis_core::admin::require_human("aegis owner fill")?;
    if from.is_none() && !std::io::stdin().is_terminal() {
        return Err(
            Error::invalid("`owner fill` asks for each value at a terminal").with_hint(
                "from a file: --from .env; one value from a pipe: aegis owner put <REF>",
            ),
        );
    }
    let declared = local_manifest(None)?
        .as_ref()
        .map(refs_of)
        .unwrap_or_default();
    let key_of = |r: &str| {
        declared
            .iter()
            .find(|(_, d)| d == r)
            .map(|(k, _)| k.clone())
    };
    let mut wanted: Vec<Wanted> = vec![];
    for o in only {
        let reference = if o.contains("://") {
            aegis_core::manifest::normalize_ref(o)?
        } else {
            let found = declared.iter().find(|(k, _)| k == o);
            found.map(|(_, r)| r.clone()).ok_or_else(|| {
                Error::not_found(format!("no aegis.yaml found from here refers to {o}"))
            })?
        };
        wanted.push(Wanted {
            key: key_of(&reference),
            reference,
            why: "you named it".into(),
        });
    }
    let owner = Owner::open(ctx)?;
    if only.is_empty() {
        for q in requests_of(&owner)? {
            if q.status == "pending"
                && q.operation == "secret.write"
                && !wanted.iter().any(|w| w.reference == q.target)
            {
                let why = q.reason.as_deref().unwrap_or("no reason given");
                wanted.push(Wanted {
                    key: key_of(&q.target),
                    why: format!("asked by {}: {}", q.principal, crate::human::printable(why)),
                    reference: q.target,
                });
            }
        }
        let stored = fleet::stored_refs(&owner.call(Req::Secrets { provider: None })?);
        for (key, r) in &declared {
            if !stored.contains(r) && !wanted.iter().any(|w| w.reference == *r) {
                wanted.push(Wanted {
                    reference: r.clone(),
                    key: Some(key.clone()),
                    why: format!("{key} in aegis.yaml"),
                });
            }
        }
    }
    if wanted.is_empty() {
        eprintln!("nothing is missing");
        return Ok(0);
    }
    let items = match from {
        Some(path) => values_from(path, &wanted, yes)?,
        None => typed_values(&wanted)?,
    };
    if items.is_empty() {
        eprintln!("nothing was stored");
        return Ok(0);
    }
    let v = owner.call(Req::SecretFill {
        items,
        allow_all: None,
    })?;
    ctx.emit(&v, |v| {
        for s in v["stored"].as_array().into_iter().flatten() {
            println!(
                "stored {} (version {})",
                s["ref"].as_str().unwrap_or(""),
                s["version"]
            );
        }
    })?;
    Ok(0)
}

fn typed_values(wanted: &[Wanted]) -> Result<Vec<FillItem>> {
    eprintln!("Paste each value (it is not shown); Enter alone skips it.");
    let mut items = vec![];
    for (i, w) in wanted.iter().enumerate() {
        let v = zeroize::Zeroizing::new(
            rpassword::prompt_password(format!(
                "{}/{} {}  ({}): ",
                i + 1,
                wanted.len(),
                w.reference,
                w.why
            ))
            .map_err(|e| {
                Error::new(Code::Io, format!("cannot read from terminal: {}", e.kind()))
            })?,
        );
        if !v.trim().is_empty() {
            items.push(FillItem::new(
                &w.reference,
                &aegis_core::secret::SecretValue::from_str_value(v.trim()),
            ));
        }
    }
    Ok(items)
}

/// The missing values a dotenv file has. Only literal values count: placeholders and
/// references to other stores are not credentials.
fn values_from(path: &Path, wanted: &[Wanted], yes: bool) -> Result<Vec<FillItem>> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let held = fleet::read_env_file(path)?;
    let mut items = vec![];
    let mut absent = vec![];
    for w in wanted {
        let Some(key) = &w.key else {
            absent.push(w.reference.as_str());
            continue;
        };
        match held.get(key) {
            Some(v) if v.expose_str().is_some_and(fleet::looks_production) => {
                eprintln!("  {key} left out: {}", fleet::Skip::LooksProduction.why());
            }
            Some(v) => {
                eprintln!("  {key} -> {}", w.reference);
                items.push(FillItem::new(&w.reference, v));
            }
            None => absent.push(key.as_str()),
        }
    }
    if !absent.is_empty() {
        eprintln!("not in {name}: {}", absent.join(", "));
    }
    if !items.is_empty() {
        crate::confirm(
            &format!(
                "Store these {} values? Agents of an allowed project can use them, so none may be production's",
                items.len()
            ),
            yes,
        )?;
    }
    Ok(items)
}

fn every(project: &str) -> &str {
    match project {
        ALL_PROJECTS => "every project",
        p => p,
    }
}

/// `aegis owner setup`: every project under a directory, with one confirmation.
fn setup(
    ctx: &Ctx,
    dir: Option<PathBuf>,
    skip: &[String],
    dry_run: bool,
    no_allow: bool,
    yes: bool,
) -> Result<i32> {
    const ENV: &str = "development";
    if !dry_run {
        aegis_core::admin::require_human("aegis owner setup")?;
    }
    let dir = match dir {
        Some(d) => d,
        None => std::env::current_dir()?,
    };
    eprintln!("looking at the projects under {}…", dir.display());
    let mut f = fleet::prepare(&dir, ENV)?;
    if f.projects.is_empty() {
        return Err(Error::not_found(format!(
            "no project under {} names a credential",
            dir.display()
        )));
    }
    let base = std::fs::canonicalize(&dir)?;
    let name_of = |p: &fleet::Project| match p.dir.strip_prefix(&base) {
        Ok(rel) if !rel.as_os_str().is_empty() => rel.display().to_string(),
        _ => p.project.clone(),
    };
    for s in skip {
        let s = s.trim_end_matches('/');
        let named: Vec<PathBuf> = f
            .projects
            .iter()
            .filter(|p| name_of(p) == s || p.project == s || p.dir.ends_with(s))
            .map(|p| p.dir.clone())
            .collect();
        // A typo here would store what the owner wanted to keep out.
        if named.is_empty() {
            return Err(Error::not_found(format!(
                "--skip {s}: no such project under {}",
                dir.display()
            ))
            .with_hint("`--dry-run` lists them"));
        }
        for d in &named {
            f.leave_out(d, true);
        }
    }
    // A dry run asks nobody for anything, so it cannot say what is stored already.
    let owner = (!dry_run).then(|| Owner::open(ctx)).transpose()?;
    let (stored, allowed) = match &owner {
        None => Default::default(),
        Some(o) => (
            fleet::stored_refs(&o.call(Req::Secrets { provider: None })?),
            o.call(Req::ProjectGrants {})?
                .as_array()
                .into_iter()
                .flatten()
                .any(|g| g["project"] == ALL_PROJECTS && g["environment"] == ENV),
        ),
    };
    let items = f.items(&stored);
    for p in &f.projects {
        let name = name_of(p);
        if f.is_left_out(&p.dir) {
            eprintln!("{name}: left out");
            continue;
        }
        if let Some(e) = &p.error {
            eprintln!("{name}: left alone: {e}");
            continue;
        }
        let new: Vec<&str> = p
            .found
            .iter()
            .filter(|k| !stored.contains(&p.refs[*k]))
            .map(String::as_str)
            .collect();
        eprintln!(
            "{name}{}: {} reference(s)",
            if p.creates_manifest {
                " (new aegis.yaml)"
            } else {
                ""
            },
            p.refs.len()
        );
        if !new.is_empty() {
            eprintln!("  to store: {}", new.join(", "));
        }
        for (k, s) in p
            .skipped
            .iter()
            .filter(|(k, _)| !stored.contains(&p.refs[*k]))
        {
            eprintln!("  not taken: {k} ({})", s.why());
        }
    }
    let allow = !no_allow && !allowed;
    let summary = json!({
        "projects": f.chosen().collect::<Vec<_>>(),
        "manifests": f.new_manifests(),
        "values": items.len(),
        "allow_all": allow,
    });
    if dry_run {
        return ctx
            .emit(&json!({"dry_run": true, "plan": summary}), |_| {
                println!(
                    "would write {} aegis.yaml and store {} value(s); nothing was changed",
                    f.new_manifests(),
                    items.len()
                )
            })
            .map(|_| 0);
    }
    if items.len() > MAX_FILL {
        return Err(Error::invalid(format!(
            "{} values are too many for one confirmation (at most {MAX_FILL})",
            items.len()
        ))
        .with_hint("give a directory with fewer projects"));
    }
    if items.is_empty() && f.new_manifests() == 0 && !allow {
        eprintln!("nothing is new");
        return Ok(0);
    }
    eprintln!();
    eprintln!(
        "This writes {} aegis.yaml and stores {} value(s) from local .env files.",
        f.new_manifests(),
        items.len()
    );
    if allow {
        eprintln!(
            "Agents on this machine will be able to run commands with, and so read, the {ENV}"
        );
        eprintln!(
            "values of every project, those you create later included; never those stored as production."
        );
        eprintln!("Withdraw it with `aegis owner disallow --all`.");
    }
    if !items.is_empty() {
        eprintln!("AEGIS cannot tell a production credential that does not say so: leave out the");
        eprintln!("projects whose .env has them with --skip <project>.");
    }
    crate::confirm("Go on?", yes)?;
    let owner = owner.ok_or_else(|| Error::internal("no owner"))?;
    let stored_now = items.len();
    if !items.is_empty() {
        owner.call(Req::SecretFill {
            items,
            allow_all: allow.then(|| ENV.to_string()),
        })?;
    } else if allow {
        owner.call(Req::ProjectAllow {
            project: ALL_PROJECTS.into(),
            environment: ENV.into(),
            namespaces: vec![],
        })?;
    }
    // After the confirmation, so that refusing it leaves the projects as they were.
    let (written, failed) = f.write_manifests();
    for e in &failed {
        eprintln!("error: {e}");
    }
    ctx.emit(
        &json!({"plan": summary, "written": written, "failed": failed}),
        |_| {
            println!(
                "stored {stored_now} value(s), wrote {} aegis.yaml",
                written.len()
            );
            if !written.is_empty() {
                println!("review and commit each aegis.yaml: it has references, no values");
            }
            println!("type the values that no file has with `aegis owner fill`, in the project");
        },
    )?;
    Ok(if failed.is_empty() { 0 } else { 1 })
}

/// `aegis owner allow --all`.
fn allow_all(ctx: &Ctx, env: String, yes: bool) -> Result<i32> {
    aegis_core::admin::require_human("aegis owner allow")?;
    eprintln!("Agents on this machine will be able to run commands with, and so read, the {env}");
    eprintln!(
        "values of every project, those you create later included; never those stored as production."
    );
    eprintln!("Withdraw it with `aegis owner disallow --all`.");
    crate::confirm("Allow it?", yes)?;
    let v = Owner::open(ctx)?.call(Req::ProjectAllow {
        project: ALL_PROJECTS.into(),
        environment: env,
        namespaces: vec![],
    })?;
    ctx.emit(&v, |v| {
        println!(
            "allowed: agents can run `aegis run -- <command>` in every project ({})",
            v["environment"].as_str().unwrap_or("")
        )
    })?;
    Ok(0)
}

/// `aegis owner allow`: which project, and which other namespaces its manifest needs.
fn allow(
    ctx: &Ctx,
    project: Option<String>,
    env: String,
    mut share: Vec<String>,
    yes: bool,
) -> Result<i32> {
    aegis_core::admin::require_human("aegis owner allow")?;
    let mut keys = 0;
    let project = match project {
        Some(p) => p,
        None => {
            let m = local_manifest(Some(&env))?.ok_or_else(|| {
                Error::not_found("no aegis.yaml found in this directory or its parents")
                    .with_hint("create it with `aegis project init`, or name the project")
            })?;
            for (_, r) in refs_of(&m) {
                keys += 1;
                let ns = aegis_core::manifest::parse_ref(&r)?.namespace;
                if ns != m.project && !share.contains(&ns) {
                    share.push(ns);
                }
            }
            m.project
        }
    };
    eprintln!("Agents on this machine will be able to run commands with, and so read:");
    eprintln!(
        "  the {env} values of {project}{}",
        match keys {
            0 => String::new(),
            n => format!(" ({n} in its aegis.yaml)"),
        }
    );
    for ns in &share {
        eprintln!("  the {env} values of namespace {ns}, which {project} uses");
    }
    eprintln!(
        "Never those stored as production. Withdraw it with `aegis owner disallow {project}`."
    );
    crate::confirm("Allow it?", yes)?;
    let v = Owner::open(ctx)?.call(Req::ProjectAllow {
        project: project.clone(),
        environment: env,
        namespaces: share,
    })?;
    ctx.emit(&v, |v| {
        println!(
            "allowed: agents can run `aegis run -- <command>` in {project} ({})",
            v["environment"].as_str().unwrap_or("")
        )
    })?;
    Ok(0)
}

pub fn cmd_owner(ctx: &Ctx, c: OwnerCmd) -> Result<i32> {
    let json_out = ctx.json;
    let emit = |v: serde_json::Value, human: &dyn Fn()| {
        if json_out {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        } else {
            human();
        }
    };
    match c {
        OwnerCmd::Init { label } => {
            aegis_core::admin::require_human("aegis owner init")?;
            require_custodian()?;
            let key = key_file()?;
            if key.exists() {
                return Err(Error::conflict(format!("{} already exists", key.display()))
                    .with_hint("revoke the old key with `aegis admin owner revoke <id>` and remove the file to start over"));
            }
            let out = Command::new(helper()?)
                .arg("create")
                .arg(&key)
                .output()
                .map_err(|e| {
                    Error::new(
                        Code::Io,
                        format!("cannot run the presence helper: {}", e.kind()),
                    )
                })?;
            if !out.status.success() {
                return Err(Error::new(
                    Code::Io,
                    format!(
                        "presence helper: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                ));
            }
            let public = String::from_utf8_lossy(&out.stdout).trim().to_string();
            eprintln!(
                "presence key created in {}; enrolling it with the custodian (sudo)",
                key.display()
            );
            let mut cmd = custodian_command(&crate::setup::custodian_bin()?);
            cmd.args([
                "owner",
                "register",
                "--public-key",
                &public,
                "--kind",
                "secure_enclave",
            ]);
            if let Some(l) = &label {
                cmd.args(["--label", l]);
            }
            let st = cmd
                .status()
                .map_err(|e| Error::new(Code::Io, format!("cannot run sudo: {e}")))?;
            if !st.success() {
                return Err(Error::new(Code::Io, "enrollment failed").with_hint(format!(
                    "enroll it yourself: aegis admin owner register --public-key {public}"
                )));
            }
            emit(
                json!({"key_file": key, "public_key": public, "enrolled": true}),
                &|| println!("enrolled; `aegis owner status` checks the owner plane"),
            );
        }
        OwnerCmd::Register {
            public_key,
            kind,
            label,
        } => {
            aegis_core::admin::require_human("aegis owner register")?;
            let kind = KeyKind::parse(&kind)
                .ok_or_else(|| Error::invalid("kind must be secure_enclave or software"))?;
            let home = aegis_core::paths::AegisHome::resolve(None)?;
            let reg = Registry::open(&home)?;
            let k = owner::enroll(&reg, &public_key, kind, label.as_deref())?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "owner.key.enroll",
                Some(&k.id),
                "ok",
                json!({"kind": k.kind}),
            );
            if kind == KeyKind::Software {
                eprintln!(
                    "warning: a software key proves nothing about presence; use it for tests only"
                );
            }
            emit(serde_json::to_value(&k).unwrap_or_default(), &|| {
                println!("enrolled owner key {} ({})", k.id, k.kind)
            });
        }
        OwnerCmd::Keys => {
            let home = aegis_core::paths::AegisHome::resolve(None)?;
            let reg = Registry::open_read_only(&home)?;
            let k = owner::keys(&reg)?;
            emit(serde_json::to_value(&k).unwrap_or_default(), &|| {
                for x in &k {
                    println!(
                        "{}  {}  {}  {}",
                        x.id,
                        x.kind,
                        x.enrolled_at,
                        if x.revoked_at.is_some() {
                            "revoked"
                        } else {
                            "active"
                        }
                    );
                }
            });
        }
        OwnerCmd::Revoke { id } => {
            aegis_core::admin::require_human("aegis owner revoke")?;
            let home = aegis_core::paths::AegisHome::resolve(None)?;
            let reg = Registry::open(&home)?;
            owner::revoke_key(&reg, &id)?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "owner.key.revoke",
                Some(&id),
                "ok",
                json!({}),
            );
            emit(json!({"revoked": id}), &|| println!("revoked {id}"));
        }
        OwnerCmd::Status => {
            let s = owner_socket();
            let hello = if s.exists() {
                OwnerClient::new(&s).hello().map_err(plane_err)?
            } else {
                json!({"owner_plane": false})
            };
            let key = key_file()?;
            let v = json!({
                "socket": s,
                "plane": hello,
                "key_file": key,
                "key_file_present": key.exists(),
                "helper": helper().ok(),
            });
            emit(v.clone(), &|| {
                println!(
                    "owner plane: {}",
                    if hello["owner_plane"] == true {
                        s.display().to_string()
                    } else {
                        "not available".into()
                    }
                );
                println!("enrolled presence keys: {}", hello["presence_keys"]);
                println!(
                    "presence key file: {}",
                    if key.exists() {
                        key.display().to_string()
                    } else {
                        "none (aegis owner init)".into()
                    }
                );
            });
        }
        OwnerCmd::Reveal {
            reference,
            at_version,
        } => {
            aegis_core::admin::require_human("aegis owner reveal")?;
            if !std::io::stdout().is_terminal() || json_out {
                return Err(Error::denied("`owner reveal` prints only to a terminal")
                    .with_hint("use `aegis owner copy`"));
            }
            let c = client()?;
            let v = c
                .call(
                    Req::SecretValue {
                        reference,
                        version: at_version,
                        purpose: ValuePurpose::Reveal,
                    },
                    &sign,
                )
                .map_err(plane_err)?;
            let bytes = zeroize::Zeroizing::new(
                B64.decode(v["value_b64"].as_str().unwrap_or(""))
                    .map_err(|_| Error::internal("bad value encoding"))?,
            );
            let text = std::str::from_utf8(&bytes)
                .ok()
                .filter(|s| !s.contains('\0'))
                .ok_or_else(|| Error::invalid("binary values are not printed"))?;
            let mut out = std::io::stdout().lock();
            out.write_all(text.as_bytes())?;
            if !text.ends_with('\n') {
                out.write_all(b"\n")?;
            }
        }
        OwnerCmd::Copy {
            reference,
            at_version,
            clear_after,
        } => {
            aegis_core::admin::require_human("aegis owner copy")?;
            let c = client()?;
            let v = c
                .call(
                    Req::SecretValue {
                        reference: reference.clone(),
                        version: at_version,
                        purpose: ValuePurpose::Copy,
                    },
                    &sign,
                )
                .map_err(plane_err)?;
            let value = aegis_core::secret::SecretValue::new(
                B64.decode(v["value_b64"].as_str().unwrap_or(""))
                    .map_err(|_| Error::internal("bad value encoding"))?,
            );
            let copied =
                aegis_core::clipboard::copy(&value, std::time::Duration::from_secs(clear_after))?;
            drop(value);
            eprintln!(
                "copied {reference}; the clipboard is cleared in {clear_after}s (Ctrl-C clears it now)"
            );
            let outcome = copied.wait_and_clear(crate::interrupted)?;
            emit(json!({"ref": reference, "clipboard": outcome}), &|| {
                println!("clipboard {outcome:?}")
            });
        }
        OwnerCmd::Put {
            reference,
            secret_type,
            from_file,
            description,
        } => {
            aegis_core::admin::require_human("aegis owner put")?;
            let ty = secret_type
                .as_deref()
                .map(|t| {
                    aegis_core::secret_type::SecretType::parse(t)
                        .ok_or_else(|| Error::invalid(format!("unknown type '{t}'")))
                })
                .transpose()?
                .unwrap_or_default();
            let bytes = match from_file {
                Some(p) => {
                    let mut f = aegis_core::paths::open_nofollow(&p)
                        .map_err(|e| aegis_core::error::io_ctx(e, "cannot open", &p))?;
                    let mut b = zeroize::Zeroizing::new(Vec::new());
                    (&mut f).take(ty.max_len() as u64 + 1).read_to_end(&mut b)?;
                    b
                }
                None => {
                    if !std::io::stdin().is_terminal() {
                        let mut b = zeroize::Zeroizing::new(Vec::new());
                        std::io::stdin()
                            .take(ty.max_len() as u64 + 1)
                            .read_to_end(&mut b)?;
                        if !ty.is_file_like() && b.last() == Some(&b'\n') {
                            b.pop();
                        }
                        b
                    } else {
                        let v = zeroize::Zeroizing::new(
                            rpassword::prompt_password(format!("Value for {reference}: "))
                                .map_err(|e| {
                                    Error::new(
                                        Code::Io,
                                        format!("cannot read from terminal: {}", e.kind()),
                                    )
                                })?,
                        );
                        zeroize::Zeroizing::new(v.as_bytes().to_vec())
                    }
                }
            };
            let c = client()?;
            let v = c
                .call(
                    Req::SecretPut {
                        reference,
                        secret_type: secret_type.clone(),
                        value_b64: B64.encode(&*bytes),
                        description,
                    },
                    &sign,
                )
                .map_err(plane_err)?;
            emit(v.clone(), &|| {
                println!(
                    "stored {} (version {})",
                    v["ref"].as_str().unwrap_or(""),
                    v["version"]
                )
            });
        }
        OwnerCmd::Fill {
            references,
            from,
            yes,
        } => return fill(ctx, &references, from.as_deref(), yes),
        OwnerCmd::Setup {
            dir,
            skip,
            dry_run,
            no_allow,
            yes,
        } => return setup(ctx, dir, &skip, dry_run, no_allow, yes),
        OwnerCmd::Allow {
            all: true,
            env,
            yes,
            ..
        } => return allow_all(ctx, env, yes),
        OwnerCmd::Allow {
            project,
            env,
            share,
            yes,
            ..
        } => return allow(ctx, project, env, share, yes),
        OwnerCmd::Disallow { project, env, .. } => {
            let project = project.unwrap_or_else(|| ALL_PROJECTS.into());
            let v = Owner::open(ctx)?.call(Req::ProjectDisallow {
                project: project.clone(),
                environment: env,
            })?;
            ctx.emit(&v, |_| {
                println!("agents can no longer use the values of {}", every(&project))
            })?;
        }
        OwnerCmd::Allowed => {
            let v = Owner::open(ctx)?.call(Req::ProjectGrants {})?;
            ctx.emit(&v, |v| {
                for g in v.as_array().into_iter().flatten() {
                    let t = |k: &str| g[k].as_str().unwrap_or("");
                    println!(
                        "{} ({}) since {}",
                        every(t("project")),
                        t("environment"),
                        t("granted_at")
                    );
                }
            })?;
        }
        OwnerCmd::Requests { all } => {
            let mut l = requests_of(&Owner::open(ctx)?)?;
            l.retain(|r| all || r.status == "pending");
            ctx.emit(&l, |l| {
                if l.is_empty() {
                    println!("no agent is waiting for anything");
                }
                crate::human::requests(l);
            })?;
        }
        OwnerCmd::Approve { id, ttl } => {
            aegis_core::admin::require_human("aegis owner approve")?;
            let v = Owner::open(ctx)?.call(Req::RequestApprove {
                id: id.clone(),
                ttl_secs: aegis_core::policy::parse_duration(&ttl)?,
            })?;
            ctx.emit(&v, |_| println!("approved {id}"))?;
        }
        OwnerCmd::Deny { id } => {
            let v = Owner::open(ctx)?.call(Req::RequestDeny { id: id.clone() })?;
            ctx.emit(&v, |_| println!("denied {id}"))?;
        }
        OwnerCmd::Run {
            profile,
            project,
            env,
            manifest,
        } => {
            aegis_core::admin::require_human("aegis owner run")?;
            let (project, environment) = run_target(&profile, project, env, manifest)?;
            let c = client()?;
            let mut v = c
                .call(
                    Req::ProfileRun {
                        project: project.clone(),
                        profile,
                        environment: environment.clone(),
                    },
                    &sign,
                )
                .map_err(plane_err)?;
            if let Some(d) = v["directory"].as_str() {
                std::env::set_current_dir(d)
                    .map_err(|e| aegis_core::error::io_ctx(e, "cannot enter", Path::new(d)))?;
            }
            let command: Vec<String> =
                serde_json::from_value(v["command"].take()).unwrap_or_default();
            let inherit: Option<Vec<String>> =
                serde_json::from_value(v["inherit_env"].take()).unwrap_or(None);
            let mut vars = vec![];
            if let Some(serde_json::Value::Object(m)) =
                v.get_mut("vars").map(serde_json::Value::take)
            {
                for (k, val) in m {
                    if let serde_json::Value::String(mut s) = val {
                        vars.push((k, aegis_core::secret::SecretValue::from_str_value(&s)));
                        zeroize::Zeroize::zeroize(&mut s);
                    }
                }
            }
            let plan = aegis_core::runtime::RunPlan::from_parts(
                v["project"].as_str().unwrap_or(&project).to_string(),
                v["environment"]
                    .as_str()
                    .unwrap_or(&environment)
                    .to_string(),
                vars,
                aegis_core::runtime::inherited_names(inherit.as_deref()),
            );
            match aegis_core::runtime::exec(plan, &command)? {}
        }
    }
    Ok(0)
}

/// Project and environment of `aegis owner run`: the flags, else the manifest found from
/// the current directory (its `project`, then the profile's or the manifest's environment).
fn run_target(
    profile: &str,
    project: Option<String>,
    env: Option<String>,
    manifest: Option<PathBuf>,
) -> Result<(String, String)> {
    if let (Some(p), Some(e)) = (&project, &env) {
        return Ok((p.clone(), e.clone()));
    }
    let path = match manifest {
        Some(p) => p,
        None => {
            aegis_core::manifest::find_manifest(&std::env::current_dir()?).ok_or_else(|| {
                Error::not_found("no aegis.yaml found in this directory or its parents")
                    .with_hint("run it from the project, or give --project and --env")
            })?
        }
    };
    let m = aegis_core::manifest::load(&path)?;
    let prof_env = m.profiles.get(profile).and_then(|p| p.environment.clone());
    let environment = env
        .or(prof_env)
        .or(m.environment.clone())
        .ok_or_else(|| Error::invalid("no environment: give --env"))?;
    Ok((project.unwrap_or(m.project), environment))
}
