//! Cross-project refs (ADR 0016).
//!
//! A manifest is data from a working tree, which a cloned repository or an agent may have
//! written. Its refs are therefore confined to its own project's namespace: `aegis run`
//! (and profile approval) inject a ref from another namespace only if a human shared that
//! namespace with the project (`aegis secret share <namespace> --with <project>`).
//!
//! Development grants (ADR 0024): the owner says once that agents may use a project's
//! development values (`aegis owner allow`), and `aegis run -- <command>` injects them from
//! then on, in any worktree. The grant names a project and an environment; the refs come
//! with each run and are checked here, one by one.

use crate::error::{Code, Error, Result};
use crate::manifest::parse_ref;
use crate::policy::Request;
use crate::registry::Registry;
use crate::registry::model::normalize_env;
use crate::session::{self, Session};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

pub fn share(reg: &Registry, namespace: &str, project: &str, by: &str) -> Result<()> {
    if !valid_segment(namespace) || !valid_segment(project) {
        return Err(Error::invalid("invalid namespace or project name"));
    }
    if namespace == project {
        return Err(Error::invalid("a project always reaches its own namespace"));
    }
    reg.conn.execute(
        "INSERT INTO namespace_shares(namespace,project,granted_at,granted_by) VALUES(?1,?2,?3,?4)
         ON CONFLICT(namespace,project) DO NOTHING",
        params![namespace, project, crate::paths::now_rfc3339(), by],
    )?;
    Ok(())
}

pub fn unshare(reg: &Registry, namespace: &str, project: &str) -> Result<bool> {
    Ok(reg.conn.execute(
        "DELETE FROM namespace_shares WHERE namespace=?1 AND project=?2",
        params![namespace, project],
    )? > 0)
}

#[derive(Debug, Clone, Serialize)]
pub struct Share {
    pub namespace: String,
    pub project: String,
    pub granted_at: String,
    pub granted_by: String,
}

pub fn list(reg: &Registry) -> Result<Vec<Share>> {
    let mut st = reg.conn.prepare(
        "SELECT namespace,project,granted_at,granted_by FROM namespace_shares ORDER BY namespace, project",
    )?;
    let rows = st
        .query_map([], |r| {
            Ok(Share {
                namespace: r.get(0)?,
                project: r.get(1)?,
                granted_at: r.get(2)?,
                granted_by: r.get(3)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn is_shared(reg: &Registry, namespace: &str, project: &str) -> Result<bool> {
    Ok(reg
        .conn
        .query_row(
            "SELECT 1 FROM namespace_shares WHERE namespace=?1 AND project=?2",
            params![namespace, project],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

/// Refuse refs outside `project`'s namespace that no human shared with it.
pub fn check_refs<'a>(
    reg: &Registry,
    project: &str,
    refs: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let mut foreign: Vec<String> = vec![];
    for r in refs {
        let ns = parse_ref(r)?.namespace;
        if ns != project && !is_shared(reg, &ns, project)? && !foreign.contains(&ns) {
            foreign.push(ns);
        }
    }
    if foreign.is_empty() {
        return Ok(());
    }
    foreign.sort();
    let first = foreign[0].clone();
    Err(Error::denied(format!(
        "project '{project}' refers to secrets of other namespaces that were not shared with it: {}",
        foreign.join(", ")
    ))
    .with_hint(format!(
        "if this is intended: aegis secret share {first} --with {project}"
    )))
}

// ---------------------------------------------------------------- development grants

/// The only environments a grant can name. Staging, production and refs for `any`
/// environment are never handed to agents this way.
pub const GRANTABLE_ENVIRONMENTS: &[&str] = &["development", "local", "test"];

/// The project of a grant that covers every project, those created later included. It is not
/// a valid namespace, so no project can have this name.
pub const ALL_PROJECTS: &str = "*";

/// How many refs one run may ask for.
pub const MAX_RUN_REFS: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct ProjectGrant {
    pub project: String,
    pub environment: String,
    pub granted_at: String,
    pub granted_by: String,
    pub revoked_at: Option<String>,
}

fn grantable(environment: &str) -> Result<String> {
    let env = normalize_env(environment);
    if GRANTABLE_ENVIRONMENTS.contains(&env.as_str()) {
        return Ok(env);
    }
    Err(Error::denied(format!(
        "agents never receive {env} values this way: only {} can be allowed",
        GRANTABLE_ENVIRONMENTS.join(", ")
    ))
    .with_hint("approve a run profile with a pinned command (`aegis profile approve`) or a brokered service instead"))
}

/// Let agents use `project`'s values in `environment` (the caller checked it is a human).
pub fn allow_project(reg: &Registry, project: &str, environment: &str, by: &str) -> Result<()> {
    if project != ALL_PROJECTS && !valid_segment(project) {
        return Err(Error::invalid(format!(
            "'{project}' cannot be a namespace: use the `project` name of its aegis.yaml (a-z, 0-9, '-', '_', '.')"
        )));
    }
    let env = grantable(environment)?;
    reg.conn.execute(
        "INSERT INTO project_grants(project,environment,granted_at,granted_by) VALUES(?1,?2,?3,?4)
         ON CONFLICT(project,environment) DO UPDATE SET
           granted_at=excluded.granted_at, granted_by=excluded.granted_by, revoked_at=NULL
         WHERE revoked_at IS NOT NULL",
        params![project, env, crate::paths::now_rfc3339(), by],
    )?;
    Ok(())
}

/// Withdraw a project's grants (one environment, or all of them). `ALL_PROJECTS` withdraws
/// every grant. While every project is allowed, one of them cannot be withdrawn alone:
/// saying it was would be false.
pub fn disallow_project(reg: &Registry, project: &str, environment: Option<&str>) -> Result<usize> {
    if project != ALL_PROJECTS
        && allowed_projects(reg)?.iter().any(|g| {
            g.project == ALL_PROJECTS
                && environment.is_none_or(|e| normalize_env(e) == g.environment)
        })
    {
        return Err(Error::conflict(format!(
            "every project is allowed, so '{project}' cannot be withdrawn alone"
        ))
        .with_hint("withdraw them all with `aegis owner disallow --all`, then allow the ones you want; or add a `deny` rule for this project to the policy"));
    }
    Ok(reg.conn.execute(
        "UPDATE project_grants SET revoked_at=?1
         WHERE (project=?2 OR ?2=?4) AND (?3 IS NULL OR environment=?3) AND revoked_at IS NULL",
        params![
            crate::paths::now_rfc3339(),
            project,
            environment.map(normalize_env),
            ALL_PROJECTS
        ],
    )?)
}

/// Live grants.
pub fn allowed_projects(reg: &Registry) -> Result<Vec<ProjectGrant>> {
    let mut st = reg.conn.prepare(
        "SELECT project,environment,granted_at,granted_by,revoked_at FROM project_grants
         WHERE revoked_at IS NULL ORDER BY project, environment",
    )?;
    let rows = st
        .query_map([], |r| {
            Ok(ProjectGrant {
                project: r.get(0)?,
                environment: r.get(1)?,
                granted_at: r.get(2)?,
                granted_by: r.get(3)?,
                revoked_at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// The production ref holding the same value as `reference`, if any. A development ref that
/// carries the production credential is production. Connection strings count as credentials
/// however they are classified; other shared values (an account id, an address) do not.
fn production_twin(reg: &Registry, reference: &str) -> Result<Option<String>> {
    Ok(reg
        .conn
        .query_row(
            "SELECT p.ref FROM secrets d JOIN secrets p ON p.fingerprint=d.fingerprint AND p.id<>d.id
             WHERE d.ref=?1 AND d.fingerprint IS NOT NULL
               AND p.environment='production'
               AND (p.classification='credential' OR p.secret_type='connection_string'
                    OR (p.classification='sensitive' AND (p.ref LIKE '%url' OR p.ref LIKE '%uri')))
             ORDER BY p.ref LIMIT 1",
            [reference],
            |r| r.get(0),
        )
        .optional()?)
}

/// May this agent session run a command of its own with these refs of `project`?
///
/// The project name and the refs come from a working tree the agent can edit, so nothing
/// here trusts them: what bounds a run is what the owner decided. Every one of these holds,
/// or nothing is released:
/// * the owner allowed the project in this environment, and it is a development one;
/// * every ref is of that same environment, and of the project's namespace or one shared
///   with it (when the owner allowed every project, any namespace: a run may claim to be any
///   of them, so asking for shares would only look like a limit);
/// * no ref is the credential of a brokered service (the owner chose that agents only use
///   it through the gateway) or holds a value that is also a production credential;
/// * the session's scope covers it and no policy rule denies it. The grant is the owner's
///   explicit decision, so it stands where the policy is merely silent; a `deny` rule wins.
///
/// Returns the normalized environment and refs.
pub fn authorize_project_run(
    reg: &Registry,
    s: &Session,
    project: &str,
    environment: &str,
    refs: &[String],
) -> Result<(String, Vec<String>)> {
    if refs.len() > MAX_RUN_REFS {
        return Err(Error::invalid(format!(
            "too many references in one run (at most {MAX_RUN_REFS})"
        )));
    }
    let env = grantable(environment)?;
    let live: Vec<ProjectGrant> = allowed_projects(reg)?
        .into_iter()
        .filter(|g| g.environment == env)
        .collect();
    let named = |name: &str| live.iter().any(|g| g.project == name);
    let every = named(ALL_PROJECTS);
    if !valid_segment(project) || !(every || named(project)) {
        return Err(Error::denied(format!(
            "agents may not use the {env} values of project '{project}' yet"
        ))
        .with_hint(format!(
            "the owner allows it once, for every worktree: aegis owner allow {project} (or every project: aegis owner allow --all)"
        )));
    }
    let mut out: Vec<String> = vec![];
    for r in refs {
        let parsed = parse_ref(r)?;
        let uri = parsed.to_uri();
        if parsed.environment != env {
            return Err(Error::denied(format!(
                "{uri} is not a {env} secret: a {env} run only receives {env} secrets"
            )));
        }
        if !out.contains(&uri) {
            out.push(uri);
        }
    }
    let foreign = match every {
        true => Ok(()),
        false => check_refs(reg, project, out.iter().map(String::as_str)),
    };
    foreign.map_err(|e| {
        let ns = out
            .iter()
            .filter_map(|r| parse_ref(r).ok())
            .map(|r| r.namespace)
            .find(|ns| ns != project && !is_shared(reg, ns, project).unwrap_or(false))
            .unwrap_or_default();
        e.with_hint(format!(
            "if this is intended, the owner runs: aegis owner allow {project} --share {ns}"
        ))
    })?;
    let base = Request {
        operation: "runtime.inject".into(),
        project: Some(project.to_string()),
        environment: Some(env.clone()),
        ..Default::default()
    };
    session::authorize_granted(reg, s, base.clone())?;
    for r in &out {
        session::authorize_granted(
            reg,
            s,
            Request {
                secret: Some(r.clone()),
                ..base.clone()
            },
        )
        .map_err(|e| Error::new(e.code, format!("{r}: {}", e.message)))?;
        if let Some(svc) = crate::services::list(reg)?.iter().find(|m| {
            crate::manifest::normalize_ref(&m.credential.reference).is_ok_and(|c| c == *r)
        }) {
            return Err(Error::denied(format!(
                "{r} is the credential of the brokered service '{}': agents use it only through the gateway",
                svc.name
            ))
            .with_hint("call the service (services_invoke), or keep a separate key for the program"));
        }
        if let Some(twin) = production_twin(reg, r)? {
            return Err(Error::denied(format!(
                "{r} holds the same value as {twin}: agents never receive a production credential"
            ))
            .with_hint(format!(
                "create a separate development key at its provider and store it: aegis owner put {r}"
            )));
        }
    }
    Ok((env, out))
}

/// Split refs into those with a value to read and those without one yet.
pub fn stored(reg: &Registry, refs: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    let mut out = (vec![], vec![]);
    for r in refs {
        let has = crate::secrets::exists(reg, r)? && {
            let s = crate::secrets::get(reg, r)?;
            s.current_version.is_some() || s.provider != crate::secrets::VAULT_PROVIDER
        };
        if has { &mut out.0 } else { &mut out.1 }.push(r.clone());
    }
    Ok(out)
}

/// Required refs without a value, as one error that says how to add them.
pub fn missing_error(missing: &[String]) -> Error {
    Error::new(
        Code::NotFound,
        format!("no value is stored yet for: {}", missing.join(", ")),
    )
    .with_hint(
        "ask for them with secrets_request_access (operation secret.write); the owner then types the values with `aegis owner fill` or in AEGIS Studio",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::model::PrincipalKind;
    use crate::session::Scope;

    const KEY: &str = "aegis://app/development/openai/api-key";

    fn setup() -> (tempfile::TempDir, Registry, crate::vault::Vault, Session) {
        let t = tempfile::tempdir().unwrap();
        let home = crate::paths::AegisHome::at(t.path().join("home"));
        crate::admin::init(
            &home,
            Some(crate::vault::KeyBackend::File),
            false,
            crate::admin::Via::Cli,
        )
        .unwrap();
        let reg = Registry::open(&home).unwrap();
        let v = crate::vault::Vault::unlock(&home).unwrap();
        put(&reg, &v, KEY, "synthetic-dev");
        let s = session::issue_client(&reg, "claude-code", 3600, "t")
            .unwrap()
            .0
            .session;
        (t, reg, v, s)
    }

    fn put(reg: &Registry, v: &crate::vault::Vault, r: &str, value: &str) {
        let value = crate::secret::SecretValue::from_str_value(value);
        crate::secrets::put_typed(reg, v, r, &value, None, "test", Some("OPENAI_API_KEY")).unwrap();
    }

    fn run(reg: &Registry, s: &Session, project: &str, env: &str, refs: &[&str]) -> Result<()> {
        let refs: Vec<String> = refs.iter().map(|r| r.to_string()).collect();
        authorize_project_run(reg, s, project, env, &refs).map(|_| ())
    }

    #[test]
    fn one_grant_is_enough_and_revoking_it_ends_it() {
        let (_t, reg, _v, s) = setup();
        let e = run(&reg, &s, "app", "dev", &[KEY]).unwrap_err();
        assert!(e.hint.unwrap().contains("aegis owner allow app"));
        // no policy rule is needed: the grant is the owner's decision
        allow_project(&reg, "app", "dev", "human").unwrap();
        allow_project(&reg, "app", "development", "human").unwrap();
        run(
            &reg,
            &s,
            "app",
            "dev",
            &[KEY, "aegis://app/dev/openai/api-key"],
        )
        .unwrap();
        assert_eq!(allowed_projects(&reg).unwrap().len(), 1);
        // it names one project and one environment
        assert!(run(&reg, &s, "other", "dev", &[]).is_err());
        assert!(run(&reg, &s, "app", "test", &[]).is_err());
        assert_eq!(disallow_project(&reg, "app", None).unwrap(), 1);
        assert!(run(&reg, &s, "app", "dev", &[KEY]).is_err());
        assert!(allowed_projects(&reg).unwrap().is_empty());
        allow_project(&reg, "app", "dev", "human").unwrap();
        run(&reg, &s, "app", "dev", &[KEY]).unwrap();
    }

    #[test]
    fn every_project_can_be_allowed_at_once() {
        let (_t, reg, v, s) = setup();
        let (foreign, prod) = (
            "aegis://mail/development/key",
            "aegis://mail/production/key",
        );
        put(&reg, &v, foreign, "synthetic-foreign");
        put(&reg, &v, prod, "synthetic-prod");
        allow_project(&reg, "shop", "dev", "human").unwrap();
        assert!(allow_project(&reg, "*", "production", "human").is_err());
        allow_project(&reg, "*", "dev", "human").unwrap();
        run(&reg, &s, "app", "dev", &[KEY, foreign]).unwrap();
        run(&reg, &s, "created-later", "dev", &[]).unwrap();
        // one environment, never production, and never the grant's own name
        assert!(run(&reg, &s, "app", "test", &[]).is_err());
        assert!(run(&reg, &s, "app", "dev", &[prod]).is_err());
        assert!(run(&reg, &s, "app", "production", &[prod]).is_err());
        assert!(run(&reg, &s, "*", "dev", &[]).is_err());
        put(&reg, &v, foreign, "synthetic-prod");
        assert!(run(&reg, &s, "app", "dev", &[foreign]).is_err());
        // one project cannot seem withdrawn while all of them are allowed
        let e = disallow_project(&reg, "shop", None).unwrap_err();
        assert!(e.hint.unwrap().contains("disallow --all"));
        assert_eq!(disallow_project(&reg, "*", None).unwrap(), 2);
        assert!(run(&reg, &s, "app", "dev", &[KEY]).is_err());
        assert!(run(&reg, &s, "shop", "dev", &[]).is_err());
    }

    #[test]
    fn production_is_never_granted() {
        let (_t, reg, v, s) = setup();
        for env in [
            "production",
            "prod",
            "staging",
            "any",
            "default",
            "live",
            "eu-prod",
        ] {
            assert!(allow_project(&reg, "app", env, "human").is_err(), "{env}");
        }
        allow_project(&reg, "app", "dev", "human").unwrap();
        // not even with a row written behind the API
        reg.conn
            .execute(
                "INSERT INTO project_grants VALUES('app','production','2026-01-01T00:00:00Z','x',NULL)",
                [],
            )
            .unwrap();
        let prod = "aegis://app/production/openai/api-key";
        put(&reg, &v, prod, "synthetic-prod");
        assert!(run(&reg, &s, "app", "production", &[prod]).is_err());
        assert!(run(&reg, &s, "app", "dev", &[prod]).is_err());
        assert!(run(&reg, &s, "app", "dev", &["aegis://app/any/x"]).is_err());
        run(&reg, &s, "app", "dev", &[KEY]).unwrap();
        // the production credential under a development name is production
        put(&reg, &v, KEY, "synthetic-prod");
        let e = run(&reg, &s, "app", "dev", &[KEY]).unwrap_err();
        assert!(e.message.contains(prod), "{}", e.message);
    }

    #[test]
    fn a_production_connection_string_is_a_credential() {
        let (_t, reg, v, s) = setup();
        allow_project(&reg, "app", "dev", "human").unwrap();
        let of = |name: &str, value: &str| {
            let dev = format!("aegis://app/development/{name}");
            let prod = format!("aegis://app/production/{name}");
            put(&reg, &v, &dev, value);
            put(&reg, &v, &prod, value);
            reg.conn
                .execute(
                    "UPDATE secrets SET classification='sensitive' WHERE ref=?1",
                    [&prod],
                )
                .unwrap();
            run(&reg, &s, "app", "dev", &[&dev])
        };
        let e = of("database-url", "postgres://u:synthetic@db/x").unwrap_err();
        assert!(e.message.contains("production credential"), "{}", e.message);
        of("account-id", "synthetic-account").unwrap();
    }

    #[test]
    fn other_namespaces_and_brokered_credentials_stay_out() {
        let (_t, reg, v, s) = setup();
        allow_project(&reg, "app", "dev", "human").unwrap();
        let foreign = "aegis://anthropic/development/key";
        put(&reg, &v, foreign, "synthetic-foreign");
        let e = run(&reg, &s, "app", "dev", &[KEY, foreign]).unwrap_err();
        assert!(
            e.hint
                .as_deref()
                .unwrap()
                .contains("aegis owner allow app --share anthropic"),
            "{e:?}"
        );
        share(&reg, "anthropic", "app", "human").unwrap();
        run(&reg, &s, "app", "dev", &[KEY, foreign]).unwrap();
        let m = crate::services::ServiceManifest::parse(&format!(
            "version: 1\nname: claude\nbase_url: https://api.example.com\nenvironment: development\ncredential: {{ref: {foreign}, scheme: bearer}}\noperations:\n  list: {{method: GET, path: /v1}}\n"
        ))
        .unwrap();
        crate::services::apply(&reg, &m).unwrap();
        let e = run(&reg, &s, "app", "dev", &[foreign]).unwrap_err();
        assert!(
            e.message.contains("brokered service 'claude'"),
            "{}",
            e.message
        );
        run(&reg, &s, "app", "dev", &[KEY]).unwrap();
    }

    #[test]
    fn scope_and_deny_rules_still_win() {
        let (_t, reg, _v, s) = setup();
        allow_project(&reg, "app", "dev", "human").unwrap();
        let mut narrow = s.clone();
        narrow.scope = Scope {
            projects: vec!["shop".into()],
            ..Default::default()
        };
        assert!(run(&reg, &narrow, "app", "dev", &[KEY]).is_err());
        let ci = Session {
            kind: PrincipalKind::Unknown,
            ..s.clone()
        };
        assert!(run(&reg, &ci, "app", "dev", &[KEY]).is_err());
        crate::policy::apply(
            &reg,
            "version: 1\nrules:\n  - {id: no-inject, effect: deny, principals: [{kind: agent}], operations: [runtime.inject], environments: [development]}\n",
            "t",
        )
        .unwrap();
        let e = run(&reg, &s, "app", "dev", &[KEY]).unwrap_err();
        assert!(e.message.contains("no-inject"), "{}", e.message);
    }

    #[test]
    fn missing_values_are_all_named_at_once() {
        let (_t, reg, _v, _s) = setup();
        let (a, b) = ("aegis://app/development/a", "aegis://app/development/b");
        let (have, missing) = stored(&reg, &[a.into(), KEY.into(), b.into()]).unwrap();
        assert_eq!(have, [KEY]);
        let e = missing_error(&missing);
        assert!(e.message.contains(a) && e.message.contains(b));
        assert!(!e.message.contains(KEY));
        assert!(e.hint.unwrap().contains("aegis owner fill"));
    }

    #[test]
    fn foreign_namespaces_need_a_share() {
        let reg = Registry::in_memory().unwrap();
        let own = "aegis://app/development/db";
        let other = "aegis://bank/production/key";
        check_refs(&reg, "app", [own]).unwrap();
        let e = check_refs(&reg, "app", [own, other]).unwrap_err();
        assert!(e.message.contains("bank"), "{}", e.message);
        share(&reg, "bank", "app", "human").unwrap();
        check_refs(&reg, "app", [own, other]).unwrap();
        // A share is per project.
        assert!(check_refs(&reg, "other", [other]).is_err());
        assert!(unshare(&reg, "bank", "app").unwrap());
        assert!(check_refs(&reg, "app", [other]).is_err());
        assert!(share(&reg, "app", "app", "h").is_err());
        assert!(share(&reg, "Bad NS", "app", "h").is_err());
    }
}
