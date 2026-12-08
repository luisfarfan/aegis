//! Machine identities (spec 2.0 §3.7): long-lived sessions for CI pipelines and applications.
//! An identity is a session of kind `ci` or `app`. Its token is shown once and stored only as
//! a hash. It is authorized by the same policy as agents, with `principal_kind: ci|app`.
//! There is one live session per identity. `rotate` issues a new token and revokes the old
//! one; `remove` revokes it.
//!
//! `add` and `rotate` hand the new token to a `deliver` callback before anything else is
//! final. If delivery fails, the new session is revoked and, for `rotate`, the old token
//! keeps working: a pipeline is never left without a token it can use.

use crate::error::{Error, Result};
use crate::registry::Registry;
use crate::registry::model::PrincipalKind;
use crate::session::{self, IssuedSession, Scope, Session};

pub const NOTE: &str = "machine identity";

fn kind_of(s: &str) -> Result<PrincipalKind> {
    match s {
        "ci" => Ok(PrincipalKind::Ci),
        "app" => Ok(PrincipalKind::App),
        _ => Err(Error::invalid("identity kind is ci or app")),
    }
}

/// Every identity session, newest first.
pub fn list(reg: &Registry, include_inactive: bool) -> Result<Vec<Session>> {
    Ok(session::list(reg, include_inactive)?
        .into_iter()
        .filter(|s| {
            matches!(s.kind, PrincipalKind::Ci | PrincipalKind::App)
                && s.note.as_deref() == Some(NOTE)
        })
        .collect())
}

fn active(reg: &Registry, name: &str) -> Result<Vec<Session>> {
    Ok(list(reg, false)?
        .into_iter()
        .filter(|s| s.principal == name)
        .collect())
}

/// Hands a new token to the human (a private file, a terminal). Must not keep it.
pub type Deliver<'a> = dyn FnMut(&IssuedSession) -> Result<()> + 'a;

/// Deliver the token; if that fails, the new session dies with the error.
fn hand_over(reg: &Registry, issued: &IssuedSession, deliver: &mut Deliver<'_>) -> Result<()> {
    deliver(issued).inspect_err(|_| {
        let _ = session::revoke(reg, &issued.session.id);
    })
}

/// A new identity. Refused if one with this name is live: use `rotate`.
pub fn add(
    reg: &Registry,
    name: &str,
    kind: &str,
    ttl_secs: i64,
    scope: Scope,
    deliver: &mut Deliver<'_>,
) -> Result<IssuedSession> {
    crate::admin::require_human("create a machine identity")?;
    if !active(reg, name)?.is_empty() {
        return Err(Error::conflict(format!(
            "identity {name} already exists; `aegis identity rotate {name}` issues a new token"
        )));
    }
    let issued = session::create(
        reg,
        kind_of(kind)?,
        name,
        ttl_secs,
        scope,
        "human",
        Some(NOTE),
    )?;
    hand_over(reg, &issued, deliver)?;
    audit(reg, "identity.add", &issued.session);
    Ok(issued)
}

/// A new token with the same kind, scope and lifetime; the old one stops working at once.
pub fn rotate(reg: &Registry, name: &str, deliver: &mut Deliver<'_>) -> Result<IssuedSession> {
    crate::admin::require_human("rotate a machine identity")?;
    let old = active(reg, name)?;
    let cur = old
        .first()
        .ok_or_else(|| Error::not_found(format!("no live identity {name}")))?;
    let ttl = crate::paths::parse_ts(&cur.expires_at)
        .zip(crate::paths::parse_ts(&cur.created_at))
        .map(|(e, c)| (e - c).whole_seconds())
        .unwrap_or(30 * 86400);
    let issued = session::create(
        reg,
        cur.kind,
        name,
        ttl,
        cur.scope.clone(),
        "human",
        Some(NOTE),
    )?;
    hand_over(reg, &issued, deliver)?;
    for s in &old {
        session::revoke(reg, &s.id)?;
    }
    audit(reg, "identity.rotate", &issued.session);
    Ok(issued)
}

/// Revoke every live session of an identity.
pub fn remove(reg: &Registry, name: &str) -> Result<usize> {
    crate::admin::require_human("remove a machine identity")?;
    let old = active(reg, name)?;
    if old.is_empty() {
        return Err(Error::not_found(format!("no live identity {name}")));
    }
    for s in &old {
        session::revoke(reg, &s.id)?;
        audit(reg, "identity.remove", s);
    }
    Ok(old.len())
}

fn audit(reg: &Registry, action: &str, s: &Session) {
    let _ = crate::audit::record(
        reg,
        &crate::audit::Actor::human(),
        action,
        None,
        "ok",
        serde_json::json!({"identity": s.principal, "kind": s.kind, "session": s.id,
            "expires_at": s.expires_at, "scope": s.scope}),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_rotate_remove() {
        for k in crate::runtime::AGENT_MARKERS {
            // SAFETY: test-only; no other thread reads these.
            unsafe { std::env::remove_var(k) };
        }
        let d = tempfile::tempdir().unwrap();
        let home = crate::paths::AegisHome::at(d.path().join("h"));
        crate::admin::init(
            &home,
            Some(crate::vault::KeyBackend::File),
            true,
            crate::admin::Via::Cli,
        )
        .unwrap();
        let reg = Registry::open(&home).unwrap();
        let mut ok = |_: &IssuedSession| -> Result<()> { Ok(()) };
        // a failed first delivery leaves no live identity behind
        let mut broken = |_: &IssuedSession| -> Result<()> { Err(Error::invalid("no place")) };
        assert!(add(&reg, "deploy", "ci", 3600, Scope::default(), &mut broken).is_err());
        assert!(list(&reg, false).unwrap().is_empty());
        let scope = Scope {
            projects: vec!["web".into()],
            environments: vec!["production".into()],
            services: vec![],
        };
        assert!(add(&reg, "deploy", "robot", 3600, scope.clone(), &mut ok).is_err());
        assert!(add(&reg, "deploy", "ci", 91 * 86400, scope.clone(), &mut ok).is_err());
        let a = add(&reg, "deploy", "ci", 90 * 86400, scope.clone(), &mut ok).unwrap();
        assert!(
            add(&reg, "deploy", "ci", 3600, scope.clone(), &mut ok).is_err(),
            "one live identity per name"
        );
        assert!(session::authenticate(&reg, &a.token).is_ok());
        // delivery fails: the new token dies, the old one keeps working
        let mut broken = |_: &IssuedSession| -> Result<()> { Err(Error::invalid("no place")) };
        assert!(rotate(&reg, "deploy", &mut broken).is_err());
        assert!(session::authenticate(&reg, &a.token).is_ok());
        assert_eq!(list(&reg, false).unwrap().len(), 1);
        let b = rotate(&reg, "deploy", &mut ok).unwrap();
        assert!(
            session::authenticate(&reg, &a.token).is_err(),
            "the old token stops at once"
        );
        assert!(session::authenticate(&reg, &b.token).is_ok());
        assert_eq!(b.session.scope.projects, vec!["web".to_string()]);
        assert_eq!(list(&reg, false).unwrap().len(), 1);
        assert_eq!(remove(&reg, "deploy").unwrap(), 1);
        assert!(session::authenticate(&reg, &b.token).is_err());
        let app = add(
            &reg,
            "billing-worker",
            "app",
            86400,
            Scope::default(),
            &mut ok,
        )
        .unwrap();
        assert_eq!(app.session.kind, PrincipalKind::App);
    }
}
