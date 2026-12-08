//! Temporary, revocable sessions for agents and CI, plus access requests that a human
//! approves. Tokens are 256-bit random values; only their SHA-256 is stored.
//!
//! Expiry or revocation of an AEGIS session **does not** revoke upstream credentials
//! (THREAT_MODEL A5).

use crate::error::{Code, Error, Result};
use crate::fingerprint::sha256_hex;
use crate::policy::{self, Decision, Request};
use crate::registry::Registry;
use crate::registry::model::{PrincipalKind, normalize_env};
use base64::Engine;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const TOKEN_PREFIX: &str = "aegis_st_";
pub const TOKEN_ENV: &str = "AEGIS_SESSION_TOKEN";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub environments: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub id: String,
    pub kind: PrincipalKind,
    pub principal: String,
    pub scope: Scope,
    pub created_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub created_by: String,
    pub note: Option<String>,
    pub status: String,
}

pub struct IssuedSession {
    pub session: Session,
    /// Shown once. Never stored.
    pub token: Zeroizing<String>,
}

fn new_token() -> Zeroizing<String> {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    let t = Zeroizing::new(format!(
        "{TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    ));
    b.iter_mut().for_each(|x| *x = 0);
    t
}

fn status(expires_at: &str, revoked: &Option<String>) -> String {
    if revoked.is_some() {
        return "revoked".into();
    }
    match crate::paths::parse_ts(expires_at) {
        Some(t) if t > crate::paths::now() => "active".into(),
        _ => "expired".into(),
    }
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<Session> {
    let kind: String = r.get(1)?;
    let scope: String = r.get(3)?;
    let expires_at: String = r.get(5)?;
    let revoked_at: Option<String> = r.get(6)?;
    Ok(Session {
        id: r.get(0)?,
        kind: PrincipalKind::parse(&kind).unwrap_or(PrincipalKind::Unknown),
        principal: r.get(2)?,
        scope: serde_json::from_str(&scope).unwrap_or_default(),
        created_at: r.get(4)?,
        status: status(&expires_at, &revoked_at),
        expires_at,
        revoked_at,
        created_by: r.get(7)?,
        note: r.get(8)?,
    })
}

const COLS: &str =
    "id, kind, principal, scope, created_at, expires_at, revoked_at, created_by, note";

/// Issue a session. Only humans issue sessions; `kind` must be agent or ci.
pub fn create(
    reg: &Registry,
    kind: PrincipalKind,
    principal: &str,
    ttl_secs: i64,
    scope: Scope,
    created_by: &str,
    note: Option<&str>,
) -> Result<IssuedSession> {
    if !matches!(
        kind,
        PrincipalKind::Agent | PrincipalKind::Ci | PrincipalKind::App
    ) {
        return Err(Error::invalid(
            "sessions can only be issued to agents, CI pipelines or applications",
        ));
    }
    if principal.is_empty()
        || principal.len() > 64
        || !principal
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(Error::invalid(
            "principal name must be 1-64 chars of [A-Za-z0-9._-]",
        ));
    }
    // Machine identities (ci, app) may live up to 90 days; agent sessions up to 30.
    let max_days = if kind == PrincipalKind::Agent { 30 } else { 90 };
    if !(60..=max_days * 86400).contains(&ttl_secs) {
        return Err(Error::invalid(format!(
            "session TTL must be between 1 minute and {max_days} days"
        )));
    }
    let token = new_token();
    let id = format!("ses_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let now = crate::paths::now();
    let exp = now + time::Duration::seconds(ttl_secs);
    let scope = Scope {
        environments: scope
            .environments
            .iter()
            .map(|e| normalize_env(e))
            .collect(),
        ..scope
    };
    reg.conn.execute(
        "INSERT INTO sessions(id, token_hash, kind, principal, scope, created_at, expires_at, created_by, note) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![id, sha256_hex(token.as_bytes()), kind.as_str(), principal, serde_json::to_string(&scope)?, crate::paths::fmt_ts(now), crate::paths::fmt_ts(exp), created_by, note],
    )?;
    Ok(IssuedSession {
        session: get(reg, &id)?,
        token,
    })
}

pub fn get(reg: &Registry, id: &str) -> Result<Session> {
    reg.conn
        .query_row(
            &format!("SELECT {COLS} FROM sessions WHERE id=?1"),
            [id],
            row,
        )
        .optional()?
        .ok_or_else(|| Error::not_found(format!("session {id} not found")))
}

pub fn list(reg: &Registry, include_inactive: bool) -> Result<Vec<Session>> {
    let mut st = reg.conn.prepare(&format!(
        "SELECT {COLS} FROM sessions ORDER BY created_at DESC LIMIT 500"
    ))?;
    let v: Vec<Session> = st.query_map([], row)?.collect::<rusqlite::Result<_>>()?;
    Ok(v.into_iter()
        .filter(|s| include_inactive || s.status == "active")
        .collect())
}

pub fn revoke(reg: &Registry, id: &str) -> Result<Session> {
    let n = reg.conn.execute(
        "UPDATE sessions SET revoked_at=?1 WHERE id=?2 AND revoked_at IS NULL",
        params![crate::paths::now_rfc3339(), id],
    )?;
    if n == 0 {
        get(reg, id)?; // not found → error
    }
    get(reg, id)
}

/// Validate a presented token. Constant-time-ish: lookup by hash of the token.
pub fn authenticate(reg: &Registry, token: &str) -> Result<Session> {
    if !token.starts_with(TOKEN_PREFIX) || token.len() > 128 {
        return Err(Error::denied("invalid session token"));
    }
    let s = reg
        .conn
        .query_row(
            &format!("SELECT {COLS} FROM sessions WHERE token_hash=?1"),
            [sha256_hex(token.as_bytes())],
            row,
        )
        .optional()?
        .ok_or_else(|| Error::denied("invalid session token"))?;
    match s.status.as_str() {
        "active" => Ok(s),
        "revoked" => Err(Error::denied(format!("session {} has been revoked", s.id))),
        _ => Err(Error::denied(format!("session {} has expired", s.id))),
    }
}

/// A session scope dimension. An empty pattern list means "not restricted". When the scope
/// restricts a dimension that applies to the operation and the request does not carry it,
/// the request is **denied**: an unknown attribute never widens a session.
pub fn in_scope(patterns: &[String], v: Option<&str>, env: bool) -> bool {
    if patterns.is_empty() {
        return true;
    }
    match v {
        None => false,
        Some(v) => {
            let v = if env { normalize_env(v) } else { v.to_string() };
            patterns.iter().any(|p| {
                let p = if env { normalize_env(p) } else { p.clone() };
                policy::glob_match(&p, &v)
            })
        }
    }
}

/// Session scope check. A service is not bound to a project, so the project dimension does
/// not apply to a request about a service (`service.invoke`, and reading or requesting access
/// to a service); the session's service list still does. Every other dimension applies
/// whenever the scope sets it.
pub fn scope_allows(scope: &Scope, req: &Request) -> bool {
    let project_applies = req.operation != "service.invoke" && req.service.is_none();
    (!project_applies || in_scope(&scope.projects, req.project.as_deref(), false))
        && in_scope(&scope.environments, req.environment.as_deref(), true)
        && (req.service.is_none() && req.operation != "service.invoke"
            || in_scope(&scope.services, req.service.as_deref(), false))
}

/// Authorize a request made with a session: scope ∩ policy ∩ (approval if required) ∩ TTL cap.
pub fn authorize(reg: &Registry, s: &Session, mut req: Request) -> Result<Decision> {
    req.principal_kind = Some(s.kind);
    req.principal = s.principal.clone();
    if !scope_allows(&s.scope, &req) {
        return Ok(Decision {
            allowed: false,
            rule: None,
            requires_approval: false,
            max_session_ttl_secs: None,
            reason: "outside the session scope".into(),
        });
    }
    let p = policy::active(reg)?;
    let mut d = p.evaluate(&req);
    if !d.allowed {
        return Ok(d);
    }
    if let Some(max) = d.max_session_ttl_secs
        && let Some(created) = crate::paths::parse_ts(&s.created_at)
        && crate::paths::now() > created + time::Duration::seconds(max)
    {
        d.allowed = false;
        d.reason = format!(
            "session exceeds the maximum TTL allowed by rule '{}'",
            d.rule.clone().unwrap_or_default()
        );
        return Ok(d);
    }
    if d.requires_approval && req.operation != "access.request" && req.operation != "inventory.read"
    {
        let target = req
            .service
            .clone()
            .or(req.secret.clone())
            .or(req.project.clone())
            .unwrap_or_default();
        // An approval counts only while it has not expired and, for service calls, only for
        // the operation it names and the manifest version it was granted for.
        let (sop, sha) = if req.operation == "service.invoke" {
            let sha = match req.service.as_deref() {
                Some(svc) => crate::services::applied_sha(reg, svc).ok(),
                None => None,
            };
            (req.service_operation.clone(), sha)
        } else {
            (None, None)
        };
        let approved: Option<String> = reg
            .conn
            .query_row(
                "SELECT id FROM access_requests WHERE session_id=?1 AND target=?2 AND operation=?3 AND status='approved'
                 AND (environment IS NULL OR environment=?4)
                 AND expires_at IS NOT NULL AND expires_at > ?5
                 AND service_operation IS ?6 AND target_sha256 IS ?7",
                params![s.id, target, req.operation, req.environment.as_deref().map(normalize_env), crate::paths::now_rfc3339(), sop, sha],
                |r| r.get(0),
            )
            .optional()?;
        if approved.is_none() {
            d.allowed = false;
            d.reason = "human approval required: call request_access, then ask the administrator to run `aegis access approve`".into();
        }
    }
    Ok(d)
}

// ---------------------------------------------------------------- access requests

#[derive(Debug, Clone, Serialize)]
pub struct AccessRequest {
    pub id: String,
    pub session_id: String,
    pub principal: String,
    pub target_kind: String,
    pub target: String,
    pub operation: String,
    pub environment: Option<String>,
    pub reason: Option<String>,
    pub status: String,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    /// `service.invoke`: the one operation this request is for, and its HTTP method.
    pub service_operation: Option<String>,
    pub method: Option<String>,
    /// SHA-256 of the service manifest the approval is bound to (first 12 hex chars).
    pub manifest: Option<String>,
    pub expires_at: Option<String>,
}

/// Default lifetime of an approval (1.1.0 §7: approvals are temporary).
pub const DEFAULT_APPROVAL_TTL_SECS: i64 = 3600;

pub fn request_access(
    reg: &Registry,
    s: &Session,
    target_kind: &str,
    target: &str,
    operation: &str,
    environment: Option<&str>,
    reason: Option<&str>,
) -> Result<AccessRequest> {
    request_access_for(
        reg,
        s,
        target_kind,
        target,
        operation,
        None,
        environment,
        reason,
    )
}

/// Request access. For `service.invoke` the request names one operation of the service; the
/// approval is bound to that operation, its HTTP method and the service manifest as applied
/// now (a changed manifest invalidates it), and it expires (`decide_for`).
#[allow(clippy::too_many_arguments)]
pub fn request_access_for(
    reg: &Registry,
    s: &Session,
    target_kind: &str,
    target: &str,
    operation: &str,
    service_operation: Option<&str>,
    environment: Option<&str>,
    reason: Option<&str>,
) -> Result<AccessRequest> {
    if !matches!(target_kind, "service" | "secret") {
        return Err(Error::invalid("target_kind must be 'service' or 'secret'"));
    }
    if operation == "secret.read" && s.kind == PrincipalKind::Agent {
        return Err(Error::denied(
            "agents cannot request secret values; request a brokered service instead",
        ));
    }
    if target.is_empty() || target.len() > 256 {
        return Err(Error::invalid("invalid target"));
    }
    let reason = reason.map(|r| r.chars().take(500).collect::<String>());
    let (method, sha): (Option<String>, Option<String>) =
        if target_kind == "service" && operation == "service.invoke" {
            let op = service_operation.ok_or_else(|| {
                Error::invalid(
                    "name the service operation (service_operation): approvals are per operation",
                )
            })?;
            let m = crate::services::get(reg, target)?;
            let o = m.operations.get(op).ok_or_else(|| {
                Error::not_found(format!("service '{target}' has no operation '{op}'"))
            })?;
            (
                Some(o.method.clone()),
                Some(crate::services::applied_sha(reg, target)?),
            )
        } else {
            (None, None)
        };
    let now = crate::paths::now_rfc3339();
    // dedupe: the same pending request, or an approval that is still valid
    if let Some(id) = reg
        .conn
        .query_row(
            "SELECT id FROM access_requests WHERE session_id=?1 AND target=?2 AND operation=?3
             AND service_operation IS ?4 AND target_sha256 IS ?5
             AND (status='pending' OR (status='approved' AND expires_at > ?6))",
            params![s.id, target, operation, service_operation, sha, now],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        return get_request(reg, &id);
    }
    let id = format!("req_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    reg.conn.execute(
        "INSERT INTO access_requests(id,session_id,target_kind,target,operation,environment,reason,status,created_at,service_operation,method,target_sha256)
         VALUES(?1,?2,?3,?4,?5,?6,?7,'pending',?8,?9,?10,?11)",
        params![id, s.id, target_kind, target, operation, environment.map(normalize_env), reason, now, service_operation, method, sha],
    )?;
    get_request(reg, &id)
}

const RCOLS: &str = "a.id, a.session_id, s.principal, a.target_kind, a.target, a.operation, a.environment, a.reason, a.status, a.created_at, a.decided_at, a.decided_by, a.service_operation, a.method, a.target_sha256, a.expires_at";

fn rrow(r: &rusqlite::Row) -> rusqlite::Result<AccessRequest> {
    Ok(AccessRequest {
        id: r.get(0)?,
        session_id: r.get(1)?,
        principal: r.get(2)?,
        target_kind: r.get(3)?,
        target: r.get(4)?,
        operation: r.get(5)?,
        environment: r.get(6)?,
        reason: r.get(7)?,
        status: r.get(8)?,
        created_at: r.get(9)?,
        decided_at: r.get(10)?,
        decided_by: r.get(11)?,
        service_operation: r.get(12)?,
        method: r.get(13)?,
        manifest: r
            .get::<_, Option<String>>(14)?
            .map(|s| s.chars().take(12).collect()),
        expires_at: r.get(15)?,
    })
}

pub fn get_request(reg: &Registry, id: &str) -> Result<AccessRequest> {
    reg.conn
        .query_row(&format!("SELECT {RCOLS} FROM access_requests a JOIN sessions s ON s.id=a.session_id WHERE a.id=?1"), [id], rrow)
        .optional()?
        .ok_or_else(|| Error::not_found(format!("access request {id} not found")))
}

pub fn list_requests(
    reg: &Registry,
    session_id: Option<&str>,
    status_filter: Option<&str>,
) -> Result<Vec<AccessRequest>> {
    let mut st = reg.conn.prepare(&format!(
        "SELECT {RCOLS} FROM access_requests a JOIN sessions s ON s.id=a.session_id
         WHERE (?1 IS NULL OR a.session_id=?1) AND (?2 IS NULL OR a.status=?2) ORDER BY a.created_at DESC LIMIT 500"
    ))?;
    let v = st
        .query_map(params![session_id, status_filter], rrow)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

pub fn decide(reg: &Registry, id: &str, approve: bool, by: &str) -> Result<AccessRequest> {
    decide_for(reg, id, approve, by, DEFAULT_APPROVAL_TTL_SECS)
}

/// Approve or deny. An approval expires `ttl_secs` after the decision.
pub fn decide_for(
    reg: &Registry,
    id: &str,
    approve: bool,
    by: &str,
    ttl_secs: i64,
) -> Result<AccessRequest> {
    if approve && !(60..=7 * 86400).contains(&ttl_secs) {
        return Err(Error::invalid(
            "approval TTL must be between 1 minute and 7 days",
        ));
    }
    let r = get_request(reg, id)?;
    if r.status != "pending" {
        return Err(Error::new(
            Code::Conflict,
            format!("request {id} is already {}", r.status),
        ));
    }
    if let (true, Some(sha)) = (approve, r.manifest.as_deref())
        && !crate::services::applied_sha(reg, &r.target)?.starts_with(sha)
    {
        return Err(Error::new(
            Code::Conflict,
            format!(
                "service '{}' changed since request {id} was made; the agent must request again",
                r.target
            ),
        ));
    }
    let now = crate::paths::now();
    let expires = approve.then(|| crate::paths::fmt_ts(now + time::Duration::seconds(ttl_secs)));
    reg.conn.execute(
        "UPDATE access_requests SET status=?1, decided_at=?2, decided_by=?3, expires_at=?4 WHERE id=?5",
        params![
            if approve { "approved" } else { "denied" },
            crate::paths::fmt_ts(now),
            by,
            expires,
            id
        ],
    )?;
    get_request(reg, id)
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: &str = "version: 1\nrules:\n  - {id: a, effect: allow, principals: [{kind: agent, name: claude-code}], operations: [service.invoke, access.request, inventory.read], environments: [development], services: [gemini], require_approval: true}\n";

    fn req() -> Request {
        Request {
            operation: "service.invoke".into(),
            environment: Some("dev".into()),
            service: Some("gemini".into()),
            ..Default::default()
        }
    }

    const SVC: &str = "version: 1\nname: gemini\nbase_url: https://api.example.com\nenvironment: development\ncredential: {ref: aegis://ai/development/gemini/key, scheme: bearer}\noperations:\n  list: {method: GET, path: /v1/models}\n  generate: {method: POST, path: /v1/generate, body: json}\n";

    fn svc(reg: &Registry, extra: &str) {
        let m = crate::services::ServiceManifest::parse(&format!("{SVC}{extra}")).unwrap();
        crate::services::apply(reg, &m).unwrap();
    }

    fn invoke(op: &str) -> Request {
        Request {
            service_operation: Some(op.into()),
            method: Some(if op == "list" { "GET" } else { "POST" }.into()),
            ..req()
        }
    }

    #[test]
    fn lifecycle() {
        let reg = Registry::in_memory().unwrap();
        policy::apply(&reg, P, "t").unwrap();
        svc(&reg, "");
        let issued = create(
            &reg,
            PrincipalKind::Agent,
            "claude-code",
            3600,
            Scope::default(),
            "admin",
            None,
        )
        .unwrap();
        let s = authenticate(&reg, &issued.token).unwrap();
        // approval required
        assert!(!authorize(&reg, &s, invoke("list")).unwrap().allowed);
        // a service request must name one operation
        assert!(
            request_access(
                &reg,
                &s,
                "service",
                "gemini",
                "service.invoke",
                Some("development"),
                None
            )
            .is_err()
        );
        let ar = request_access_for(
            &reg,
            &s,
            "service",
            "gemini",
            "service.invoke",
            Some("list"),
            Some("development"),
            Some("tests"),
        )
        .unwrap();
        assert_eq!(ar.status, "pending");
        assert_eq!(ar.method.as_deref(), Some("GET"));
        let ar = decide(&reg, &ar.id, true, "admin").unwrap();
        assert!(ar.expires_at.is_some());
        assert!(authorize(&reg, &s, invoke("list")).unwrap().allowed);
        // read approval is not write approval
        assert!(!authorize(&reg, &s, invoke("generate")).unwrap().allowed);
        // and nothing without the operation
        assert!(!authorize(&reg, &s, req()).unwrap().allowed);
        // revoked → denied
        revoke(&reg, &s.id).unwrap();
        let e = authenticate(&reg, &issued.token).unwrap_err();
        assert!(e.message.contains("revoked"));
        // stored hash only
        let stored: String = reg
            .conn
            .query_row("SELECT token_hash FROM sessions", [], |r| r.get(0))
            .unwrap();
        assert!(!stored.contains(TOKEN_PREFIX));
    }

    #[test]
    fn approvals_expire_and_die_with_the_contract() {
        let reg = Registry::in_memory().unwrap();
        policy::apply(&reg, P, "t").unwrap();
        svc(&reg, "");
        let issued = create(
            &reg,
            PrincipalKind::Agent,
            "claude-code",
            3600,
            Scope::default(),
            "admin",
            None,
        )
        .unwrap();
        let s = authenticate(&reg, &issued.token).unwrap();
        let ask = || {
            request_access_for(
                &reg,
                &s,
                "service",
                "gemini",
                "service.invoke",
                Some("list"),
                Some("development"),
                None,
            )
            .unwrap()
        };
        let ar = ask();
        decide_for(&reg, &ar.id, true, "admin", 120).unwrap();
        assert!(authorize(&reg, &s, invoke("list")).unwrap().allowed);
        // expired
        reg.conn
            .execute(
                "UPDATE access_requests SET expires_at='2000-01-01T00:00:00Z'",
                [],
            )
            .unwrap();
        assert!(!authorize(&reg, &s, invoke("list")).unwrap().allowed);
        // a fresh approval, then the service contract changes: the approval is gone
        let ar = ask();
        assert_ne!(ar.status, "approved");
        decide(&reg, &ar.id, true, "admin").unwrap();
        assert!(authorize(&reg, &s, invoke("list")).unwrap().allowed);
        svc(&reg, "  extra: {method: GET, path: /v1/extra}\n");
        assert!(!authorize(&reg, &s, invoke("list")).unwrap().allowed);
        assert_eq!(get_request(&reg, &ar.id).unwrap().status, "expired");
        // a request made for the old contract cannot be approved after a change
        let ar = ask();
        svc(&reg, "  extra2: {method: GET, path: /v1/extra2}\n");
        assert!(decide(&reg, &ar.id, true, "admin").is_err());
        // TTL bounds
        let ar = ask();
        assert!(decide_for(&reg, &ar.id, true, "admin", 10).is_err());
        assert!(decide_for(&reg, &ar.id, true, "admin", 30 * 86400).is_err());
        // legacy approvals (1.0, no operation, no expiry) never count
        reg.conn
            .execute(
                "INSERT INTO access_requests(id,session_id,target_kind,target,operation,environment,status,created_at)
                 VALUES('req_legacy',?1,'service','gemini','service.invoke','development','approved','2026-01-01T00:00:00Z')",
                [&s.id],
            )
            .unwrap();
        assert!(!authorize(&reg, &s, req()).unwrap().allowed);
    }

    #[test]
    fn expired_session_denied() {
        let reg = Registry::in_memory().unwrap();
        let issued = create(
            &reg,
            PrincipalKind::Agent,
            "claude-code",
            60,
            Scope::default(),
            "admin",
            None,
        )
        .unwrap();
        reg.conn
            .execute("UPDATE sessions SET expires_at='2000-01-01T00:00:00Z'", [])
            .unwrap();
        assert!(
            authenticate(&reg, &issued.token)
                .unwrap_err()
                .message
                .contains("expired")
        );
        assert!(authenticate(&reg, "aegis_st_forged").is_err());
        assert!(authenticate(&reg, "not-a-token").is_err());
    }

    #[test]
    fn project_scoped_sessions_can_ask_about_services() {
        let scope = Scope {
            projects: vec!["shop".into()],
            environments: vec!["development".into()],
            ..Default::default()
        };
        let mut r = req();
        r.operation = "access.request".into();
        r.project = None;
        r.service = Some("docs-api".into());
        r.environment = Some("development".into());
        assert!(
            scope_allows(&scope, &r),
            "a service request is not bound to a project"
        );
        r.environment = Some("production".into());
        assert!(
            !scope_allows(&scope, &r),
            "the environment dimension still applies"
        );
        r.environment = Some("development".into());
        r.service = None;
        r.secret = Some("aegis://other/development/x".into());
        assert!(
            !scope_allows(&scope, &r),
            "a request about a secret keeps the project dimension"
        );
        let scoped = Scope {
            services: vec!["other".into()],
            ..scope
        };
        let mut r2 = req();
        r2.operation = "access.request".into();
        r2.service = Some("docs-api".into());
        r2.environment = Some("development".into());
        assert!(
            !scope_allows(&scoped, &r2),
            "the service list still applies"
        );
    }

    #[test]
    fn scope_restricts() {
        let reg = Registry::in_memory().unwrap();
        policy::apply(&reg, P, "t").unwrap();
        let scope = Scope {
            services: vec!["other".into()],
            ..Default::default()
        };
        let issued = create(
            &reg,
            PrincipalKind::Agent,
            "claude-code",
            3600,
            scope,
            "admin",
            None,
        )
        .unwrap();
        let s = authenticate(&reg, &issued.token).unwrap();
        assert_eq!(
            authorize(&reg, &s, req()).unwrap().reason,
            "outside the session scope"
        );
        assert!(
            request_access(
                &reg,
                &s,
                "secret",
                "aegis://x/development/y",
                "secret.read",
                None,
                None
            )
            .is_err()
        );
    }
}
