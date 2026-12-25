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
    /// When the owner last renewed it (same id, new token, later expiry).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renewed_at: Option<String>,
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
        renewed_at: r.get(9)?,
    })
}

const COLS: &str =
    "id, kind, principal, scope, created_at, expires_at, revoked_at, created_by, note, renewed_at";

/// What an agent (or its human) reads when a session no longer works: the way back is the
/// owner's, in one command.
const RENEW: &str = "ask the owner of this machine to run `aegis client renew`";

/// Agent sessions live at most this long after they are issued or renewed.
const MAX_AGENT_DAYS: i64 = 30;

/// The note of the one session each agent client has (`aegis client`).
pub const CLIENT_NOTE: &str = "aegis client";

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
    let max_days = if kind == PrincipalKind::Agent {
        MAX_AGENT_DAYS
    } else {
        90
    };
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

/// The session of an agent client (`aegis client add` / `renew`), with a new token.
///
/// A live or expired client session is renewed **in place**: same id, same scope, so the
/// approvals granted to it still count until they expire; the old token stops working in the
/// same write. A revoked session is never brought back: a new one is created. Other active
/// sessions of the same agent are revoked, so each client has one.
pub fn issue_client(
    reg: &Registry,
    principal: &str,
    ttl_secs: i64,
    by: &str,
) -> Result<(IssuedSession, bool)> {
    reg.atomic(|| {
        let current: Option<String> = reg
            .conn
            .query_row(
                "SELECT id FROM sessions WHERE kind='agent' AND principal=?1 AND note=?2
                 AND revoked_at IS NULL ORDER BY COALESCE(renewed_at, created_at) DESC, rowid DESC LIMIT 1",
                [principal, CLIENT_NOTE],
                |r| r.get(0),
            )
            .optional()?;
        let (issued, renewed) = match current {
            Some(id) => {
                if !(60..=MAX_AGENT_DAYS * 86400).contains(&ttl_secs) {
                    return Err(Error::invalid(format!(
                        "session TTL must be between 1 minute and {MAX_AGENT_DAYS} days"
                    )));
                }
                let token = new_token();
                let now = crate::paths::now();
                reg.conn.execute(
                    "UPDATE sessions SET token_hash=?1, expires_at=?2, renewed_at=?3 WHERE id=?4",
                    params![
                        sha256_hex(token.as_bytes()),
                        crate::paths::fmt_ts(now + time::Duration::seconds(ttl_secs)),
                        crate::paths::fmt_ts(now),
                        id
                    ],
                )?;
                let session = get(reg, &id)?;
                (IssuedSession { session, token }, true)
            }
            None => (
                create(
                    reg,
                    PrincipalKind::Agent,
                    principal,
                    ttl_secs,
                    Scope::default(),
                    by,
                    Some(CLIENT_NOTE),
                )?,
                false,
            ),
        };
        reg.conn.execute(
            "UPDATE sessions SET revoked_at=?1 WHERE kind='agent' AND principal=?2 AND id<>?3 AND revoked_at IS NULL",
            params![crate::paths::now_rfc3339(), principal, issued.session.id],
        )?;
        Ok((issued, renewed))
    })
}

/// Read a token file. Another user able to read it could act as this agent, so a file with
/// group or world permissions is refused. Read on every use: a renewal replaces the file
/// while long-running programs (`aegis mcp`) keep going.
pub fn read_token_file(path: &std::path::Path) -> Result<Zeroizing<String>> {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    let mut f = std::fs::File::open(path).map_err(|e| {
        let missing = e.kind() == std::io::ErrorKind::NotFound;
        let e = crate::error::io_ctx(e, "cannot read", path);
        if missing {
            Error::denied(format!("no AEGIS session token at {}", path.display()))
                .with_hint("the owner of this machine creates it with `aegis client add <client>`")
        } else {
            e
        }
    })?;
    let mode = f.metadata()?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(Error::invalid(format!(
            "{} is readable by other users (mode {:o}); run `chmod 600` on it",
            path.display(),
            mode & 0o777
        )));
    }
    let mut s = Zeroizing::new(String::new());
    f.by_ref()
        .take(4096)
        .read_to_string(&mut s)
        .map_err(|e| crate::error::io_ctx(e, "cannot read", path))?;
    Ok(Zeroizing::new(s.trim().to_string()))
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
        .ok_or_else(|| Error::denied(format!("invalid session token; {RENEW}")))?;
    match s.status.as_str() {
        "active" => Ok(s),
        "revoked" => Err(Error::denied(format!(
            "session {} has been revoked; {RENEW}",
            s.id
        ))),
        _ => Err(Error::denied(format!(
            "session {} has expired; {RENEW}",
            s.id
        ))),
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
    if let Some(reason) = ttl_exceeded(s, &d) {
        d.allowed = false;
        d.reason = reason;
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
            d.reason = "human approval required: call secrets_request_access, then ask the owner of this machine to approve it in AEGIS Studio or with `aegis owner approve <id>`".into();
        }
    }
    Ok(d)
}

/// Authorize something the owner granted by name (a development grant, ADR 0024): the
/// session's scope and the policy's `deny` rules still apply. An allow rule is not needed,
/// because the grant is the owner's decision about exactly this; a policy TTL cap that
/// matches applies as always.
pub fn authorize_granted(reg: &Registry, s: &Session, mut req: Request) -> Result<()> {
    req.principal_kind = Some(s.kind);
    req.principal = s.principal.clone();
    if s.kind == PrincipalKind::Unknown {
        return Err(Error::denied("unknown principal"));
    }
    if !scope_allows(&s.scope, &req) {
        return Err(Error::denied("outside the session scope"));
    }
    let d = policy::active(reg)?.evaluate(&req);
    if !d.allowed && d.rule.is_some() {
        return Err(Error::denied(d.reason));
    }
    if let Some(reason) = ttl_exceeded(s, &d) {
        return Err(Error::denied(reason));
    }
    Ok(())
}

/// Why the session is too old for the rule that matched, if it is. A renewal is the owner
/// deciding again, so the cap counts from the last one.
fn ttl_exceeded(s: &Session, d: &Decision) -> Option<String> {
    let max = d.max_session_ttl_secs?;
    let issued = crate::paths::parse_ts(s.renewed_at.as_deref().unwrap_or(&s.created_at))?;
    (crate::paths::now() > issued + time::Duration::seconds(max)).then(|| {
        format!(
            "session exceeds the maximum TTL allowed by rule '{}'; {RENEW}",
            d.rule.clone().unwrap_or_default()
        )
    })
}

// ---------------------------------------------------------------- access requests

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    // An agent prepares a secret it needs: the reference and why, never a value. The owner
    // types the value, which is what fulfils the request (`fulfil_value_requests`).
    let normalized;
    let (target, environment) = if operation == "secret.write" {
        let r = crate::manifest::parse_ref(target)?;
        if target_kind != "secret"
            || !crate::grants::GRANTABLE_ENVIRONMENTS.contains(&r.environment.as_str())
        {
            return Err(Error::denied(format!(
                "agents can only ask for new {} secrets",
                crate::grants::GRANTABLE_ENVIRONMENTS.join(", ")
            )));
        }
        normalized = (r.to_uri(), r.environment);
        (normalized.0.as_str(), Some(normalized.1.as_str()))
    } else {
        (target, environment)
    };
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
    if approve && r.operation == "secret.write" {
        return Err(Error::invalid(format!(
            "request {id} is for a value: store it to approve it"
        ))
        .with_hint("`aegis owner fill`, or \"Store value\" in AEGIS Studio"));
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

/// The owner stored a value for `reference`: every agent waiting for it is told so. It
/// approves nothing else, and grants no access to the value.
pub fn fulfil_value_requests(reg: &Registry, reference: &str, by: &str) -> Result<usize> {
    Ok(reg.conn.execute(
        "UPDATE access_requests SET status='approved', decided_at=?1, decided_by=?2
         WHERE operation='secret.write' AND target=?3 AND status='pending'",
        params![crate::paths::now_rfc3339(), by, reference],
    )?)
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
    fn renewing_a_client_keeps_its_id_scope_and_approvals() {
        let reg = Registry::in_memory().unwrap();
        policy::apply(&reg, P, "t").unwrap();
        svc(&reg, "");
        let (first, renewed) = issue_client(&reg, "claude-code", 3600, "admin").unwrap();
        assert!(!renewed);
        let s = authenticate(&reg, &first.token).unwrap();
        let ar = request_access_for(
            &reg,
            &s,
            "service",
            "gemini",
            "service.invoke",
            Some("list"),
            Some("development"),
            None,
        )
        .unwrap();
        decide(&reg, &ar.id, true, "admin").unwrap();
        // a day later it has expired
        reg.conn
            .execute("UPDATE sessions SET expires_at='2000-01-01T00:00:00Z', created_at='2000-01-01T00:00:00Z'", [])
            .unwrap();
        let e = authenticate(&reg, &first.token).unwrap_err();
        assert!(e.message.contains("aegis client renew"), "{}", e.message);
        let (second, renewed) = issue_client(&reg, "claude-code", 3600, "admin").unwrap();
        assert!(renewed);
        assert_eq!(second.session.id, first.session.id);
        assert!(second.session.renewed_at.is_some());
        assert_ne!(*second.token, *first.token);
        assert!(
            authenticate(&reg, &first.token).is_err(),
            "the old token is dead"
        );
        let s = authenticate(&reg, &second.token).unwrap();
        assert!(authorize(&reg, &s, invoke("list")).unwrap().allowed);
        // and nothing it was not approved for
        assert!(!authorize(&reg, &s, invoke("generate")).unwrap().allowed);
        assert!(issue_client(&reg, "claude-code", 5, "admin").is_err());
        assert!(issue_client(&reg, "claude-code", 90 * 86400, "admin").is_err());
        assert!(
            authenticate(&reg, &second.token).is_ok(),
            "a refused renewal changes nothing"
        );
    }

    #[test]
    fn an_agent_prepares_a_secret_and_the_value_approves_it() {
        let reg = Registry::in_memory().unwrap();
        let s = issue_client(&reg, "claude-code", 3600, "admin")
            .unwrap()
            .0
            .session;
        let ask = |target: &str| {
            request_access(
                &reg,
                &s,
                "secret",
                target,
                "secret.write",
                Some("production"),
                Some("x"),
            )
        };
        for bad in [
            "aegis://app/production/key",
            "aegis://app/staging/key",
            "aegis://app/any/key",
            "https://example.com",
        ] {
            assert!(ask(bad).is_err(), "{bad}");
        }
        let r = ask("aegis://app/dev/key").unwrap();
        assert_eq!(r.target, "aegis://app/development/key");
        assert_eq!(r.environment.as_deref(), Some("development"));
        assert_eq!(ask("aegis://app/development/key").unwrap().id, r.id);
        // there is nothing to approve without a value
        let e = decide(&reg, &r.id, true, "admin").unwrap_err();
        assert!(e.hint.unwrap().contains("aegis owner fill"));
        assert_eq!(get_request(&reg, &r.id).unwrap().status, "pending");
        assert_eq!(
            fulfil_value_requests(&reg, "aegis://app/development/other", "admin").unwrap(),
            0
        );
        assert_eq!(fulfil_value_requests(&reg, &r.target, "admin").unwrap(), 1);
        let done = get_request(&reg, &r.id).unwrap();
        assert_eq!(done.status, "approved");
        assert!(done.expires_at.is_none(), "it grants nothing");
        // refusing one still works
        let r = ask("aegis://app/dev/other").unwrap();
        assert_eq!(
            decide(&reg, &r.id, false, "admin").unwrap().status,
            "denied"
        );
    }

    #[test]
    fn a_revoked_client_session_never_comes_back() {
        let reg = Registry::in_memory().unwrap();
        let (first, _) = issue_client(&reg, "codex", 3600, "admin").unwrap();
        revoke(&reg, &first.session.id).unwrap();
        let (second, renewed) = issue_client(&reg, "codex", 3600, "admin").unwrap();
        assert!(!renewed);
        assert_ne!(second.session.id, first.session.id);
        assert!(authenticate(&reg, &first.token).is_err());
        // one live session per client, and other clients are left alone
        let scoped = create(
            &reg,
            PrincipalKind::Agent,
            "codex",
            3600,
            Scope::default(),
            "admin",
            None,
        )
        .unwrap();
        let (other, _) = issue_client(&reg, "claude-code", 3600, "admin").unwrap();
        let (third, renewed) = issue_client(&reg, "codex", 3600, "admin").unwrap();
        assert!(renewed);
        assert_eq!(third.session.id, second.session.id);
        assert!(authenticate(&reg, &scoped.token).is_err());
        assert!(authenticate(&reg, &other.token).is_ok());
    }

    #[test]
    fn the_policy_ttl_counts_from_the_last_renewal() {
        let reg = Registry::in_memory().unwrap();
        policy::apply(
            &reg,
            &P.replace("require_approval: true", "max_session_ttl: 2h"),
            "t",
        )
        .unwrap();
        svc(&reg, "");
        issue_client(&reg, "claude-code", 7 * 86400, "admin").unwrap();
        reg.conn
            .execute("UPDATE sessions SET created_at='2000-01-01T00:00:00Z'", [])
            .unwrap();
        let (s, _) = issue_client(&reg, "claude-code", 7 * 86400, "admin").unwrap();
        assert!(authorize(&reg, &s.session, invoke("list")).unwrap().allowed);
        reg.conn
            .execute("UPDATE sessions SET renewed_at='2000-01-01T00:00:00Z'", [])
            .unwrap();
        let s = get(&reg, &s.session.id).unwrap();
        let d = authorize(&reg, &s, invoke("list")).unwrap();
        assert!(
            !d.allowed && d.reason.contains("aegis client renew"),
            "{}",
            d.reason
        );
    }

    #[test]
    fn token_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("claude-code.token");
        let e = read_token_file(&p).unwrap_err();
        assert!(e.hint.unwrap().contains("aegis client add"));
        std::fs::write(&p, "aegis_st_x\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            read_token_file(&p)
                .unwrap_err()
                .message
                .contains("chmod 600")
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(*read_token_file(&p).unwrap(), "aegis_st_x");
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
