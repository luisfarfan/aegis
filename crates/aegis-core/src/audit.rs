//! Audit Engine: local, structured, append-only, hash-chained (tamper-evident) log.
//!
//! Events carry only identifiers and outcomes. `details` values are checked against the
//! credential detectors and redacted if anything looks like a secret (defense in depth;
//! callers must never pass values in the first place).

use crate::error::Result;
use crate::fingerprint::sha256_hex;
use crate::registry::Registry;
use crate::registry::model::PrincipalKind;
use rusqlite::params;
use serde::Serialize;

#[derive(Debug, Clone)]
pub struct Actor {
    pub kind: PrincipalKind,
    pub name: String,
    pub session_id: Option<String>,
}

impl Actor {
    pub fn human() -> Self {
        let user = std::env::var("USER").unwrap_or_else(|_| "admin".into());
        Self {
            kind: PrincipalKind::Human,
            name: user,
            session_id: None,
        }
    }
    pub fn system(name: &str) -> Self {
        Self {
            kind: PrincipalKind::App,
            name: name.into(),
            session_id: None,
        }
    }
    pub fn unknown() -> Self {
        Self {
            kind: PrincipalKind::Unknown,
            name: "unknown".into(),
            session_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub id: i64,
    pub ts: String,
    pub actor_kind: String,
    pub actor: String,
    pub session_id: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub outcome: String,
    pub details: serde_json::Value,
    pub hash: String,
}

fn sanitize(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::String(s) => {
            if crate::discovery::classify::detect(&s).is_some() {
                serde_json::Value::String(crate::redact::REDACTED.into())
            } else if s.len() > 512 {
                serde_json::Value::String(format!("{}…", s.chars().take(512).collect::<String>()))
            } else {
                serde_json::Value::String(s)
            }
        }
        serde_json::Value::Array(a) => {
            serde_json::Value::Array(a.into_iter().take(64).map(sanitize).collect())
        }
        serde_json::Value::Object(o) => serde_json::Value::Object(
            o.into_iter()
                .take(64)
                .map(|(k, v)| (k, sanitize(v)))
                .collect(),
        ),
        other => other,
    }
}

pub fn record(
    reg: &Registry,
    actor: &Actor,
    action: &str,
    target: Option<&str>,
    outcome: &str,
    details: serde_json::Value,
) -> Result<i64> {
    let details = sanitize(details);
    // Reading the previous hash and appending must be one write transaction: several
    // processes (CLI, gateway, MCP) append concurrently, and two entries chained to the
    // same predecessor would break the chain. BEGIN IMMEDIATE takes the write lock first
    // (busy_timeout makes the others wait).
    let tx =
        rusqlite::Transaction::new_unchecked(&reg.conn, rusqlite::TransactionBehavior::Immediate)?;
    let ts = crate::paths::now_rfc3339();
    let prev: String = tx
        .query_row("SELECT hash FROM audit ORDER BY id DESC LIMIT 1", [], |r| {
            r.get(0)
        })
        .unwrap_or_else(|_| "genesis".into());
    let d = serde_json::to_string(&details)?;
    let material = format!(
        "{prev}\u{1f}{ts}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{action}\u{1f}{}\u{1f}{outcome}\u{1f}{d}",
        actor.kind.as_str(),
        actor.name,
        actor.session_id.as_deref().unwrap_or(""),
        target.unwrap_or("")
    );
    let hash = sha256_hex(material.as_bytes());
    tx.execute(
        "INSERT INTO audit(ts,actor_kind,actor,session_id,action,target,outcome,details,prev_hash,hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![ts, actor.kind.as_str(), actor.name, actor.session_id, action, target, outcome, d, prev, hash],
    )?;
    let id = tx.last_insert_rowid();
    tx.commit()?;
    Ok(id)
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditQuery {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub since_id: Option<i64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub fn query(reg: &Registry, q: &AuditQuery) -> Result<Vec<AuditEvent>> {
    let mut sql = String::from(
        "SELECT id,ts,actor_kind,actor,session_id,action,target,outcome,details,hash FROM audit WHERE 1=1",
    );
    let mut args: Vec<String> = vec![];
    if let Some(a) = &q.action {
        sql.push_str(" AND action LIKE ?");
        args.push(format!("{a}%"));
    }
    if let Some(s) = &q.session_id {
        sql.push_str(" AND session_id = ?");
        args.push(s.clone());
    }
    if let Some(o) = &q.outcome {
        sql.push_str(" AND outcome = ?");
        args.push(o.clone());
    }
    if let Some(i) = q.since_id {
        sql.push_str(" AND id > ?");
        args.push(i.to_string());
    }
    sql.push_str(" ORDER BY id DESC LIMIT ?");
    args.push(q.limit.unwrap_or(100).clamp(1, 10_000).to_string());
    let mut st = reg.conn.prepare(&sql)?;
    let rows = st.query_map(rusqlite::params_from_iter(args.iter()), |r| {
        let d: String = r.get(8)?;
        Ok(AuditEvent {
            id: r.get(0)?,
            ts: r.get(1)?,
            actor_kind: r.get(2)?,
            actor: r.get(3)?,
            session_id: r.get(4)?,
            action: r.get(5)?,
            target: r.get(6)?,
            outcome: r.get(7)?,
            details: serde_json::from_str(&d).unwrap_or(serde_json::Value::Null),
            hash: r.get(9)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainReport {
    pub events: i64,
    pub valid: bool,
    pub first_broken_id: Option<i64>,
}

/// Recompute the hash chain. Detects edits/deletions in the middle of the log (not
/// truncation of the tail by an attacker who can also rewrite hashes — THREAT_MODEL A1).
pub fn verify_chain(reg: &Registry) -> Result<ChainReport> {
    let mut st = reg.conn.prepare("SELECT id,ts,actor_kind,actor,session_id,action,target,outcome,details,prev_hash,hash FROM audit ORDER BY id")?;
    let mut rows = st.query([])?;
    let mut prev = "genesis".to_string();
    let mut n = 0;
    while let Some(r) = rows.next()? {
        n += 1;
        let id: i64 = r.get(0)?;
        let material = format!(
            "{prev}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            r.get::<_, String>(5)?,
            r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?
        );
        let stored_prev: String = r.get(9)?;
        let hash: String = r.get(10)?;
        if stored_prev != prev || sha256_hex(material.as_bytes()) != hash {
            return Ok(ChainReport {
                events: n,
                valid: false,
                first_broken_id: Some(id),
            });
        }
        prev = hash;
    }
    Ok(ChainReport {
        events: n,
        valid: true,
        first_broken_id: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chain_and_redaction() {
        let reg = Registry::in_memory().unwrap();
        let a = Actor::human();
        record(
            &reg,
            &a,
            "secret.import",
            Some("aegis://x/development/y"),
            "ok",
            serde_json::json!({"oops": "AEGIS-CANARY-zzzz9999"}),
        )
        .unwrap();
        record(
            &reg,
            &a,
            "session.create",
            None,
            "ok",
            serde_json::json!({}),
        )
        .unwrap();
        assert!(verify_chain(&reg).unwrap().valid);
        let ev = query(&reg, &AuditQuery::default()).unwrap();
        assert_eq!(ev.len(), 2);
        assert!(!serde_json::to_string(&ev).unwrap().contains("AEGIS-CANARY"));
        reg.conn
            .execute("UPDATE audit SET outcome='denied' WHERE id=1", [])
            .unwrap();
        let rep = verify_chain(&reg).unwrap();
        assert!(!rep.valid);
        assert_eq!(rep.first_broken_id, Some(1));
    }
}
