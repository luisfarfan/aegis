//! OpenBao dynamic credentials for `aegis run` (docs/adapters.md, "Dynamic credentials").
//!
//! A ref linked with an external id `lease:<engine path>#<field>` is resolved by asking
//! OpenBao for a fresh credential (`GET /v1/<engine path>`). One run gets one lease per
//! path, shared by every field it injects (e.g. `username` and `password`). The caller
//! waits for the child to exit and then revokes every lease it obtained. Lease ids, never
//! credentials, are recorded in the registry so that leases a crashed run left behind can
//! be listed and revoked later (`aegis providers leases --revoke`).

use super::{ProviderConfig, http};
use crate::audit::{self, Actor};
use crate::error::{Code, Error, Result};
use crate::registry::Registry;
use crate::secret::SecretValue;
use rusqlite::params;
use serde::Serialize;
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const PREFIX: &str = "lease:";

/// `lease:<path>#<field>` → (path, field).
pub fn parse(external_id: &str) -> Result<(&str, &str)> {
    let rest = external_id
        .strip_prefix(PREFIX)
        .ok_or_else(|| Error::invalid("not a lease reference"))?;
    let (path, field) = rest
        .split_once('#')
        .ok_or_else(|| Error::invalid("lease references need a field: lease:<path>#<field>"))?;
    if path.is_empty()
        || field.is_empty()
        || !field
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(Error::invalid("invalid lease reference"));
    }
    Ok((path, field))
}

pub fn is_lease(external_id: &str) -> bool {
    external_id.starts_with(PREFIX)
}

/// Leases of one run. Dropping it without `revoke_all` leaves the leases recorded as
/// outstanding; they also expire on their own TTL in OpenBao.
pub struct LeaseRun {
    run_id: String,
    actor: Actor,
    cache: HashMap<(String, String), Zeroizing<Vec<u8>>>,
    issued: Vec<(String, String)>,
}

impl LeaseRun {
    pub fn new(actor: Actor) -> Self {
        Self {
            run_id: uuid::Uuid::new_v4().to_string(),
            actor,
            cache: HashMap::new(),
            issued: vec![],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.issued.is_empty()
    }

    pub fn count(&self) -> usize {
        self.issued.len()
    }

    /// Value of `field` from this run's lease on `path`, obtaining the lease on first use.
    pub fn fetch(
        &mut self,
        reg: &Registry,
        provider: &str,
        cfg: &ProviderConfig,
        external_id: &str,
    ) -> Result<SecretValue> {
        if !matches!(cfg, ProviderConfig::Openbao { .. }) {
            return Err(Error::unsupported(
                "dynamic credentials are only available from OpenBao providers",
            ));
        }
        let (path, field) = parse(external_id)?;
        let key = (provider.to_string(), path.to_string());
        if !self.cache.contains_key(&key) {
            let (lease, data) = super::block_on(http::openbao_dynamic(cfg, path))??;
            let now = crate::paths::now();
            let expires = (lease.lease_duration > 0)
                .then(|| crate::paths::fmt_ts(now + time::Duration::seconds(lease.lease_duration)));
            reg.conn.execute(
                "INSERT INTO leases(lease_id,provider,path,run_id,obtained_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6)",
                params![lease.lease_id, provider, path, self.run_id, crate::paths::fmt_ts(now), expires],
            )?;
            let _ = audit::record(
                reg,
                &self.actor,
                "provider.lease",
                Some(provider),
                "ok",
                serde_json::json!({"path": path, "lease": short(&lease.lease_id), "ttl_secs": lease.lease_duration, "run": self.run_id}),
            );
            self.issued.push((provider.to_string(), lease.lease_id));
            self.cache
                .insert(key.clone(), Zeroizing::new(data.expose().to_vec()));
        }
        let data: serde_json::Value = serde_json::from_slice(&self.cache[&key])
            .map_err(|_| Error::new(Code::Provider, "openbao: lease data is not JSON"))?;
        match data.get(field) {
            Some(serde_json::Value::String(s)) => Ok(SecretValue::from_str_value(s)),
            Some(serde_json::Value::Null) | None => Err(Error::not_found(format!(
                "the lease on {path} has no field '{field}'"
            ))),
            Some(other) => Ok(SecretValue::new(serde_json::to_vec(other)?)),
        }
    }

    /// Revoke every lease this run obtained. Returns how many could not be revoked (they
    /// stay listed as outstanding).
    pub fn revoke_all(mut self, reg: &Registry) -> usize {
        self.cache.clear();
        let issued = std::mem::take(&mut self.issued);
        let mut failed = 0;
        for (provider, lease_id) in issued {
            if revoke_one(reg, &self.actor, &provider, &lease_id).is_err() {
                failed += 1;
            }
        }
        failed
    }
}

fn short(lease_id: &str) -> String {
    // The lease id is an identifier, not a credential; the audit keeps its engine path and
    // a digest so that entries can be matched with OpenBao's own audit log.
    let digest = crate::fingerprint::sha256_hex(lease_id.as_bytes());
    let path = lease_id.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    format!("{path}/…{}", &digest[..12])
}

fn revoke_one(reg: &Registry, actor: &Actor, provider: &str, lease_id: &str) -> Result<()> {
    let res = super::get(reg, provider)
        .and_then(|cfg| super::block_on(http::openbao_revoke(&cfg, lease_id))?);
    let now = crate::paths::now_rfc3339();
    match &res {
        Ok(()) => {
            reg.conn.execute(
                "UPDATE leases SET revoked_at=?1, last_error=NULL WHERE lease_id=?2",
                params![now, lease_id],
            )?;
        }
        Err(e) => {
            reg.conn.execute(
                "UPDATE leases SET last_error=?1 WHERE lease_id=?2",
                params![e.message, lease_id],
            )?;
        }
    }
    let _ = audit::record(
        reg,
        actor,
        "provider.lease_revoke",
        Some(provider),
        if res.is_ok() { "ok" } else { "error" },
        serde_json::json!({"lease": short(lease_id)}),
    );
    res
}

#[derive(Debug, Clone, Serialize)]
pub struct LeaseRow {
    pub lease_id: String,
    pub provider: String,
    pub path: String,
    pub run_id: String,
    pub obtained_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub last_error: Option<String>,
}

pub fn list(reg: &Registry, outstanding_only: bool) -> Result<Vec<LeaseRow>> {
    let sql = if outstanding_only {
        "SELECT lease_id,provider,path,run_id,obtained_at,expires_at,revoked_at,last_error FROM leases WHERE revoked_at IS NULL ORDER BY obtained_at"
    } else {
        "SELECT lease_id,provider,path,run_id,obtained_at,expires_at,revoked_at,last_error FROM leases ORDER BY obtained_at"
    };
    let mut st = reg.conn.prepare(sql)?;
    let rows = st
        .query_map([], |r| {
            Ok(LeaseRow {
                lease_id: r.get(0)?,
                provider: r.get(1)?,
                path: r.get(2)?,
                run_id: r.get(3)?,
                obtained_at: r.get(4)?,
                expires_at: r.get(5)?,
                revoked_at: r.get(6)?,
                last_error: r.get(7)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Revoke leases a run left behind (crash, kill -9). Returns (revoked, failed).
pub fn revoke_outstanding(reg: &Registry, actor: &Actor) -> Result<(usize, usize)> {
    let mut ok = 0;
    let mut failed = 0;
    for l in list(reg, true)? {
        match revoke_one(reg, actor, &l.provider, &l.lease_id) {
            Ok(()) => ok += 1,
            Err(_) => failed += 1,
        }
    }
    Ok((ok, failed))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lease_references() {
        assert_eq!(
            parse("lease:database/creds/readonly#password").unwrap(),
            ("database/creds/readonly", "password")
        );
        assert!(parse("lease:database/creds/readonly").is_err());
        assert!(parse("lease:#x").is_err());
        assert!(parse("lease:a/b#x y").is_err());
        assert!(parse("database/creds/readonly#password").is_err());
    }
}
