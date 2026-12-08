//! Destinations and sync (ADR 0021): a ref's value pushed to the stores that deploy it (SSM,
//! Secrets Manager, GitHub Actions, Cloudflare Workers), from one source of truth.
//!
//! * A ref has one source: the vault, or the one provider item it is linked to. A
//!   destination is never that source, and a provider item is the destination of at most one
//!   ref (`UNIQUE(provider, item)`).
//! * `plan` is read-only. It compares keyed fingerprints and never stores a value. Write-only
//!   providers cannot be compared: for them, `plan` reports what AEGIS last pushed.
//! * `apply` pushes values directly from the source to the destination, inside this process.
//!   A value the destination holds that AEGIS did not push (`conflict`) is not overwritten
//!   unless the human says so.
//! * Nothing at a destination is ever deleted.

use crate::error::{Error, Result};
#[cfg(any(feature = "remote", test))]
use crate::fingerprint::Fingerprinter;
#[cfg(any(feature = "remote", test))]
use crate::providers::Remote;
use crate::providers::{self, ProviderConfig};
use crate::registry::Registry;
use crate::secret::SecretValue;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Destination {
    pub id: i64,
    #[serde(rename = "ref")]
    pub reference: String,
    pub provider: String,
    pub item: String,
    pub environment: String,
    pub added_at: String,
    pub added_by: String,
    pub pushed_version: Option<i64>,
    pub pushed_at: Option<String>,
    /// Result of the last push: `never`, `pushed` or `error`.
    pub status: String,
    pub last_error: Option<String>,
    #[serde(skip)]
    #[cfg_attr(not(feature = "remote"), allow(dead_code))]
    pushed_fingerprint: Option<String>,
}

/// Where a destination stands, from `plan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The destination holds the source's current value.
    InSync,
    /// It holds what AEGIS pushed last, and the source has changed since.
    Drift,
    /// The item does not exist yet.
    Missing,
    /// Write-only provider: AEGIS pushed the current value; the provider cannot confirm it.
    Unknown,
    /// It holds a value AEGIS did not push (changed upstream, or there before AEGIS).
    Conflict,
    /// The state could not be read.
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanItem {
    #[serde(flatten)]
    pub destination: Destination,
    pub state: State,
    pub source_version: Option<i64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyItem {
    #[serde(rename = "ref")]
    pub reference: String,
    pub provider: String,
    pub item: String,
    pub before: State,
    /// `pushed`, `skipped` or `error`.
    pub outcome: String,
    pub detail: String,
}

const COLS: &str = "d.id, s.ref, d.provider, d.item, d.environment, d.added_at, d.added_by,
    d.pushed_version, d.pushed_at, d.status, d.last_error, d.pushed_fingerprint";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Destination> {
    Ok(Destination {
        id: r.get(0)?,
        reference: r.get(1)?,
        provider: r.get(2)?,
        item: r.get(3)?,
        environment: r.get(4)?,
        added_at: r.get(5)?,
        added_by: r.get(6)?,
        pushed_version: r.get(7)?,
        pushed_at: r.get(8)?,
        status: r.get(9)?,
        last_error: r.get(10)?,
        pushed_fingerprint: r.get(11)?,
    })
}

/// Environment an item names, where its id says (SSM paths, GitHub environments).
fn item_environment(cfg: &ProviderConfig, item: &str) -> Option<String> {
    match cfg {
        ProviderConfig::Github { .. } => item
            .strip_prefix("environments/")
            .and_then(|r| r.split('/').next())
            .map(crate::registry::model::normalize_env),
        _ => providers::infer_env(item),
    }
}

/// The one spelling of an item, so that `UNIQUE(provider, item)` means one place. GitHub
/// secret names are case-insensitive (GitHub stores them upper-case) and may not start with
/// `GITHUB_`; path segments are never `.` or `..`.
fn canonical_item(cfg: &ProviderConfig, item: &str) -> Result<String> {
    if item.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(Error::invalid("an item cannot contain . or .. segments"));
    }
    match cfg {
        ProviderConfig::Github { .. } => {
            let Some((scope, name)) = item.rsplit_once("/secrets/") else {
                return Ok(item.to_string());
            };
            let name = name.to_ascii_uppercase();
            if name.starts_with("GITHUB_") {
                return Err(Error::invalid(
                    "GitHub secret names cannot start with GITHUB_",
                ));
            }
            Ok(format!("{scope}/secrets/{name}"))
        }
        _ => Ok(item.to_string()),
    }
}

/// Declare that `reference`'s value is deployed to `item` of `provider`.
pub fn add(
    reg: &Registry,
    reference: &str,
    provider: &str,
    item: &str,
    by: &str,
) -> Result<Destination> {
    let s = crate::secrets::get(reg, reference)?;
    let cfg = providers::get(reg, provider)?;
    let kind = cfg.kind();
    if !providers::capabilities(kind).capabilities.write {
        return Err(Error::unsupported(format!(
            "{kind} cannot be a destination{}",
            if kind.starts_with("aws-") {
                " in this build (feature `aws`)"
            } else {
                ""
            }
        )));
    }
    if item.is_empty() || item.len() > 512 || item.chars().any(|c| c.is_control()) {
        return Err(Error::invalid("invalid item"));
    }
    let item = canonical_item(&cfg, item)?;
    let item = item.as_str();
    if let Some(e) = item_environment(&cfg, item)
        && e != s.environment
    {
        return Err(Error::denied(format!(
            "{item} belongs to {e} but {} is a {} ref; production and other environments keep separate destinations",
            s.reference, s.environment
        )));
    }
    // One source of truth: the destination must not be where a ref reads its value from.
    let source_of: Option<String> = reg
        .conn
        .query_row(
            "SELECT ref FROM secrets WHERE provider=?1 AND external_id=?2 AND ref LIKE 'aegis://%'",
            params![provider, item],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(r) = source_of {
        return Err(Error::conflict(format!(
            "{provider}:{item} is the source of {r}; a source cannot also be a destination"
        )));
    }
    let taken: Option<String> = reg
        .conn
        .query_row(
            "SELECT s.ref FROM destinations d JOIN secrets s ON s.id=d.secret_id
             WHERE d.provider=?1 AND d.item=?2",
            params![provider, item],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(r) = taken {
        return Err(Error::conflict(format!(
            "{provider}:{item} is already the destination of {r}"
        )));
    }
    let id: i64 =
        reg.conn
            .query_row("SELECT id FROM secrets WHERE ref=?1", [&s.reference], |r| {
                r.get(0)
            })?;
    reg.conn.execute(
        "INSERT INTO destinations(secret_id, provider, item, environment, added_at, added_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id,
            provider,
            item,
            s.environment,
            crate::paths::now_rfc3339(),
            by
        ],
    )?;
    get(reg, provider, item)
}

pub fn get(reg: &Registry, provider: &str, item: &str) -> Result<Destination> {
    reg.conn
        .query_row(
            &format!(
                "SELECT {COLS} FROM destinations d JOIN secrets s ON s.id=d.secret_id
                 WHERE d.provider=?1 AND d.item=?2"
            ),
            params![provider, item],
            row,
        )
        .optional()?
        .ok_or_else(|| Error::not_found(format!("no destination {provider}:{item}")))
}

/// Destinations, optionally of one ref or one provider.
pub fn list(
    reg: &Registry,
    reference: Option<&str>,
    provider: Option<&str>,
) -> Result<Vec<Destination>> {
    let r = reference.map(crate::manifest::normalize_ref).transpose()?;
    let mut st = reg.conn.prepare(&format!(
        "SELECT {COLS} FROM destinations d JOIN secrets s ON s.id=d.secret_id
         WHERE (?1 IS NULL OR s.ref=?1) AND (?2 IS NULL OR d.provider=?2)
         ORDER BY s.ref, d.provider, d.item"
    ))?;
    Ok(st
        .query_map(params![r, provider], row)?
        .collect::<rusqlite::Result<_>>()?)
}

/// Stop tracking a destination. The item and its value stay where they are.
pub fn remove(reg: &Registry, provider: &str, item: &str) -> Result<Destination> {
    let d = get(reg, provider, item)?;
    reg.conn
        .execute("DELETE FROM destinations WHERE id=?1", [d.id])?;
    Ok(d)
}

/// The source of a ref's value: `(value, version)`. Vault refs give their current version;
/// linked refs are read from their provider (dynamic credentials cannot be synced).
pub type Source<'a> = dyn FnMut(&str) -> Result<(SecretValue, Option<i64>)> + 'a;

/// A `Source` reading the vault, or the provider a ref is linked to.
#[cfg(feature = "remote")]
pub fn source<'a>(reg: &'a Registry, vault: &'a crate::vault::Vault) -> Box<Source<'a>> {
    Box::new(
        move |reference: &str| match crate::secrets::remote_target(reg, reference)? {
            None => {
                let s = crate::secrets::get(reg, reference)?;
                let v = crate::secrets::read_vault_value(reg, vault, reference)?;
                Ok((v, s.current_version))
            }
            Some((provider, ext)) => {
                if providers::leases::is_lease(&ext) {
                    return Err(Error::unsupported(
                        "dynamic credentials are issued per run and cannot be synced",
                    ));
                }
                let cfg = providers::get(reg, &provider)?;
                Ok((providers::block_on(providers::read(&cfg, &ext))??, None))
            }
        },
    )
}

#[cfg(any(feature = "remote", test))]
fn classify(
    d: &Destination,
    remote: &Remote,
    source_fp: &str,
    fp: &Fingerprinter,
) -> (State, String) {
    match remote {
        Remote::Missing => (State::Missing, "the item does not exist yet".into()),
        Remote::Value { value, .. } => {
            let now = fp.fingerprint(value.expose());
            if now == source_fp {
                (State::InSync, "holds the source's current value".into())
            } else if d.pushed_fingerprint.as_deref() == Some(now.as_str()) {
                (
                    State::Drift,
                    "holds the value AEGIS pushed last; the source has changed since".into(),
                )
            } else {
                (
                    State::Conflict,
                    if d.pushed_fingerprint.is_some() {
                        "changed at the destination after AEGIS pushed".into()
                    } else {
                        "holds a value AEGIS never pushed".into()
                    },
                )
            }
        }
        Remote::WriteOnly { updated_at } => {
            let when = d.pushed_at.as_deref().unwrap_or("never");
            // Changed at the provider after AEGIS's last push (two minutes of clock slack).
            let changed_after = match (updated_at.as_deref(), d.pushed_at.as_deref()) {
                (Some(u), Some(p)) => matches!(
                    (crate::paths::parse_ts(u), crate::paths::parse_ts(p)),
                    (Some(u), Some(p)) if u > p + time::Duration::seconds(120)
                ),
                _ => false,
            };
            if d.pushed_fingerprint.is_some() && changed_after {
                (
                    State::Conflict,
                    format!(
                        "write-only: changed at the provider ({}) after AEGIS pushed it at {when}",
                        updated_at.as_deref().unwrap_or_default()
                    ),
                )
            } else if d.pushed_fingerprint.as_deref() == Some(source_fp) {
                (
                    State::Unknown,
                    format!(
                        "write-only: AEGIS pushed the current value at {when}; the provider cannot confirm it"
                    ),
                )
            } else if d.pushed_fingerprint.is_some() {
                (
                    State::Drift,
                    format!("write-only: last push at {when} is older than the source"),
                )
            } else {
                (
                    State::Conflict,
                    format!(
                        "write-only: the item exists{} and AEGIS never pushed it",
                        updated_at
                            .as_deref()
                            .map(|u| format!(" (updated {u})"))
                            .unwrap_or_default()
                    ),
                )
            }
        }
    }
}

/// Compare every selected destination with its source. Read-only.
#[cfg(feature = "remote")]
pub fn plan(
    reg: &Registry,
    source: &mut Source<'_>,
    fp: &Fingerprinter,
    reference: Option<&str>,
    provider: Option<&str>,
) -> Result<Vec<PlanItem>> {
    let mut out = vec![];
    for d in list(reg, reference, provider)? {
        let (state, source_version, detail) = match state_of(reg, source, fp, &d) {
            Ok((s, v, m, _)) => (s, v, m),
            Err(e) => (State::Error, None, e.message),
        };
        out.push(PlanItem {
            destination: d,
            state,
            source_version,
            detail,
        });
    }
    Ok(out)
}

#[cfg(feature = "remote")]
fn state_of(
    reg: &Registry,
    source: &mut Source<'_>,
    fp: &Fingerprinter,
    d: &Destination,
) -> Result<(State, Option<i64>, String, (SecretValue, String))> {
    let cfg = providers::get(reg, &d.provider)?;
    let (value, version) = source(&d.reference)?;
    let source_fp = fp.fingerprint(value.expose());
    let remote = providers::block_on(providers::remote_state(&cfg, &d.item))??;
    let (s, m) = classify(d, &remote, &source_fp, fp);
    Ok((s, version, m, (value, source_fp)))
}

/// Push the source value to every selected destination that needs it (`drift`, `missing`,
/// and `conflict` only with `overwrite_conflicts`). Each item is recorded in the audit log
/// by the caller (`admin::sync_apply`).
#[cfg(feature = "remote")]
pub fn apply(
    reg: &Registry,
    source: &mut Source<'_>,
    fp: &Fingerprinter,
    reference: Option<&str>,
    provider: Option<&str>,
    overwrite_conflicts: bool,
) -> Result<Vec<ApplyItem>> {
    let mut out = vec![];
    for d in list(reg, reference, provider)? {
        let item = |before, outcome: &str, detail: String| ApplyItem {
            reference: d.reference.clone(),
            provider: d.provider.clone(),
            item: d.item.clone(),
            before,
            outcome: outcome.into(),
            detail,
        };
        let (before, version, detail, (value, source_fp)) = match state_of(reg, source, fp, &d) {
            Ok(x) => x,
            Err(e) => {
                record(reg, &d, "error", None, None, Some(&e.message))?;
                out.push(item(State::Error, "error", e.message));
                continue;
            }
        };
        let push = match before {
            State::Drift | State::Missing => true,
            State::Conflict => overwrite_conflicts,
            State::InSync | State::Unknown | State::Error => false,
        };
        if !push {
            out.push(item(
                before,
                "skipped",
                if before == State::Conflict {
                    format!("{detail}; rerun with --overwrite-conflicts to replace it")
                } else {
                    detail
                },
            ));
            continue;
        }
        let cfg = providers::get(reg, &d.provider)?;
        match providers::block_on(providers::push(&cfg, &d.item, &value))? {
            Ok(remote_version) => {
                record(
                    reg,
                    &d,
                    "pushed",
                    Some(&source_fp),
                    remote_version.or(version),
                    None,
                )?;
                out.push(item(before, "pushed", "pushed the source value".into()));
            }
            Err(e) => {
                record(reg, &d, "error", None, None, Some(&e.message))?;
                out.push(item(before, "error", e.message));
            }
        }
    }
    Ok(out)
}

#[cfg(feature = "remote")]
fn record(
    reg: &Registry,
    d: &Destination,
    status: &str,
    fingerprint: Option<&str>,
    version: Option<i64>,
    error: Option<&str>,
) -> Result<()> {
    if status == "pushed" {
        reg.conn.execute(
            "UPDATE destinations SET status='pushed', pushed_fingerprint=?1, pushed_version=?2,
             pushed_at=?3, last_error=NULL WHERE id=?4",
            params![fingerprint, version, crate::paths::now_rfc3339(), d.id],
        )?;
    } else {
        reg.conn.execute(
            "UPDATE destinations SET status=?1, last_error=?2 WHERE id=?3",
            params![status, error, d.id],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dest(pushed: Option<&str>) -> Destination {
        Destination {
            id: 1,
            reference: "aegis://a/development/x".into(),
            provider: "p".into(),
            item: "i".into(),
            environment: "development".into(),
            added_at: String::new(),
            added_by: String::new(),
            pushed_version: None,
            pushed_at: pushed.map(|_| "2026-01-01T00:00:00Z".into()),
            status: "never".into(),
            last_error: None,
            pushed_fingerprint: pushed.map(str::to_string),
        }
    }

    #[test]
    fn states_follow_fingerprints() {
        let fp = Fingerprinter::for_values([7; 32]);
        let f = |s: &str| fp.fingerprint(s.as_bytes());
        let val = |s: &str| Remote::Value {
            value: SecretValue::from_str_value(s),
            version: Some(1),
        };
        let wo = Remote::WriteOnly { updated_at: None };
        let c = |d: &Destination, r: &Remote, src: &str| classify(d, r, &f(src), &fp).0;
        assert_eq!(c(&dest(None), &Remote::Missing, "a"), State::Missing);
        assert_eq!(c(&dest(None), &val("a"), "a"), State::InSync);
        assert_eq!(c(&dest(None), &val("other"), "a"), State::Conflict);
        assert_eq!(c(&dest(Some(&f("old"))), &val("old"), "a"), State::Drift);
        assert_eq!(
            c(&dest(Some(&f("old"))), &val("edited"), "a"),
            State::Conflict
        );
        assert_eq!(c(&dest(Some(&f("a"))), &wo, "a"), State::Unknown);
        assert_eq!(c(&dest(Some(&f("old"))), &wo, "a"), State::Drift);
        assert_eq!(c(&dest(None), &wo, "a"), State::Conflict);
        // changed at the provider after the last push: a conflict, not "in sync"
        let mut pushed = dest(Some(&f("a")));
        pushed.pushed_at = Some("2026-01-01T00:00:00Z".into());
        let later = Remote::WriteOnly {
            updated_at: Some("2026-01-02T00:00:00Z".into()),
        };
        let same = Remote::WriteOnly {
            updated_at: Some("2026-01-01T00:00:01Z".into()),
        };
        assert_eq!(c(&pushed, &later, "a"), State::Conflict);
        assert_eq!(c(&pushed, &same, "a"), State::Unknown);
        // details never carry values
        let (_, m) = classify(&dest(None), &val("visible-value"), &f("a"), &fp);
        assert!(!m.contains("visible-value"));
    }
}
