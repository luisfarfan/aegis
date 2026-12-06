//! Cross-project refs (ADR 0016).
//!
//! A manifest is data from a working tree, which a cloned repository or an agent may have
//! written. Its refs are therefore confined to its own project's namespace: `aegis run`
//! (and profile approval) inject a ref from another namespace only if a human shared that
//! namespace with the project (`aegis secret share <namespace> --with <project>`).

use crate::error::{Error, Result};
use crate::manifest::parse_ref;
use crate::registry::Registry;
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

#[cfg(test)]
mod tests {
    use super::*;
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
