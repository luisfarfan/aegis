//! Dependency Graph, materialized in the `edges` table (ADR 0003).
//!
//! Node ids: `project:<id>`, `name:<VAR>`, `value:<fp-prefix>`, `secret:<ref>`,
//! `file:<id>`, `service:<name>`, `provider:<name>`.
//! Every edge is `confirmed` (declared by a manifest, binding, import or service) or
//! `inferred` (code references, equal fingerprints). AEGIS never concludes that a secret
//! is unused from the absence of edges.

use crate::error::{Error, Result};
use crate::registry::Registry;
use rusqlite::params;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub fn rebuild_edges(reg: &Registry) -> Result<()> {
    reg.atomic(|| fill_edges(reg))
}

fn fill_edges(reg: &Registry) -> Result<()> {
    let c = &reg.conn;
    c.execute("DELETE FROM edges", [])?;
    // project requires NAME (examples, manifest requirements → confirmed; code refs → inferred)
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'project', CAST(o.project_id AS TEXT), 'requires', 'name', o.name,
           CASE WHEN o.role='requirement' THEN 'confirmed' ELSE 'inferred' END, f.kind
         FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
         WHERE o.project_id IS NOT NULL AND o.role IN ('requirement','reference')",
        [],
    )?;
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'project', CAST(o.project_id AS TEXT), 'defines', 'name', o.name, 'confirmed', f.kind
         FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
         WHERE o.project_id IS NOT NULL AND o.role='definition'",
        [],
    )?;
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'project', CAST(o.project_id AS TEXT), 'declares', 'name', o.name, 'confirmed', o.context
         FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
         WHERE o.project_id IS NOT NULL AND o.role='declaration'",
        [],
    )?;
    // project holds a copy of VALUE (fingerprint) — inferred relation between projects sharing values
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'project', CAST(o.project_id AS TEXT), 'holds_value', 'value', substr(o.fingerprint,1,12), 'inferred', o.name
         FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
         WHERE o.project_id IS NOT NULL AND o.fingerprint IS NOT NULL",
        [],
    )?;
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'secret', s.ref, 'same_value', 'value', substr(s.fingerprint,1,12), 'confirmed', NULL
         FROM secrets s WHERE s.fingerprint IS NOT NULL",
        [],
    )?;
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'secret', s.ref, 'stored_in', 'provider', s.provider, 'confirmed', NULL FROM secrets s",
        [],
    )?;
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'secret', s.ref, 'imported_from', 'file', CAST(o.file_id AS TEXT), 'confirmed', ss.relation
         FROM secret_sources ss JOIN secrets s ON s.id=ss.secret_id JOIN occurrences o ON o.id=ss.occurrence_id",
        [],
    )?;
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'project', CAST(b.project_id AS TEXT), 'binds', 'secret', b.ref, 'confirmed', b.access || ':' || b.key || '@' || b.environment
         FROM bindings b WHERE b.ref IS NOT NULL",
        [],
    )?;
    // services → secret (from applied service manifests)
    let mut st = c.prepare("SELECT name, manifest FROM services")?;
    let svcs: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    drop(st);
    for (name, manifest) in svcs {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&manifest)
            && let Some(r) = v
                .get("credential")
                .and_then(|c| c.get("ref"))
                .and_then(|r| r.as_str())
        {
            c.execute(
                    "INSERT OR IGNORE INTO edges VALUES('service', ?1, 'uses', 'secret', ?2, 'confirmed', 'service manifest')",
                    params![name, r],
                )?;
        }
    }
    c.execute(
        "INSERT OR IGNORE INTO edges SELECT 'project', CAST(b.project_id AS TEXT), 'consumes', 'service', e.src_id, 'confirmed', b.key
         FROM bindings b JOIN edges e ON e.src_kind='service' AND e.rel='uses' AND e.dst_id=b.ref WHERE b.access='brokered'",
        [],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct Consumer {
    pub project_id: i64,
    pub project: String,
    pub relation: String,
    pub confidence: String,
    pub evidence: Option<String>,
    pub worktrees: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Impact {
    #[serde(rename = "ref")]
    pub reference: String,
    pub provider: String,
    pub consumers: Vec<Consumer>,
    pub services: Vec<String>,
    pub copies: Vec<Location>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Location {
    pub project: Option<String>,
    pub file: String,
    pub line: Option<i64>,
    pub name: String,
    pub environment: Option<String>,
}

fn worktrees_of(reg: &Registry, project_id: i64) -> Result<Vec<String>> {
    let mut st = reg.conn.prepare(
        "SELECT DISTINCT w.path FROM files f JOIN worktrees w ON w.id=f.worktree_id WHERE f.project_id=?1 AND f.deleted=0 AND w.missing=0 ORDER BY 1",
    )?;
    let v = st
        .query_map([project_id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(v)
}

/// "Who uses this secret?" / "What happens if it is revoked?"
pub fn impact(reg: &Registry, secret_ref: &str) -> Result<Impact> {
    let (provider, fp): (String, Option<String>) = reg
        .conn
        .query_row(
            "SELECT provider, fingerprint FROM secrets WHERE ref=?1",
            [secret_ref],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| Error::not_found(format!("secret {secret_ref} not found")))?;
    let mut consumers = vec![];
    let mut st = reg.conn.prepare(
        "SELECT CAST(e.src_id AS INTEGER), p.name, e.rel, e.confidence, e.evidence FROM edges e JOIN projects p ON p.id=CAST(e.src_id AS INTEGER)
         WHERE e.src_kind='project' AND e.dst_kind='secret' AND e.dst_id=?1",
    )?;
    let rows: Vec<(i64, String, String, String, Option<String>)> = st
        .query_map([secret_ref], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(st);
    for (pid, name, rel, conf, ev) in rows {
        consumers.push(Consumer {
            project_id: pid,
            project: name,
            relation: rel,
            confidence: conf,
            evidence: ev,
            worktrees: worktrees_of(reg, pid)?,
        });
    }
    let mut copies = vec![];
    if let Some(fp) = &fp {
        let mut st = reg.conn.prepare(
            "SELECT p.id, p.name, f.path, o.line, o.name, o.environment FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
             LEFT JOIN projects p ON p.id=o.project_id WHERE o.fingerprint=?1 ORDER BY f.path",
        )?;
        let rows: Vec<(
            Option<i64>,
            Option<String>,
            String,
            Option<i64>,
            String,
            Option<String>,
        )> = st
            .query_map([fp], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        drop(st);
        for (pid, pname, file, line, name, env) in rows {
            if let Some(pid) = pid
                && !consumers.iter().any(|c| c.project_id == pid)
            {
                consumers.push(Consumer {
                    project_id: pid,
                    project: pname.clone().unwrap_or_default(),
                    relation: "holds_copy".into(),
                    confidence: "inferred".into(),
                    evidence: Some(format!("{name} has the same value")),
                    worktrees: worktrees_of(reg, pid)?,
                });
            }
            copies.push(Location {
                project: pname,
                file,
                line,
                name,
                environment: env,
            });
        }
    }
    let mut st = reg.conn.prepare(
        "SELECT src_id FROM edges WHERE src_kind='service' AND dst_kind='secret' AND dst_id=?1",
    )?;
    let services = st
        .query_map([secret_ref], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Impact {
        reference: secret_ref.to_string(),
        provider,
        consumers,
        services,
        copies,
        note: "Consumers are those known to AEGIS (bindings, services, value copies found by scans). Absence of a consumer does not prove the credential is unused.".into(),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Requirement {
    pub name: String,
    pub sources: Vec<String>,
    pub confidence: String,
    pub defined_in: Vec<String>,
    pub bound: Option<String>,
    pub status: String,
}

/// "What does this project need?" with satisfaction status for an environment.
pub fn project_requirements(
    reg: &Registry,
    project_id: i64,
    environment: Option<&str>,
) -> Result<Vec<Requirement>> {
    let env = environment.map(crate::registry::model::normalize_env);
    let mut reqs: BTreeMap<String, Requirement> = BTreeMap::new();
    let mut st = reg.conn.prepare(
        "SELECT o.name, f.kind, o.role FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
         WHERE o.project_id=?1 AND o.role IN ('requirement','reference')",
    )?;
    let rows: Vec<(String, String, String)> = st
        .query_map([project_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    drop(st);
    for (name, kind, role) in rows {
        let e = reqs.entry(name.clone()).or_insert(Requirement {
            name,
            sources: vec![],
            confidence: "inferred".into(),
            defined_in: vec![],
            bound: None,
            status: "missing".into(),
        });
        if !e.sources.contains(&kind) {
            e.sources.push(kind);
        }
        if role == "requirement" {
            e.confidence = "confirmed".into();
        }
    }
    // manifest bindings are requirements too
    let mut st = reg.conn.prepare(
        "SELECT key, environment, ref, access, required FROM bindings WHERE project_id=?1",
    )?;
    let binds: Vec<(String, String, Option<String>, String, bool)> = st
        .query_map([project_id], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get::<_, i64>(4)? != 0,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(st);
    for (key, benv, r, access, required) in binds {
        if let Some(e) = &env
            && &benv != e
            && benv != "any"
        {
            continue;
        }
        let e = reqs.entry(key.clone()).or_insert(Requirement {
            name: key,
            sources: vec![],
            confidence: "confirmed".into(),
            defined_in: vec![],
            bound: None,
            status: "missing".into(),
        });
        e.confidence = "confirmed".into();
        if !e.sources.contains(&"aegis_manifest".to_string()) {
            e.sources.push("aegis_manifest".into());
        }
        e.bound = Some(
            r.map(|r| format!("{access}:{r}"))
                .unwrap_or_else(|| format!("{access}:literal")),
        );
        if !required && e.status == "missing" {
            e.status = "optional".into();
        }
    }
    let mut st = reg.conn.prepare(
        "SELECT o.name, f.path, o.environment, o.value_kind FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
         WHERE o.project_id=?1 AND o.role='definition'",
    )?;
    let defs: Vec<(String, String, Option<String>, Option<String>)> = st
        .query_map([project_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (name, path, denv, vk) in defs {
        if let Some(r) = reqs.get_mut(&name) {
            let env_ok = match (&env, &denv) {
                (None, _) => true,
                (Some(e), Some(d)) => e == d || d == "default" || d == "local",
                (Some(_), None) => true,
            };
            if env_ok && !matches!(vk.as_deref(), Some("empty") | Some("placeholder")) {
                r.defined_in.push(path);
            }
        }
    }
    for r in reqs.values_mut() {
        if r.bound.is_some() {
            r.status = "bound".into();
        } else if !r.defined_in.is_empty() {
            r.status = "defined_locally".into();
        } else if r.status != "optional" && r.confidence == "inferred" {
            r.status = "unresolved".into();
        }
    }
    Ok(reqs.into_values().collect())
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateGroup {
    pub value_group: String,
    pub names: Vec<String>,
    pub projects: Vec<String>,
    pub locations: Vec<Location>,
    pub secret_refs: Vec<String>,
}

/// Same value (keyed fingerprint) stored in more than one place.
pub fn duplicates(reg: &Registry) -> Result<Vec<DuplicateGroup>> {
    let mut st = reg.conn.prepare(
        "SELECT o.fingerprint, p.name, f.path, o.line, o.name, o.environment FROM occurrences o
         JOIN files f ON f.id=o.file_id AND f.deleted=0 LEFT JOIN projects p ON p.id=o.project_id
         WHERE o.fingerprint IN (SELECT o2.fingerprint FROM occurrences o2 JOIN files f2 ON f2.id=o2.file_id AND f2.deleted=0
                                 WHERE o2.fingerprint IS NOT NULL GROUP BY o2.fingerprint HAVING COUNT(DISTINCT o2.file_id) > 1)
         ORDER BY o.fingerprint, f.path",
    )?;
    let rows: Vec<(
        String,
        Option<String>,
        String,
        Option<i64>,
        String,
        Option<String>,
    )> = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut groups: BTreeMap<String, DuplicateGroup> = BTreeMap::new();
    for (fp, project, file, line, name, env) in rows {
        let g = groups.entry(fp.clone()).or_insert(DuplicateGroup {
            value_group: fp[..8].to_string(),
            names: vec![],
            projects: vec![],
            locations: vec![],
            secret_refs: vec![],
        });
        if !g.names.contains(&name) {
            g.names.push(name.clone());
        }
        if let Some(p) = &project
            && !g.projects.contains(p)
        {
            g.projects.push(p.clone());
        }
        g.locations.push(Location {
            project,
            file,
            line,
            name,
            environment: env,
        });
    }
    for (fp, g) in groups.iter_mut() {
        let mut st = reg
            .conn
            .prepare("SELECT ref FROM secrets WHERE fingerprint=?1")?;
        g.secret_refs = st
            .query_map([fp], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
    }
    Ok(groups.into_values().collect())
}

/// Where a value was seen: a vault/provider ref or a scanned file.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Place {
    pub kind: &'static str,
    pub label: String,
    pub environment: String,
}

/// One value seen in a production location and in a non-production one (informational:
/// AEGIS never splits or rotates it on its own).
#[derive(Debug, Clone, Serialize)]
pub struct SharedAcrossEnvironments {
    pub value_group: String,
    pub production: Vec<Place>,
    pub non_production: Vec<Place>,
}

fn tier(env: &str) -> Option<bool> {
    match crate::registry::model::normalize_env(env).as_str() {
        "production" => Some(true),
        "development" | "local" | "test" | "staging" => Some(false),
        _ => None,
    }
}

/// Every place a fingerprinted value lives, by fingerprint: refs (vault values and
/// fingerprinted provider values) and scanned occurrences in live files.
fn places_by_fingerprint(reg: &Registry) -> Result<BTreeMap<String, Vec<Place>>> {
    let mut out: BTreeMap<String, Vec<Place>> = BTreeMap::new();
    let mut st = reg.conn.prepare(
        "SELECT fingerprint, ref, environment FROM secrets WHERE fingerprint IS NOT NULL",
    )?;
    for row in st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })? {
        let (fp, label, env) = row?;
        out.entry(fp).or_default().push(Place {
            kind: "ref",
            label,
            environment: crate::registry::model::normalize_env(&env),
        });
    }
    let mut st = reg.conn.prepare(
        "SELECT o.fingerprint, f.path, o.name, COALESCE(o.environment, f.environment, 'default')
         FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0 WHERE o.fingerprint IS NOT NULL",
    )?;
    for row in st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })? {
        let (fp, path, name, env) = row?;
        let p = Place {
            kind: "file",
            label: format!("{path}#{name}"),
            environment: crate::registry::model::normalize_env(&env),
        };
        let v = out.entry(fp).or_default();
        if !v.contains(&p) {
            v.push(p);
        }
    }
    Ok(out)
}

/// Values present in both a production-tier and a non-production-tier location.
pub fn shared_across_environments(reg: &Registry) -> Result<Vec<SharedAcrossEnvironments>> {
    let mut out = vec![];
    for (fp, places) in places_by_fingerprint(reg)? {
        let (mut prod, mut non) = (vec![], vec![]);
        for p in places {
            match tier(&p.environment) {
                Some(true) => prod.push(p),
                Some(false) => non.push(p),
                None => {}
            }
        }
        if !prod.is_empty() && !non.is_empty() {
            out.push(SharedAcrossEnvironments {
                value_group: fp[..8].to_string(),
                production: prod,
                non_production: non,
            });
        }
    }
    Ok(out)
}

/// Whether the value of `reference` is also present in the other tier.
pub fn ref_shared_across_environments(reg: &Registry, reference: &str) -> Result<bool> {
    Ok(shared_across_environments(reg)?.iter().any(|g| {
        g.production
            .iter()
            .chain(g.non_production.iter())
            .any(|p| p.kind == "ref" && p.label == reference)
    }))
}

/// Two or more refs holding the same value.
#[derive(Debug, Clone, Serialize)]
pub struct RefDuplicate {
    pub value_group: String,
    pub refs: Vec<String>,
}

pub fn ref_duplicates(reg: &Registry) -> Result<Vec<RefDuplicate>> {
    let mut st = reg.conn.prepare(
        "SELECT fingerprint, group_concat(ref, char(10)) FROM secrets WHERE fingerprint IS NOT NULL
         GROUP BY fingerprint HAVING COUNT(*) > 1 ORDER BY fingerprint",
    )?;
    let v = st
        .query_map([], |r| {
            let fp: String = r.get(0)?;
            let refs: String = r.get(1)?;
            let mut refs: Vec<String> = refs.split('\n').map(str::to_string).collect();
            refs.sort();
            Ok(RefDuplicate {
                value_group: fp[..8].to_string(),
                refs,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

#[derive(Debug, Clone, Serialize)]
pub struct Conflict {
    pub project: String,
    pub environment: String,
    pub name: String,
    pub distinct_values: usize,
    pub files: Vec<String>,
}

/// Incompatible configuration: within one project and environment, a name is defined in
/// several files with different values.
pub fn conflicts(reg: &Registry) -> Result<Vec<Conflict>> {
    let mut st = reg.conn.prepare(
        "SELECT p.name, COALESCE(o.environment,'default'), o.name, COUNT(DISTINCT o.fingerprint), group_concat(DISTINCT f.path)
         FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0 JOIN projects p ON p.id=o.project_id
         JOIN worktrees w ON w.id=f.worktree_id
         WHERE o.role='definition' AND o.fingerprint IS NOT NULL
         GROUP BY p.id, w.id, COALESCE(o.environment,'default'), o.name HAVING COUNT(DISTINCT o.fingerprint) > 1",
    )?;
    let rows = st.query_map([], |r| {
        let files: String = r.get(4)?;
        Ok(Conflict {
            project: r.get(0)?,
            environment: r.get(1)?,
            name: r.get(2)?,
            distinct_values: r.get::<_, i64>(3)? as usize,
            files: files.split(',').map(str::to_string).collect(),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[derive(Debug, Clone, Serialize)]
pub struct NameCollision {
    pub name: String,
    pub distinct_values: usize,
    pub projects: Vec<String>,
}

/// Same variable name, different values across projects/environments: these are
/// **different secrets** and must not be merged (spec §9).
pub fn name_collisions(reg: &Registry) -> Result<Vec<NameCollision>> {
    let mut st = reg.conn.prepare(
        "SELECT o.name, COUNT(DISTINCT o.fingerprint), group_concat(DISTINCT p.name)
         FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0 LEFT JOIN projects p ON p.id=o.project_id
         WHERE o.fingerprint IS NOT NULL GROUP BY o.name HAVING COUNT(DISTINCT o.fingerprint) > 1 ORDER BY o.name",
    )?;
    let rows = st.query_map([], |r| {
        let p: Option<String> = r.get(2)?;
        Ok(NameCollision {
            name: r.get(0)?,
            distinct_values: r.get::<_, i64>(1)? as usize,
            projects: p
                .map(|p| p.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphEdge {
    pub source: String,
    pub target: String,
    pub rel: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphView {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub truncated: bool,
}

/// Graph export for visualization. `focus`: optional node id (e.g. `secret:aegis://...` or
/// `project:3`) — returns its 2-hop neighbourhood. Names-only edges are included only for
/// credential-classified names to keep the picture readable.
pub fn export(reg: &Registry, focus: Option<&str>, limit: usize) -> Result<GraphView> {
    let mut st = reg.conn.prepare(
        "SELECT e.src_kind, e.src_id, e.rel, e.dst_kind, e.dst_id, e.confidence FROM edges e
         WHERE e.dst_kind != 'name' OR EXISTS (SELECT 1 FROM occurrences o WHERE o.name=e.dst_id AND o.classification='credential')",
    )?;
    let all: Vec<(String, String, String, String, String, String)> = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let id = |k: &str, i: &str| format!("{k}:{i}");
    let mut keep: Vec<&(String, String, String, String, String, String)> = all.iter().collect();
    if let Some(f) = focus {
        let mut frontier: BTreeSet<String> = [f.to_string()].into();
        let mut selected: BTreeSet<usize> = BTreeSet::new();
        for _ in 0..2 {
            let mut next = BTreeSet::new();
            for (i, e) in all.iter().enumerate() {
                let (s, d) = (id(&e.0, &e.1), id(&e.3, &e.4));
                if frontier.contains(&s) || frontier.contains(&d) {
                    selected.insert(i);
                    next.insert(s);
                    next.insert(d);
                }
            }
            frontier.extend(next);
        }
        keep = selected.into_iter().map(|i| &all[i]).collect();
    }
    let truncated = keep.len() > limit;
    keep.truncate(limit);
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let mut st = reg.conn.prepare("SELECT id, name FROM projects")?;
    let projects: BTreeMap<String, String> = st
        .query_map([], |r| {
            Ok((r.get::<_, i64>(0)?.to_string(), r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut st = reg.conn.prepare("SELECT id, path FROM files")?;
    let files: BTreeMap<String, String> = st
        .query_map([], |r| {
            Ok((r.get::<_, i64>(0)?.to_string(), r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut nodes = BTreeMap::new();
    let mut edges = vec![];
    for e in keep {
        for (k, i) in [(&e.0, &e.1), (&e.3, &e.4)] {
            let nid = id(k, i);
            let label = match k.as_str() {
                "project" => projects.get(i).cloned().unwrap_or_else(|| i.clone()),
                "file" => files
                    .get(i)
                    .and_then(|p| p.rsplit('/').next().map(str::to_string))
                    .unwrap_or_else(|| i.clone()),
                "value" => format!("value #{}", &i[..i.len().min(8)]),
                _ => i.clone(),
            };
            names.insert(nid.clone(), label.clone());
            nodes.entry(nid.clone()).or_insert(GraphNode {
                id: nid,
                kind: k.clone(),
                label,
            });
        }
        edges.push(GraphEdge {
            source: id(&e.0, &e.1),
            target: id(&e.3, &e.4),
            rel: e.2.clone(),
            confidence: e.5.clone(),
        });
    }
    Ok(GraphView {
        nodes: nodes.into_values().collect(),
        edges,
        truncated,
    })
}

pub fn edge_count(reg: &Registry) -> Result<i64> {
    Ok(reg
        .conn
        .query_row("SELECT COUNT(*) FROM edges", params![], |r| r.get(0))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(reg: &Registry, reference: &str, env: &str, fp: &str) {
        reg.conn
            .execute(
                "INSERT INTO secrets(ref,name,namespace,environment,classification,provider,provenance,verification,fingerprint,created_at,updated_at)
                 VALUES(?1,'N','app',?2,'sensitive','aegis-vault','declared','verified',?3,'t','t')",
                rusqlite::params![reference, env, fp],
            )
            .unwrap();
    }

    #[test]
    fn values_shared_between_production_and_development_are_reported() {
        let reg = Registry::in_memory().unwrap();
        let shared = "a".repeat(32);
        let dev_only = "b".repeat(32);
        secret(&reg, "aegis://app/production/key", "production", &shared);
        secret(&reg, "aegis://app/development/key", "development", &shared);
        secret(
            &reg,
            "aegis://app/development/other",
            "development",
            &dev_only,
        );
        secret(&reg, "aegis://app/test/other", "test", &dev_only);
        let s = shared_across_environments(&reg).unwrap();
        assert_eq!(
            s.len(),
            1,
            "two non-production copies are not a DEV/PROD notice"
        );
        assert_eq!(s[0].value_group, "aaaaaaaa");
        assert_eq!(s[0].production[0].label, "aegis://app/production/key");
        assert_eq!(s[0].non_production[0].environment, "development");
        assert!(ref_shared_across_environments(&reg, "aegis://app/development/key").unwrap());
        assert!(!ref_shared_across_environments(&reg, "aegis://app/test/other").unwrap());
        let d = ref_duplicates(&reg).unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!(
            d[1].refs,
            vec!["aegis://app/development/other", "aegis://app/test/other"]
        );
    }

    #[test]
    fn scanned_files_count_with_their_environment() {
        let reg = Registry::in_memory().unwrap();
        let fp = "c".repeat(32);
        secret(&reg, "aegis://app/production/db", "prod", &fp);
        reg.conn.execute_batch(
            "INSERT INTO files(id,path,kind,environment,size,mtime_ns,inode,scanned_at) VALUES(1,'/code/app/.env.local','dotenv','local',1,1,1,'t');",
        ).unwrap();
        reg.conn
            .execute(
                "INSERT INTO occurrences(file_id,name,role,classification,fingerprint,environment) VALUES(1,'DB_URL','definition','sensitive',?1,'local')",
                [&fp],
            )
            .unwrap();
        let s = shared_across_environments(&reg).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].non_production[0].kind, "file");
        assert_eq!(s[0].non_production[0].label, "/code/app/.env.local#DB_URL");
        // A deleted file no longer counts.
        reg.conn.execute("UPDATE files SET deleted=1", []).unwrap();
        assert!(shared_across_environments(&reg).unwrap().is_empty());
    }
}
