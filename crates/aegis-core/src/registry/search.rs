//! Global search (FTS5) over variables, secrets, projects, providers and services.

use super::Registry;
use crate::error::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SearchHit {
    pub kind: String,
    pub id: String,
    pub name: String,
    pub project: Option<String>,
    pub environment: Option<String>,
    pub provider: Option<String>,
    pub detail: Option<String>,
    pub score: f64,
}

impl Registry {
    /// Rebuild the FTS index from the relational tables. Values never enter the index.
    pub fn rebuild_search_index(&self) -> Result<()> {
        self.atomic(|| self.fill_search_index())
    }

    fn fill_search_index(&self) -> Result<()> {
        let c = &self.conn;
        c.execute("DELETE FROM search", [])?;
        // variable: one row per (name, project, environment) with classification + kinds
        c.execute(
            "INSERT INTO search(kind,item_id,name,project,environment,provider,extra)
             SELECT 'variable', o.name || '@' || COALESCE(p.name,'-'), o.name || ' ' || replace(o.name,'_',' '),
                    COALESCE(p.name,''), COALESCE(group_concat(DISTINCT o.environment),''),
                    'local', group_concat(DISTINCT o.classification) || ' ' || group_concat(DISTINCT f.kind)
                    || ' ' || COALESCE(group_concat(DISTINCT o.detector),'')
             FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
             LEFT JOIN projects p ON p.id=o.project_id
             GROUP BY o.name, p.name",
            [],
        )?;
        c.execute(
            "INSERT INTO search(kind,item_id,name,project,environment,provider,extra)
             SELECT 'secret', ref, name || ' ' || replace(name,'_',' ') || ' ' || ref || ' ' || aliases, namespace, environment, provider,
                    classification || ' ' || COALESCE(kind,'') || ' ' || COALESCE(service,'') || ' ' || tags || ' ' || COALESCE(description,'')
             FROM secrets",
            [],
        )?;
        c.execute(
            "INSERT INTO search(kind,item_id,name,project,environment,provider,extra)
             SELECT 'project', CAST(p.id AS TEXT), p.name || ' ' || replace(p.name,'-',' '), p.name, '', '', p.kind || ' ' || r.name
             FROM projects p JOIN repositories r ON r.id=p.repository_id",
            [],
        )?;
        c.execute(
            "INSERT INTO search(kind,item_id,name,project,environment,provider,extra)
             SELECT 'provider', name, name, '', '', kind, status FROM providers",
            [],
        )?;
        c.execute(
            "INSERT INTO search(kind,item_id,name,project,environment,provider,extra)
             SELECT 'service', name, name, '', '', 'gateway', manifest FROM services",
            [],
        )?;
        Ok(())
    }

    pub fn search(&self, q: &SearchQuery) -> Result<Vec<SearchHit>> {
        let limit = q.limit.unwrap_or(50).clamp(1, 500) as i64;
        let fts = fts_query(&q.text);
        let mut sql = String::from(
            "SELECT kind, item_id, name, project, environment, provider, extra, bm25(search, 0,0,10,3,1,1,1) AS score FROM search WHERE 1=1",
        );
        let mut args: Vec<String> = vec![];
        if let Some(f) = &fts {
            sql.push_str(" AND search MATCH ?");
            args.push(f.clone());
        }
        if let Some(k) = &q.kind {
            sql.push_str(" AND kind = ?");
            args.push(k.clone());
        }
        if let Some(p) = &q.project {
            sql.push_str(" AND project = ?");
            args.push(p.clone());
        }
        if let Some(e) = &q.environment {
            sql.push_str(" AND (',' || environment || ',') LIKE ?");
            args.push(format!("%,{},%", crate::registry::model::normalize_env(e)));
        }
        if let Some(p) = &q.provider {
            sql.push_str(" AND provider = ?");
            args.push(p.clone());
        }
        if let Some(c) = &q.classification {
            sql.push_str(" AND extra LIKE ?");
            args.push(format!("%{c}%"));
        }
        if let Some(t) = &q.tag {
            sql.push_str(" AND extra LIKE ?");
            args.push(format!("%\"{t}\"%"));
        }
        sql.push_str(if fts.is_some() {
            " ORDER BY score LIMIT ?"
        } else {
            " ORDER BY kind, name LIMIT ?"
        });
        let mut stmt = self.conn.prepare(&sql)?;
        let mut params_vec: Vec<&dyn rusqlite::ToSql> =
            args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
        params_vec.push(&limit);
        let rows = stmt.query_map(params_vec.as_slice(), |r| {
            let kind: String = r.get(0)?;
            let id: String = r.get(1)?;
            let name: String = r.get(2)?;
            let project: String = r.get(3)?;
            let env: String = r.get(4)?;
            let provider: String = r.get(5)?;
            let extra: String = r.get(6)?;
            let score: f64 = r.get(7)?;
            Ok((kind, id, name, project, env, provider, extra, score))
        })?;
        let mut out = vec![];
        for row in rows {
            let (kind, id, name, project, env, provider, extra, score) = row?;
            let display = match kind.as_str() {
                "variable" => id.split('@').next().unwrap_or(&name).to_string(),
                "secret" => name.split(' ').next().unwrap_or(&name).to_string(),
                "project" => project.clone(),
                _ => name.clone(),
            };
            let detail = match kind.as_str() {
                "service" => None,
                _ => Some(
                    extra
                        .split_whitespace()
                        .take(6)
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
            };
            out.push(SearchHit {
                kind,
                id,
                name: display,
                project: (!project.is_empty()).then_some(project),
                environment: (!env.is_empty() && env != ",").then_some(env),
                provider: (!provider.is_empty()).then_some(provider),
                detail,
                score: -score,
            });
        }
        Ok(out)
    }
}

/// Turn free text into a safe FTS5 query: every token becomes a quoted prefix term.
pub fn fts_query(text: &str) -> Option<String> {
    let terms: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .take(8)
        .map(|t| format!("\"{}\"*", t.to_lowercase()))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fts_query_is_sanitized() {
        assert_eq!(fts_query("GEMINI").as_deref(), Some("\"gemini\"*"));
        assert_eq!(
            fts_query("a\" OR 1=1 --").as_deref(),
            Some("\"a\"* \"or\"* \"1\"* \"1\"*")
        );
        assert_eq!(fts_query("  "), None);
    }
}
