//! "Set up projects…": every project under a folder, with one confirmation (ADR 0024).
//!
//! The work is `aegis_core::fleet`, the same as `aegis owner setup`. It runs in this process,
//! as the user who owns the projects: a separate-user custodian cannot read or write them.
//! The values found never reach a view. They stay in [`Look`], which implements neither
//! `Debug` nor `Serialize`, until they go to the vault in one request.

use crate::backend::{Backend, send};
use aegis_core::fleet::{self, Fleet};
use aegis_core::grants::ALL_PROJECTS;
use aegis_core::owner_api::{MAX_FILL, Req};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const ENVIRONMENT: &str = "development";

/// The request that lets agents use the development values of every project.
pub fn allow_all() -> Req {
    Req::ProjectAllow {
        project: ALL_PROJECTS.into(),
        environment: ENVIRONMENT.into(),
        namespaces: vec![],
    }
}

/// What setting up a folder would do. Nothing has changed yet.
pub struct Look {
    fleet: Fleet,
    stored: BTreeSet<String>,
    allowed: bool,
    done: bool,
    base: PathBuf,
}

/// One project of a [`Look`], in names only.
pub struct Row {
    pub dir: PathBuf,
    pub chosen: bool,
    pub name: String,
    pub detail: String,
    pub failed: bool,
}

/// Look at the projects under `dir`. Slow (it reads their files): call it off the UI thread.
pub fn look(b: &dyn Backend, dir: &str) -> Result<Look, String> {
    let base = std::fs::canonicalize(Path::new(dir))
        .map_err(|_| "this folder cannot be opened".to_string())?;
    let fleet = fleet::prepare(&base, ENVIRONMENT).map_err(|e| e.message)?;
    if fleet.projects.is_empty() {
        return Err("no project in this folder names a credential".into());
    }
    let stored = fleet::stored_refs(&send(b, Req::Secrets { provider: None })?);
    let allowed = send(b, Req::ProjectGrants {})?
        .as_array()
        .into_iter()
        .flatten()
        .any(|g| g["project"] == ALL_PROJECTS && g["environment"] == ENVIRONMENT);
    let mut l = Look {
        fleet,
        stored,
        allowed,
        done: false,
        base,
    };
    l.done = !l.has_work();
    Ok(l)
}

impl Look {
    pub fn values(&self) -> usize {
        self.fleet.items(&self.stored).len()
    }

    pub fn manifests(&self) -> usize {
        self.fleet.new_manifests()
    }

    /// Set a project up or leave it out: its local file may hold production's credentials.
    pub fn choose(&mut self, dir: &Path, chosen: bool) {
        self.fleet.leave_out(dir, !chosen);
    }

    /// Every project is allowed already.
    pub fn allowed(&self) -> bool {
        self.allowed
    }

    /// With the projects chosen now, there is something to do.
    pub fn has_work(&self) -> bool {
        !self.allowed || self.values() > 0 || self.manifests() > 0
    }

    /// There was nothing to do in any project.
    pub fn is_done(&self) -> bool {
        self.done
    }

    pub fn rows(&self) -> Vec<Row> {
        let row = |p: &fleet::Project| {
            let rel = p.dir.strip_prefix(&self.base).unwrap_or(&p.dir);
            let name = match rel.as_os_str().is_empty() {
                true => p.project.clone(),
                false => rel.display().to_string(),
            };
            if let Some(e) = &p.error {
                return Row {
                    dir: p.dir.clone(),
                    chosen: false,
                    name,
                    detail: format!("Left alone: {e}"),
                    failed: true,
                };
            }
            let pending = |k: &&String| !self.stored.contains(&p.refs[*k]);
            let new = p.found.iter().filter(pending).count();
            let skipped: Vec<String> = p
                .skipped
                .iter()
                .filter(|(k, _)| pending(k))
                .map(|(k, s)| format!("{k} not taken: {}", s.why()))
                .collect();
            let mut parts = vec![];
            if p.creates_manifest {
                parts.push("New aegis.yaml".to_string());
            }
            parts.push(match new {
                0 => "no new values".into(),
                1 => "1 value to store".into(),
                n => format!("{n} values to store"),
            });
            let missing = self.fleet.missing(p, &self.stored).len() - skipped.len();
            if missing > 0 {
                parts.push(format!("{missing} without a value"));
            }
            parts.extend(skipped.iter().cloned());
            Row {
                dir: p.dir.clone(),
                chosen: !self.fleet.is_left_out(&p.dir),
                name,
                detail: parts.join(" · "),
                failed: false,
            }
        };
        self.fleet.projects.iter().map(row).collect()
    }

    /// The one request that needs the owner, if any: store the values and allow the projects.
    pub fn request(&self) -> Result<Option<Req>, String> {
        let items = self.fleet.items(&self.stored);
        if items.len() > MAX_FILL {
            return Err(format!(
                "{} values are too many for one confirmation: choose a folder with fewer projects",
                items.len()
            ));
        }
        Ok(match (items.is_empty(), self.allowed) {
            (true, true) => None,
            (true, false) => Some(allow_all()),
            (false, allowed) => Some(Req::SecretFill {
                items,
                allow_all: (!allowed).then(|| ENVIRONMENT.to_string()),
            }),
        })
    }

    /// Write the new manifests, once the owner confirmed. Returns the failures.
    pub fn write(&self) -> Vec<String> {
        self.fleet.write_manifests().1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ModeInfo, R};
    use serde_json::json;

    struct Has(serde_json::Value, serde_json::Value);
    impl Backend for Has {
        fn call(&self, req: Req) -> R {
            match req {
                Req::Secrets { .. } => Ok(self.0.clone()),
                Req::ProjectGrants {} => Ok(self.1.clone()),
                q => Err(format!("{q:?} is not a read")),
            }
        }
        fn mode(&self) -> ModeInfo {
            ModeInfo::Local
        }
    }

    #[test]
    fn a_folder_is_set_up_with_one_request() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("shop");
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(
            d.join(".env"),
            "API_TOKEN=synthetic-a\nMAIL_TOKEN=\nPAY_KEY=sk_live_synthetic\n",
        )
        .unwrap();
        let dir = t.path().to_str().unwrap();
        let mut l = look(&Has(json!([]), json!([])), dir).unwrap();
        assert_eq!((l.values(), l.manifests(), l.allowed()), (1, 1, false));
        let dir_of = l.rows()[0].dir.clone();
        l.choose(&dir_of, false);
        assert_eq!((l.values(), l.manifests()), (0, 0));
        assert!(!l.rows()[0].chosen);
        l.choose(&dir_of, true);
        let rows = l.rows();
        assert_eq!(rows[0].name, "shop");
        assert!(!rows[0].failed && rows[0].chosen);
        assert!(
            rows[0].detail.starts_with(
                "New aegis.yaml · 1 value to store · 1 without a value · PAY_KEY not taken"
            ),
            "{}",
            rows[0].detail
        );
        assert!(!rows[0].detail.contains("synthetic"));
        match l.request().unwrap() {
            Some(Req::SecretFill { items, allow_all }) => {
                assert_eq!(items[0].reference, "aegis://shop/development/api-token");
                assert_eq!(allow_all.as_deref(), Some("development"));
            }
            q => panic!("{q:?}"),
        }
        assert!(!d.join("aegis.yaml").exists(), "looking changes nothing");
        assert!(l.write().is_empty());
        assert!(d.join("aegis.yaml").exists());
        // the second time there is nothing left to do
        let l = look(
            &Has(
                json!([{"ref": "aegis://shop/development/api-token", "current_version": 1, "provider": "aegis-vault"}]),
                json!([{"project": "*", "environment": "development"}]),
            ),
            dir,
        )
        .unwrap();
        assert!(l.is_done() && l.request().unwrap().is_none());
    }
}
