//! Many projects at once (`aegis owner setup`, "Set up projects…" in Studio; ADR 0024).
//!
//! [`prepare`] reads the repositories under a directory and changes nothing: which ones need
//! an `aegis.yaml`, and which development values their own local `.env` files hold. The
//! caller shows that by name, the owner confirms once, and then the values go to the vault
//! ([`Fleet::items`]) and the manifests are written ([`Fleet::write_manifests`]).
//!
//! It runs as the user who owns the projects, never as the custodian.

use crate::bootstrap::{self, Found};
use crate::discovery::{DEFAULT_EXCLUDED_DIRS, classify, dotenv, git};
use crate::error::{Error, Result};
use crate::manifest::{self, MANIFEST_FILE, Resolution};
use crate::owner_api::FillItem;
use crate::registry::model::{ValueKind, normalize_env};
use crate::secret::SecretValue;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The local files values are taken from, the one that wins first (as Vite and Next.js read
/// them). Files of other environments are never opened.
const ENV_FILES: &[&str] = &[
    ".env.development.local",
    ".env.local",
    ".env.development",
    ".env",
];
const MAX_ENV_FILE: u64 = 1024 * 1024;
/// How far below the given directory a project is looked for.
const MAX_DEPTH: usize = 5;
const MAX_PROJECTS: usize = 500;
const WORKERS: usize = 4;

/// Why a value that a local file holds is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Skip {
    /// The value itself says production (`sk_live_…`, a host called `db-prod`).
    LooksProduction,
    /// Files or projects hold different values for the same reference.
    Differs,
}

impl Skip {
    pub fn why(self) -> &'static str {
        match self {
            Skip::LooksProduction => "its value looks like production's",
            Skip::Differs => "different files hold different values for it",
        }
    }
}

/// One project, by name: nothing here is a value.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Project {
    pub dir: PathBuf,
    pub project: String,
    /// It has no `aegis.yaml` yet and names credentials: one will be written.
    pub creates_manifest: bool,
    /// Development references of its manifest, by variable.
    pub refs: BTreeMap<String, String>,
    /// Variables whose value a local file holds.
    pub found: Vec<String>,
    pub skipped: BTreeMap<String, Skip>,
    /// Why this project was left alone.
    pub error: Option<String>,
    #[serde(skip)]
    text: Option<String>,
}

/// What `prepare` found. The values stay in this process, and are erased when it is dropped.
#[derive(Default)]
pub struct Fleet {
    pub projects: Vec<Project>,
    values: BTreeMap<String, SecretValue>,
    /// Projects the owner chose not to set up, by directory.
    left_out: BTreeSet<PathBuf>,
}

/// A file named after production, whose values no agent may have.
pub fn is_production_file(path: &Path) -> bool {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase()
        .split(['.', '-', '_'])
        .any(|p| matches!(p, "prod" | "production" | "prd" | "live"))
}

/// A value that says production itself. A guess that errs on the side of asking the owner.
pub fn looks_production(value: &str) -> bool {
    value
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|p| matches!(p, "prod" | "production" | "prd" | "live"))
}

/// The literal values of a dotenv file, by variable. Placeholders and references to other
/// stores are not credentials. The last definition wins, as it does for programs.
pub fn read_env_file(path: &Path) -> Result<BTreeMap<String, SecretValue>> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if is_production_file(path) {
        return Err(Error::denied(format!(
            "{name} is a production file: its values are not for references agents may use"
        ))
        .with_hint("aegis import dotenv <file> --namespace <ns> --env production"));
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    crate::paths::open_nofollow(path)
        .map_err(|e| crate::error::io_ctx(e, "cannot open", path))?
        .take(MAX_ENV_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| crate::error::io_ctx(e, "cannot read", path))?;
    if text.len() as u64 > MAX_ENV_FILE {
        return Err(Error::invalid(format!("{name} is larger than 1 MiB")));
    }
    let mut out = BTreeMap::new();
    for e in &dotenv::parse(&text).entries {
        if classify::value_kind(&e.value) == ValueKind::Literal {
            out.insert(e.key.clone(), SecretValue::from_str_value(&e.value));
        } else {
            out.remove(&e.key);
        }
    }
    Ok(out)
}

/// The references that have a value, from the owner plane's list of secrets.
pub fn stored_refs(secrets: &serde_json::Value) -> BTreeSet<String> {
    secrets
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| {
            s["current_version"].is_i64() || s["provider"] != crate::secrets::VAULT_PROVIDER
        })
        .filter_map(|s| s["ref"].as_str().map(str::to_string))
        .collect()
}

/// Repositories (their main worktree) and directories with an `aegis.yaml`, under `base`. A
/// repository inside another one is a dependency or somebody's output, not a project.
fn project_dirs(base: &Path) -> Result<Vec<PathBuf>> {
    let mut out = vec![];
    let mut walker = ignore::WalkBuilder::new(base);
    walker
        .standard_filters(false)
        .follow_links(false)
        .max_depth(Some(MAX_DEPTH))
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(|e| {
            let is_dir = e.file_type().is_some_and(|t| t.is_dir());
            let name = e.file_name().to_string_lossy();
            is_dir
                && (e.depth() == 0
                    || (!name.starts_with('.')
                        && !DEFAULT_EXCLUDED_DIRS.contains(&name.as_ref())
                        // a linked worktree or a submodule belongs to another repository
                        && !e.path().join(".git").is_file()
                        && !(e.path().join(".git").exists()
                            && e.path()
                                .ancestors()
                                .skip(1)
                                .take(e.depth())
                                .any(|a| a.join(".git").exists()))))
        });
    for e in walker.build().flatten() {
        let d = e.path();
        if d.join(".git").is_dir() || d.join(MANIFEST_FILE).is_file() {
            out.push(d.to_path_buf());
        }
        if out.len() > MAX_PROJECTS {
            return Err(Error::invalid(format!(
                "more than {MAX_PROJECTS} projects under {}",
                base.display()
            ))
            .with_hint("give a directory closer to your projects"));
        }
    }
    Ok(out)
}

/// What makes two directories the same project: their origin, else their repository.
fn identity(dir: &Path) -> String {
    match git::enclosing(dir) {
        Some(i) => i.remote.unwrap_or(i.common_dir.display().to_string()),
        None => dir.display().to_string(),
    }
}

/// The directories whose env files belong to this project: its root, then the ones where the
/// scan saw a local file.
fn env_dirs(dir: &Path, found: &[Found]) -> Vec<PathBuf> {
    let mut out = vec![dir.to_path_buf()];
    for f in found.iter().flat_map(|f| &f.files) {
        let p = dir.join(f);
        let is_env = p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| ENV_FILES.contains(&n));
        if let (true, Some(d)) = (is_env, p.parent())
            && !out.iter().any(|o| o == d)
        {
            out.push(d.to_path_buf());
        }
    }
    out
}

fn same(a: &SecretValue, b: &SecretValue) -> bool {
    a.expose() == b.expose()
}

type Values = BTreeMap<String, SecretValue>;

/// Take the values of `p.refs` from the project's local files.
fn collect(p: &mut Project, found: &[Found]) -> Result<Values> {
    let mut per_dir: Vec<Values> = vec![];
    for d in env_dirs(&p.dir, found) {
        let mut here = Values::new();
        for name in ENV_FILES {
            let f = d.join(name);
            if std::fs::symlink_metadata(&f).is_ok_and(|m| m.is_file()) {
                for (k, v) in read_env_file(&f)? {
                    here.entry(k).or_insert(v);
                }
            }
        }
        per_dir.push(here);
    }
    let mut out = Values::new();
    for (key, reference) in &p.refs {
        let mut held = per_dir.iter().filter_map(|m| m.get(key));
        let Some(v) = held.next() else { continue };
        if held.any(|o| !same(o, v)) || out.get(reference).is_some_and(|o| !same(o, v)) {
            p.skipped.insert(key.clone(), Skip::Differs);
        } else if bootstrap::says_production(key) || v.expose_str().is_some_and(looks_production) {
            p.skipped.insert(key.clone(), Skip::LooksProduction);
        } else {
            p.found.push(key.clone());
            out.insert(reference.clone(), v.clone());
        }
    }
    Ok(out)
}

/// The development references of a manifest, by variable.
fn refs_in(m: &manifest::Resolved, environment: &str) -> BTreeMap<String, String> {
    m.entries
        .iter()
        .filter_map(|e| match &e.resolution {
            Resolution::Ref { reference, .. }
                if manifest::parse_ref(reference).is_ok_and(|r| r.environment == environment) =>
            {
                Some((e.key.clone(), reference.clone()))
            }
            _ => None,
        })
        .collect()
}

fn on_each<T: Sync, R: Send>(all: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<(usize, R)>> = Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..WORKERS.min(all.len()) {
            s.spawn(|| {
                while let i = next.fetch_add(1, Ordering::Relaxed)
                    && let Some(x) = all.get(i)
                {
                    let r = f(x);
                    out.lock().unwrap_or_else(|e| e.into_inner()).push((i, r));
                }
            });
        }
    });
    let mut v = out.into_inner().unwrap_or_else(|e| e.into_inner());
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

/// Look at every project under `base`. Nothing is written, and no file but the projects'
/// own is read.
pub fn prepare(base: &Path, environment: &str) -> Result<Fleet> {
    let env = normalize_env(environment);
    if !crate::grants::GRANTABLE_ENVIRONMENTS.contains(&env.as_str()) {
        return Err(Error::denied(format!(
            "only {} values are set up this way",
            crate::grants::GRANTABLE_ENVIRONMENTS.join(", ")
        )));
    }
    let base =
        std::fs::canonicalize(base).map_err(|e| crate::error::io_ctx(e, "cannot open", base))?;
    let dirs = project_dirs(&base)?;
    let scanned = on_each(&dirs, |d| bootstrap::credentials(d));

    // Names already taken by a manifest, then by the projects before: a namespace shared by
    // accident would mix the values of two projects.
    let mut owner_of: HashMap<String, String> = HashMap::new();
    let manifests: Vec<Option<Result<manifest::Resolved>>> = dirs
        .iter()
        .map(|d| {
            let p = d.join(MANIFEST_FILE);
            std::fs::symlink_metadata(&p)
                .is_ok()
                .then(|| manifest::resolve(&p, Some(&env)))
        })
        .collect();
    for (d, m) in dirs.iter().zip(&manifests) {
        if let Some(Ok(m)) = m {
            owner_of
                .entry(m.project.clone())
                .or_insert_with(|| identity(d));
        }
    }

    let mut projects: Vec<(Project, Vec<Found>)> = vec![];
    for ((dir, found), m) in dirs.iter().zip(scanned).zip(manifests) {
        let mut p = Project {
            dir: dir.clone(),
            ..Default::default()
        };
        let mut seen = vec![];
        let made = found.and_then(|found| {
            match m {
                Some(m) => {
                    let m = m?;
                    p.project = m.project.clone();
                    if let Some(e) = m.errors().next() {
                        return Err(Error::invalid(e.message.clone()));
                    }
                    p.refs = refs_in(&m, &env);
                }
                None => {
                    let me = identity(dir);
                    let free = |n: &str| owner_of.get(n).is_none_or(|o| *o == me);
                    let repo = git::inspect(dir).map(|i| bootstrap::namespace(&git::repo_name(&i)));
                    p.project = bootstrap::project_name(dir);
                    if !free(&p.project)
                        && let Some(r) = repo.filter(|r| free(r))
                    {
                        p.project = r;
                    }
                    if found.is_empty() {
                        return Ok(());
                    }
                    if !free(&p.project) {
                        return Err(Error::conflict(format!(
                            "another project is already called '{}': create this one with `aegis project init --name <name>`",
                            p.project
                        )));
                    }
                    owner_of.insert(p.project.clone(), me);
                    let (made, text) =
                        bootstrap::draft(dir, &p.project, &env, &BTreeMap::new(), found.clone())?;
                    p.refs = made.keys;
                    p.creates_manifest = true;
                    p.text = Some(text);
                }
            }
            seen = found;
            Ok(())
        });
        if let Err(e) = made {
            p.error = Some(e.message);
        }
        projects.push((p, seen));
    }

    let mut fleet = Fleet::default();
    let mut differ: BTreeSet<String> = BTreeSet::new();
    for (mut p, found) in projects {
        if p.error.is_none() {
            match collect(&mut p, &found) {
                Ok(values) => {
                    for (r, v) in values {
                        match fleet.values.get(&r) {
                            Some(o) if !same(o, &v) => {
                                differ.insert(r);
                            }
                            _ => {
                                fleet.values.insert(r, v);
                            }
                        }
                    }
                }
                Err(e) => p.error = Some(e.message),
            }
        }
        // A repository without credentials needs nothing.
        if p.error.is_some() || !p.refs.is_empty() || p.creates_manifest {
            fleet.projects.push(p);
        }
    }
    for r in &differ {
        fleet.values.remove(r);
        for p in &mut fleet.projects {
            let refs = &p.refs;
            let (gone, keep) = p.found.drain(..).partition(|k| refs.get(k) == Some(r));
            p.found = keep;
            let gone: Vec<String> = gone;
            p.skipped
                .extend(gone.into_iter().map(|k| (k, Skip::Differs)));
        }
    }
    Ok(fleet)
}

impl Fleet {
    /// Set `dir` up or not. A local file can hold a production credential without saying so,
    /// and only the owner knows.
    pub fn leave_out(&mut self, dir: &Path, out: bool) {
        if out {
            self.left_out.insert(dir.to_path_buf());
        } else {
            self.left_out.remove(dir);
        }
    }

    pub fn is_left_out(&self, dir: &Path) -> bool {
        self.left_out.contains(dir)
    }

    /// The projects to set up.
    pub fn chosen(&self) -> impl Iterator<Item = &Project> {
        self.projects.iter().filter(|p| !self.is_left_out(&p.dir))
    }

    /// The values to store: those AEGIS does not have yet. An existing one is never replaced.
    pub fn items(&self, stored: &BTreeSet<String>) -> Vec<FillItem> {
        let wanted: BTreeSet<&String> = self
            .chosen()
            .flat_map(|p| p.found.iter().filter_map(|k| p.refs.get(k)))
            .collect();
        self.values
            .iter()
            .filter(|(r, _)| wanted.contains(r) && !stored.contains(*r))
            .map(|(r, v)| FillItem::new(r, v))
            .collect()
    }

    /// Variables of a project that will still have no value.
    pub fn missing<'a>(&self, p: &'a Project, stored: &BTreeSet<String>) -> Vec<&'a str> {
        p.refs
            .iter()
            .filter(|(_, r)| !stored.contains(*r) && !self.values.contains_key(*r))
            .map(|(k, _)| k.as_str())
            .collect()
    }

    pub fn new_manifests(&self) -> usize {
        self.chosen().filter(|p| p.text.is_some()).count()
    }

    /// Write the manifests that did not exist. One that cannot be written does not stop the
    /// others; every failure is returned.
    pub fn write_manifests(&self) -> (Vec<PathBuf>, Vec<String>) {
        let (mut written, mut failed) = (vec![], vec![]);
        for p in self.chosen() {
            let Some(text) = &p.text else { continue };
            let path = p.dir.join(MANIFEST_FILE);
            match bootstrap::write_new(&path, text) {
                Ok(()) => written.push(path),
                Err(e) => failed.push(e.message),
            }
        }
        (written, failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(base: &Path, name: &str, files: &[(&str, &str)]) -> PathBuf {
        let d = base.join(name);
        std::fs::create_dir_all(d.join(".git")).unwrap();
        std::fs::write(d.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        for (f, text) in files {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        d
    }

    fn of<'a>(f: &'a Fleet, dir: &Path) -> &'a Project {
        f.projects.iter().find(|p| p.dir == dir).unwrap()
    }

    fn base() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let b = std::fs::canonicalize(t.path()).unwrap();
        (t, b)
    }

    #[test]
    fn every_project_is_prepared_and_nothing_is_written_before_asking() {
        let (_t, b) = base();
        let shop = repo(
            &b,
            "shop",
            &[
                (
                    ".env",
                    "OPENAI_API_KEY=synthetic-old\nMAIL_TOKEN=changeme\nPORT=3000\n",
                ),
                (".env.local", "OPENAI_API_KEY=synthetic-local\n"),
                (".env.production", "ONLY_PROD_TOKEN=synthetic-prod\n"),
            ],
        );
        let web = repo(
            &b,
            "group/web",
            &[
                (
                    MANIFEST_FILE,
                    "version: 1\nproject: web\nenvironment: development\nconfiguration:\n  API_TOKEN: {ref: aegis://web/development/api}\n",
                ),
                (".env", "API_TOKEN=synthetic-web\n"),
            ],
        );
        repo(&b, "lib", &[("package.json", r#"{"name":"lib"}"#)]);
        repo(&shop, "out/clone", &[(".env", "CLONED_TOKEN=synthetic\n")]);
        let tree = b.join("shop-feature");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join(".git"), "gitdir: elsewhere\n").unwrap();
        std::fs::write(tree.join(".env"), "OTHER_TOKEN=synthetic\n").unwrap();

        let f = prepare(&b, "dev").unwrap();
        assert_eq!(f.projects.len(), 2, "{:?}", f.projects);
        assert!(!shop.join(MANIFEST_FILE).exists());
        assert_eq!(of(&f, &shop).found, ["OPENAI_API_KEY"]);
        assert_eq!(f.missing(of(&f, &shop), &BTreeSet::new()), ["MAIL_TOKEN"]);
        assert_eq!(of(&f, &web).found, ["API_TOKEN"]);
        let text = std::fs::read_to_string(web.join(MANIFEST_FILE)).unwrap();
        std::fs::write(
            web.join(MANIFEST_FILE),
            text.replace("web/development", "web/production"),
        )
        .unwrap();
        let broken = prepare(&b, "dev").unwrap();
        assert!(
            of(&broken, &web).error.is_some(),
            "a wrong manifest is reported"
        );
        assert_eq!(
            broken.items(&BTreeSet::new()).len(),
            1,
            "and stops nobody else"
        );
        std::fs::write(web.join(MANIFEST_FILE), text).unwrap();
        let value = |r: &str| f.values[r].expose_str().unwrap().to_string();
        assert_eq!(
            value("aegis://shop/development/openai-api-key"),
            "synthetic-local"
        );
        assert!(
            !serde_json::to_string(&f.projects)
                .unwrap()
                .contains("synthetic")
        );
        // a project left out gives nothing and gets nothing
        let mut f = f;
        f.leave_out(&shop, true);
        assert_eq!(f.new_manifests(), 0);
        assert_eq!(f.items(&BTreeSet::new()).len(), 1);
        assert!(f.write_manifests().0.is_empty());
        f.leave_out(&shop, false);
        // what is stored already is not replaced
        let stored = [("aegis://web/development/api".to_string())].into();
        let items = f.items(&stored);
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].reference,
            "aegis://shop/development/openai-api-key"
        );
        let (written, failed) = f.write_manifests();
        assert_eq!(written, [shop.join(MANIFEST_FILE)]);
        assert!(failed.is_empty());
        // again: nothing left to create
        assert_eq!(prepare(&b, "dev").unwrap().new_manifests(), 0);
        assert!(prepare(&b, "production").is_err());
    }

    #[test]
    fn production_values_are_left_out() {
        let (_t, b) = base();
        let d = repo(
            &b,
            "pay",
            &[(
                ".env",
                "STRIPE_SECRET_KEY=sk_live_synthetic\nDATABASE_URL=postgres://u:p@db-prod.example.com/x\nMAIL_TOKEN=synthetic-delivery\n",
            )],
        );
        let f = prepare(&b, "development").unwrap();
        let p = of(&f, &d);
        assert_eq!(p.found, ["MAIL_TOKEN"]);
        assert_eq!(p.skipped["STRIPE_SECRET_KEY"], Skip::LooksProduction);
        assert_eq!(p.skipped["DATABASE_URL"], Skip::LooksProduction);
        assert_eq!(f.items(&BTreeSet::new()).len(), 1);
    }

    #[test]
    fn projects_never_share_a_name_or_a_value_by_accident() {
        let (_t, b) = base();
        let pkg = ("package.json", r#"{"name":"app"}"#);
        let one = repo(&b, "one", &[pkg, (".env", "API_TOKEN=synthetic-1\n")]);
        let two = repo(&b, "two", &[pkg, (".env", "API_TOKEN=synthetic-2\n")]);
        let f = prepare(&b, "dev").unwrap();
        assert_eq!(of(&f, &one).project, "app");
        assert_eq!(of(&f, &two).project, "two", "falls back to its repository");
        assert_eq!(f.items(&BTreeSet::new()).len(), 2);

        // the same reference with two values: the owner decides
        let shared = "version: 1\nproject: app\nconfiguration:\n  API_TOKEN: {ref: aegis://common/development/api}\n";
        for d in [&one, &two] {
            std::fs::write(d.join(MANIFEST_FILE), shared).unwrap();
        }
        let f = prepare(&b, "dev").unwrap();
        assert!(f.items(&BTreeSet::new()).is_empty());
        for d in [&one, &two] {
            assert_eq!(of(&f, d).skipped["API_TOKEN"], Skip::Differs);
            assert!(of(&f, d).found.is_empty());
        }
    }

    #[test]
    fn a_monorepo_uses_the_env_files_of_its_packages() {
        let (_t, b) = base();
        let d = repo(
            &b,
            "mono",
            &[
                (
                    "apps/api/.env",
                    "API_TOKEN=synthetic-a\nSAME_TOKEN=synthetic-s\n",
                ),
                (
                    "apps/web/.env",
                    "API_TOKEN=synthetic-b\nSAME_TOKEN=synthetic-s\n",
                ),
            ],
        );
        let f = prepare(&b, "dev").unwrap();
        assert_eq!(of(&f, &d).found, ["SAME_TOKEN"]);
        assert_eq!(of(&f, &d).skipped["API_TOKEN"], Skip::Differs);
    }
}
