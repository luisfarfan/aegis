//! Discovery Engine: safe, incremental scanning of explicitly authorized roots.
//!
//! Guarantees (THREAT_MODEL T11, T12, T13, T34):
//! * only registered roots are walked; `$HOME`, `/` and ancestors of `$HOME` are refused;
//! * symlinks are never followed; files are opened with `O_NOFOLLOW` and their size is
//!   checked on the opened descriptor;
//! * nothing is modified, executed or sourced;
//! * values are held only transiently for classification/fingerprinting.

pub mod classify;
pub mod dotenv;
pub mod git;
pub mod gitleaks;
pub mod parsers;

use crate::error::{Code, Error, Result};
use crate::fingerprint::Fingerprinter;
use crate::registry::Registry;
use crate::registry::model::{Classification, FileKind, Role, ValueKind, normalize_env};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_FILE_SIZE: u64 = 1024 * 1024;

/// Directory names never descended into.
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".terraform",
    "vendor",
    ".cache",
    "coverage",
    ".turbo",
    "Pods",
    "DerivedData",
    ".gradle",
    ".idea",
    ".pnpm-store",
    ".yarn",
    "bower_components",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    ".cargo",
    // sensitive locations that must never be indexed even if a root contains them
    ".ssh",
    ".gnupg",
    ".password-store",
    "Keychains",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".kube",
    ".docker",
];

const PROJECT_MARKERS: &[&str] = &[
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "setup.py",
    "Cargo.toml",
    "go.mod",
    "aegis.yaml",
    "deno.json",
    "Gemfile",
    "composer.json",
    "wrangler.toml",
    "cdk.json",
];

const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "composer.lock",
    "Gemfile.lock",
    "bun.lockb",
    "uv.lock",
];

#[derive(Debug, Clone, Serialize, Default)]
pub struct ScanReport {
    pub roots: usize,
    pub files_seen: usize,
    pub new: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub deleted: usize,
    pub repositories: usize,
    pub worktrees: usize,
    pub projects: usize,
    pub occurrences: usize,
    pub findings: usize,
    pub skipped_symlinks: usize,
    pub skipped_large: usize,
    pub skipped_binary: usize,
    pub fingerprinted: usize,
    pub gitleaks: Option<String>,
    pub duration_ms: u128,
}

pub struct ScanOptions<'a> {
    pub max_file_size: u64,
    pub file_digester: &'a Fingerprinter,
    pub fingerprinter: Option<&'a Fingerprinter>,
    pub gitleaks: bool,
    pub only_root: Option<PathBuf>,
    /// Live counters for a progress display (CLI `--progress`, Studio).
    pub progress: Option<&'a ScanProgress>,
}

/// Counters of a running scan, written by the scan and read from another thread. They
/// carry counts and a phase name only, never a path or a value.
#[derive(Debug, Default)]
pub struct ScanProgress {
    phase: std::sync::atomic::AtomicU8,
    roots_total: std::sync::atomic::AtomicUsize,
    roots_done: std::sync::atomic::AtomicUsize,
    files_total: std::sync::atomic::AtomicUsize,
    files_done: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ScanProgressView {
    /// idle | walking | indexing | linking | done
    pub phase: &'static str,
    pub roots_total: usize,
    pub roots_done: usize,
    /// Files of the root being indexed (known once its walk has finished)
    pub files_total: usize,
    pub files_done: usize,
}

impl ScanProgress {
    const PHASES: [&'static str; 5] = ["idle", "walking", "indexing", "linking", "done"];

    fn set_phase(&self, i: u8) {
        self.phase.store(i, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn reset(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.phase.store(0, Relaxed);
        self.roots_total.store(0, Relaxed);
        self.roots_done.store(0, Relaxed);
        self.files_total.store(0, Relaxed);
        self.files_done.store(0, Relaxed);
    }

    pub fn view(&self) -> ScanProgressView {
        use std::sync::atomic::Ordering::Relaxed;
        ScanProgressView {
            phase: Self::PHASES[(self.phase.load(Relaxed) as usize).min(4)],
            roots_total: self.roots_total.load(Relaxed),
            roots_done: self.roots_done.load(Relaxed),
            files_total: self.files_total.load(Relaxed),
            files_done: self.files_done.load(Relaxed),
        }
    }

    /// Mark the scan finished (also after an error, so a display does not spin forever).
    pub fn finish(&self) {
        self.set_phase(4);
    }
}

// ---------------------------------------------------------------- roots

#[derive(Debug, Clone, Serialize)]
pub struct Root {
    pub id: i64,
    pub path: String,
    pub excludes: Vec<String>,
    pub added_at: String,
    pub last_scan: Option<String>,
}

/// Register an authorized root. Refuses `/`, `$HOME` and its ancestors unless `force`.
pub fn add_root(reg: &Registry, path: &Path, excludes: &[String], force: bool) -> Result<Root> {
    let canon =
        std::fs::canonicalize(path).map_err(|e| crate::error::io_ctx(e, "cannot resolve", path))?;
    if !canon.is_dir() {
        return Err(Error::invalid(format!(
            "{} is not a directory",
            canon.display()
        )));
    }
    if !force {
        if canon == Path::new("/") {
            return Err(Error::denied("refusing to register / as a scan root"));
        }
        if let Some(home) = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|h| std::fs::canonicalize(h).ok())
            && home.starts_with(&canon)
        {
            return Err(Error::denied(format!(
                "refusing to register {} (it contains your entire home directory)",
                canon.display()
            ))
            .with_hint("register specific project folders, e.g. ~/code; use --force to override"));
        }
    }
    for e in excludes {
        globset::Glob::new(e).map_err(|_| Error::invalid(format!("invalid exclude glob: {e}")))?;
    }
    let ex = serde_json::to_string(excludes)?;
    reg.conn.execute(
        "INSERT INTO roots(path, added_at, excludes) VALUES(?1, ?2, ?3)
         ON CONFLICT(path) DO UPDATE SET excludes=excluded.excludes",
        params![canon.to_string_lossy(), crate::paths::now_rfc3339(), ex],
    )?;
    get_root(reg, &canon)
}

pub fn get_root(reg: &Registry, canon: &Path) -> Result<Root> {
    Ok(reg.conn.query_row(
        "SELECT id, path, excludes, added_at, last_scan FROM roots WHERE path=?1",
        [canon.to_string_lossy()],
        root_row,
    )?)
}

fn root_row(r: &rusqlite::Row) -> rusqlite::Result<Root> {
    let ex: String = r.get(2)?;
    Ok(Root {
        id: r.get(0)?,
        path: r.get(1)?,
        excludes: serde_json::from_str(&ex).unwrap_or_default(),
        added_at: r.get(3)?,
        last_scan: r.get(4)?,
    })
}

pub fn list_roots(reg: &Registry) -> Result<Vec<Root>> {
    let mut st = reg
        .conn
        .prepare("SELECT id, path, excludes, added_at, last_scan FROM roots ORDER BY path")?;
    let rows = st
        .query_map([], root_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn remove_root(reg: &Registry, path: &Path) -> Result<bool> {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let n = reg
        .conn
        .execute("DELETE FROM roots WHERE path=?1", [canon.to_string_lossy()])?;
    Ok(n > 0)
}

// ---------------------------------------------------------------- file kinds

/// Map a path to the kind of file we analyze, or None to ignore it.
pub fn file_kind(rel: &Path) -> Option<FileKind> {
    let name = rel.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();
    let in_dir = |d: &str| rel.components().any(|c| c.as_os_str() == d);
    if LOCKFILES.contains(&name) {
        return None;
    }
    if lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env") {
        if [".example", ".sample", ".template", ".dist", ".defaults"]
            .iter()
            .any(|s| lower.ends_with(s))
            || lower.starts_with("example.")
        {
            return Some(FileKind::DotenvExample);
        }
        return Some(FileKind::Dotenv);
    }
    if lower == "aegis.yaml" || lower == "aegis.yml" {
        return Some(FileKind::Manifest);
    }
    if (lower.starts_with("docker-compose") || lower.starts_with("compose"))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
    {
        return Some(FileKind::Compose);
    }
    if lower == "dockerfile" || lower.starts_with("dockerfile.") || lower.ends_with(".dockerfile") {
        return Some(FileKind::Dockerfile);
    }
    if matches!(
        lower.as_str(),
        ".mcp.json" | "mcp.json" | "claude_desktop_config.json"
    ) || (lower == "config.toml" && in_dir(".codex"))
        || (lower == "settings.json" && in_dir(".claude"))
    {
        return Some(FileKind::McpConfig);
    }
    if lower.ends_with(".tf") || lower.ends_with(".tfvars") {
        return Some(FileKind::Terraform);
    }
    // Credential files: keys, keystores, service accounts. Only findings are recorded
    // (type and path), never content.
    let ext = lower.rsplit('.').next().unwrap_or("");
    if matches!(
        ext,
        "pem" | "key" | "p8" | "p12" | "pfx" | "jks" | "keystore"
    ) || (ext == "json"
        && (lower.contains("service-account")
            || lower.contains("service_account")
            || lower.contains("serviceaccount")
            || lower.ends_with("-sa.json")
            || lower == "credentials.json"
            || lower.starts_with("gcp-")
            || lower.starts_with("firebase-adminsdk")))
    {
        return Some(FileKind::CredentialFile);
    }
    if (lower.ends_with(".yml") || lower.ends_with(".yaml"))
        && in_dir("workflows")
        && in_dir(".github")
    {
        return Some(FileKind::Workflow);
    }
    if matches!(
        lower.as_str(),
        "wrangler.toml" | "wrangler.json" | "wrangler.jsonc"
    ) {
        return Some(FileKind::Wrangler);
    }
    let ext = lower.rsplit('.').next().unwrap_or("");
    if matches!(
        ext,
        "ts" | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "mts"
            | "cts"
            | "py"
            | "rs"
            | "sh"
            | "bash"
            | "zsh"
    ) {
        if lower.ends_with(".d.ts")
            || lower.ends_with(".min.js")
            || lower.contains(".test.")
            || lower.contains(".spec.")
        {
            return None;
        }
        return Some(FileKind::Source);
    }
    if matches!(ext, "json" | "yaml" | "yml" | "toml") {
        return Some(FileKind::Config);
    }
    None
}

fn env_from_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let trimmed = lower
        .trim_end_matches(".example")
        .trim_end_matches(".sample")
        .trim_end_matches(".template");
    if let Some(rest) = trimmed.strip_prefix(".env.") {
        let first = rest.split('.').next().unwrap_or(rest);
        return Some(normalize_env(first));
    }
    if trimmed == ".env" {
        return Some("default".into());
    }
    if let Some(stem) = trimmed.strip_suffix(".env") {
        return Some(normalize_env(stem.trim_start_matches('.')));
    }
    None
}

fn context_classification(ctx: Option<&str>) -> Option<Classification> {
    let c = ctx?;
    Some(match c {
        "github-actions-secret"
        | "aws-secretsmanager"
        | "cloudflare-secret"
        | "compose-secret"
        | "sops" => Classification::Credential,
        "aws-ssm" | "terraform-variable-sensitive" => Classification::Sensitive,
        "github-actions-variable" | "cloudflare-var" => Classification::Public,
        c if c.starts_with("cloudflare-binding") => Classification::Public,
        _ => return None,
    })
}

// ---------------------------------------------------------------- scanning

struct Walked {
    files: Vec<(PathBuf, FileKind)>,
    git_dirs: Vec<PathBuf>,
    project_dirs: HashMap<PathBuf, &'static str>,
    skipped_symlinks: usize,
}

fn walk_root(root: &Path, excludes: &[String]) -> Result<Walked> {
    let mut gb = globset::GlobSetBuilder::new();
    for e in excludes {
        gb.add(
            globset::Glob::new(e)
                .map_err(|_| Error::invalid(format!("invalid exclude glob: {e}")))?,
        );
    }
    let user_ex = gb
        .build()
        .map_err(|_| Error::invalid("invalid exclude globs"))?;
    let root_owned = root.to_path_buf();
    let mut w = Walked {
        files: vec![],
        git_dirs: vec![],
        project_dirs: HashMap::new(),
        skipped_symlinks: 0,
    };
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .ignore(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .parents(false)
        .follow_links(false)
        .filter_entry(move |e| {
            let name = e.file_name().to_string_lossy();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false)
                && DEFAULT_EXCLUDED_DIRS.contains(&name.as_ref())
            {
                return false;
            }
            if let Ok(rel) = e.path().strip_prefix(&root_owned)
                && !rel.as_os_str().is_empty()
                && user_ex.is_match(rel)
            {
                return false;
            }
            true
        })
        .build();
    for entry in walker {
        let Ok(entry) = entry else { continue };
        let Some(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_symlink() {
            w.skipped_symlinks += 1;
            continue;
        }
        if ft.is_dir() {
            if path.join(".git").exists() {
                w.git_dirs.push(path.to_path_buf());
            }
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if let Some(m) = PROJECT_MARKERS.iter().find(|m| **m == name)
            && let Some(parent) = path.parent()
        {
            w.project_dirs.entry(parent.to_path_buf()).or_insert(m);
        }
        let rel = path.strip_prefix(root).unwrap_or(path);
        if let Some(k) = file_kind(rel) {
            w.files.push((path.to_path_buf(), k));
        }
    }
    Ok(w)
}

pub(crate) fn project_name(dir: &Path, fallback: &str) -> String {
    let read = |n: &str| {
        std::fs::read_to_string(dir.join(n))
            .ok()
            .filter(|s| s.len() < 512 * 1024)
    };
    if let Some(m) =
        read("aegis.yaml").and_then(|s| serde_norway::from_str::<serde_json::Value>(&s).ok())
        && let Some(p) = m.get("project").and_then(|p| p.as_str())
    {
        return p.to_string();
    }
    if let Some(p) =
        read("package.json").and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        && let Some(n) = p.get("name").and_then(|n| n.as_str())
    {
        return n.to_string();
    }
    for f in ["pyproject.toml", "Cargo.toml"] {
        if let Some(t) = read(f).and_then(|s| toml::from_str::<toml::Value>(&s).ok()) {
            let n = t
                .get("project")
                .and_then(|p| p.get("name"))
                .or_else(|| t.get("package").and_then(|p| p.get("name")))
                .or_else(|| {
                    t.get("tool")
                        .and_then(|x| x.get("poetry"))
                        .and_then(|p| p.get("name"))
                });
            if let Some(n) = n.and_then(|n| n.as_str()) {
                return n.to_string();
            }
        }
    }
    if let Some(t) = read("wrangler.toml").and_then(|s| toml::from_str::<toml::Value>(&s).ok())
        && let Some(n) = t.get("name").and_then(|n| n.as_str())
    {
        return n.to_string();
    }
    dir.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| fallback.to_string())
}

fn project_kind(marker: &str) -> &'static str {
    match marker {
        "package.json" | "deno.json" => "javascript",
        "pyproject.toml" | "requirements.txt" | "setup.py" => "python",
        "Cargo.toml" => "rust",
        "go.mod" => "go",
        "wrangler.toml" => "cloudflare-worker",
        "cdk.json" => "aws-cdk",
        "aegis.yaml" => "aegis",
        "Gemfile" => "ruby",
        "composer.json" => "php",
        _ => "directory",
    }
}

/// Read up to `max` bytes from an already-opened, non-symlink file.
fn read_bounded(path: &Path, max: u64) -> std::io::Result<Option<(Vec<u8>, std::fs::Metadata)>> {
    let f = crate::paths::open_nofollow(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > max {
        return Ok(None);
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Ok(None);
    }
    Ok(Some((buf, meta)))
}

pub fn scan(reg: &mut Registry, opts: &ScanOptions) -> Result<ScanReport> {
    let start = std::time::Instant::now();
    let mut report = ScanReport::default();
    let roots = list_roots(reg)?;
    if roots.is_empty() {
        return Err(
            Error::new(Code::InvalidInput, "no authorized roots registered")
                .with_hint("run `aegis roots add <dir>`"),
        );
    }
    let machine = reg.local_machine()?;
    let prog = opts.progress;
    if let Some(p) = prog {
        use std::sync::atomic::Ordering::Relaxed;
        let n = roots
            .iter()
            .filter(|r| {
                opts.only_root
                    .as_ref()
                    .is_none_or(|o| Path::new(&r.path) == o.as_path())
            })
            .count();
        p.roots_total.store(n, Relaxed);
    }
    for root in roots {
        if let Some(only) = &opts.only_root
            && Path::new(&root.path) != only.as_path()
        {
            continue;
        }
        report.roots += 1;
        if let Some(p) = prog {
            use std::sync::atomic::Ordering::Relaxed;
            p.set_phase(1);
            p.files_total.store(0, Relaxed);
            p.files_done.store(0, Relaxed);
        }
        let root_path = PathBuf::from(&root.path);
        if !root_path.is_dir() {
            tracing::warn!(root = %root.path, "root no longer exists; marking its files deleted");
        }
        let walked = if root_path.is_dir() {
            walk_root(&root_path, &root.excludes)?
        } else {
            Walked {
                files: vec![],
                git_dirs: vec![],
                project_dirs: HashMap::new(),
                skipped_symlinks: 0,
            }
        };
        report.skipped_symlinks += walked.skipped_symlinks;
        if let Some(p) = prog {
            p.files_total
                .store(walked.files.len(), std::sync::atomic::Ordering::Relaxed);
            p.set_phase(2);
        }
        scan_root(reg, &root, &root_path, walked, opts, machine, &mut report)?;
        if let Some(p) = prog {
            p.roots_done
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if opts.gitleaks && root_path.is_dir() {
            match gitleaks::run(&root_path) {
                Ok(hits) => {
                    let n = gitleaks::store(reg, &hits)?;
                    report.findings += n;
                    report.gitleaks = Some(format!("{} findings", hits.len()));
                }
                Err(e) => report.gitleaks = Some(format!("unavailable: {}", e.message)),
            }
        }
        reg.conn.execute(
            "UPDATE roots SET last_scan=?1 WHERE id=?2",
            params![crate::paths::now_rfc3339(), root.id],
        )?;
    }
    if let Some(p) = prog {
        p.set_phase(3);
    }
    reg.atomic(|| {
        crate::graph::rebuild_edges(reg)?;
        reg.rebuild_search_index()
    })?;
    report.repositories = count(reg, "SELECT COUNT(*) FROM repositories")?;
    report.worktrees = count(reg, "SELECT COUNT(*) FROM worktrees WHERE missing=0")?;
    report.projects = count(reg, "SELECT COUNT(*) FROM projects")?;
    report.occurrences = count(reg, "SELECT COUNT(*) FROM occurrences")?;
    report.duration_ms = start.elapsed().as_millis();
    Ok(report)
}

fn count(reg: &Registry, sql: &str) -> Result<usize> {
    Ok(reg.conn.query_row(sql, [], |r| r.get::<_, i64>(0))? as usize)
}

#[allow(clippy::too_many_arguments)]
fn scan_root(
    reg: &mut Registry,
    root: &Root,
    root_path: &Path,
    walked: Walked,
    opts: &ScanOptions,
    machine: i64,
    report: &mut ScanReport,
) -> Result<()> {
    let now = crate::paths::now_rfc3339();
    let tx = reg.conn.transaction()?;

    // 1. repositories & worktrees
    let mut worktrees: Vec<(PathBuf, i64, i64)> = vec![]; // (worktree root, worktree id, repo id)
    let mut git_dirs = walked.git_dirs.clone();
    if let Some(info) = git::enclosing(root_path)
        && !git_dirs.contains(&info.worktree_root)
    {
        git_dirs.push(info.worktree_root.clone());
    }
    for d in &git_dirs {
        let Some(info) = git::inspect(d) else {
            continue;
        };
        tx.execute(
            "INSERT INTO repositories(common_dir,name,vcs,remote,root_id,machine_id) VALUES(?1,?2,'git',?3,?4,?5)
             ON CONFLICT(common_dir) DO UPDATE SET name=excluded.name, remote=excluded.remote",
            params![info.common_dir.to_string_lossy(), git::repo_name(&info), info.remote, root.id, machine],
        )?;
        let repo_id: i64 = tx.query_row(
            "SELECT id FROM repositories WHERE common_dir=?1",
            [info.common_dir.to_string_lossy()],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO worktrees(repository_id,path,branch,is_main,missing,last_seen) VALUES(?1,?2,?3,?4,0,?5)
             ON CONFLICT(path) DO UPDATE SET repository_id=excluded.repository_id, branch=excluded.branch, is_main=excluded.is_main, missing=0, last_seen=excluded.last_seen",
            params![repo_id, d.to_string_lossy(), info.branch, info.is_main, now],
        )?;
        let wt_id: i64 = tx.query_row(
            "SELECT id FROM worktrees WHERE path=?1",
            [d.to_string_lossy()],
            |r| r.get(0),
        )?;
        worktrees.push((d.clone(), wt_id, repo_id));
    }
    // pseudo repository for the non-git part of the root
    let pseudo = {
        let name = root_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "root".into());
        tx.execute(
            "INSERT INTO repositories(common_dir,name,vcs,root_id,machine_id) VALUES(?1,?2,'none',?3,?4)
             ON CONFLICT(common_dir) DO NOTHING",
            params![format!("dir:{}", root_path.display()), name, root.id, machine],
        )?;
        let repo_id: i64 = tx.query_row(
            "SELECT id FROM repositories WHERE common_dir=?1",
            [format!("dir:{}", root_path.display())],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO worktrees(repository_id,path,branch,is_main,missing,last_seen) VALUES(?1,?2,NULL,1,0,?3)
             ON CONFLICT(path) DO UPDATE SET missing=0, last_seen=excluded.last_seen",
            params![repo_id, format!("dir:{}", root_path.display()), now],
        )?;
        let wt_id: i64 = tx.query_row(
            "SELECT id FROM worktrees WHERE path=?1",
            [format!("dir:{}", root_path.display())],
            |r| r.get(0),
        )?;
        (root_path.to_path_buf(), wt_id, repo_id)
    };
    // deepest worktree first
    worktrees.sort_by_key(|(p, _, _)| std::cmp::Reverse(p.components().count()));
    // mark worktrees under this root not seen as missing
    {
        let seen: HashSet<i64> = worktrees.iter().map(|w| w.1).chain([pseudo.1]).collect();
        let mut st = tx.prepare("SELECT w.id FROM worktrees w JOIN repositories r ON r.id=w.repository_id WHERE r.root_id=?1 AND w.missing=0")?;
        let ids: Vec<i64> = st
            .query_map([root.id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        drop(st);
        for id in ids.into_iter().filter(|i| !seen.contains(i)) {
            tx.execute("UPDATE worktrees SET missing=1 WHERE id=?1", [id])?;
        }
    }

    // 2. projects (dedup across worktrees: identity = repository + relative path)
    let locate_wt = |p: &Path| -> (PathBuf, i64, i64) {
        worktrees
            .iter()
            .find(|(w, _, _)| p.starts_with(w))
            .cloned()
            .unwrap_or_else(|| pseudo.clone())
    };
    let mut project_cache: HashMap<(i64, String), i64> = HashMap::new();
    let mut dirs: Vec<(PathBuf, &'static str)> = walked
        .project_dirs
        .iter()
        .map(|(p, m)| (p.clone(), *m))
        .collect();
    for (w, _, _) in worktrees.iter() {
        if !walked.project_dirs.contains_key(w) {
            dirs.push((w.clone(), "repository"));
        }
    }
    dirs.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    let mut project_dirs: Vec<(PathBuf, i64)> = vec![];
    for (dir, marker) in &dirs {
        let (wt_root, _wt_id, repo_id) = locate_wt(dir);
        let rel = dir
            .strip_prefix(&wt_root)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rel = if rel.is_empty() { ".".to_string() } else { rel };
        let key = (repo_id, rel.clone());
        let pid = if let Some(id) = project_cache.get(&key) {
            *id
        } else {
            let repo_name: String = tx.query_row(
                "SELECT name FROM repositories WHERE id=?1",
                [repo_id],
                |r| r.get(0),
            )?;
            let name = if rel == "." && *marker == "repository" {
                repo_name.clone()
            } else {
                project_name(dir, &repo_name)
            };
            let has_manifest = dir.join("aegis.yaml").exists();
            tx.execute(
                "INSERT INTO projects(name,repository_id,rel_path,kind,has_manifest) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(repository_id,rel_path) DO UPDATE SET name=excluded.name, kind=excluded.kind, has_manifest=excluded.has_manifest",
                params![name, repo_id, rel, project_kind(marker), has_manifest],
            )?;
            let id: i64 = tx.query_row(
                "SELECT id FROM projects WHERE repository_id=?1 AND rel_path=?2",
                params![repo_id, rel],
                |r| r.get(0),
            )?;
            project_cache.insert(key, id);
            id
        };
        project_dirs.push((dir.clone(), pid));
    }
    project_dirs.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    let locate_project = |p: &Path| {
        project_dirs
            .iter()
            .find(|(d, _)| p.starts_with(d))
            .map(|(_, id)| *id)
    };

    // 3. files (incremental)
    let mut seen_files: HashSet<String> = HashSet::new();
    for (path, kind) in &walked.files {
        report.files_seen += 1;
        if let Some(p) = opts.progress {
            p.files_done
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let path_s = path.to_string_lossy().into_owned();
        seen_files.insert(path_s.clone());
        let existing: Option<(i64, i64, i64, i64, Option<String>, bool)> = tx
            .query_row(
                "SELECT id,size,mtime_ns,inode,digest,deleted FROM files WHERE path=?1",
                [&path_s],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get::<_, i64>(5)? != 0,
                    ))
                },
            )
            .optional()?;
        // cheap stat check first (no read)
        if let Ok(m) = std::fs::symlink_metadata(path)
            && let Some((_, size, mtime, ino, _, deleted)) = &existing
        {
            let mt = m.mtime() * 1_000_000_000 + m.mtime_nsec();
            if !deleted && *size == m.len() as i64 && *mtime == mt && *ino == m.ino() as i64 {
                report.unchanged += 1;
                continue;
            }
        }
        let read = match read_bounded(path, opts.max_file_size) {
            Ok(Some(x)) => x,
            Ok(None) => {
                report.skipped_large += 1;
                continue;
            }
            Err(_) => continue, // vanished, permission denied or symlink (O_NOFOLLOW) — skip
        };
        let (content, meta) = read;
        // TOCTOU guard: the opened file must still live under the root
        if let Ok(c) = std::fs::canonicalize(path)
            && !c.starts_with(root_path)
        {
            report.skipped_symlinks += 1;
            continue;
        }
        if content.contains(&0u8) && *kind != FileKind::CredentialFile {
            report.skipped_binary += 1;
            continue;
        }
        let digest = opts.file_digester.fingerprint(&content);
        let mtime_ns = meta.mtime() * 1_000_000_000 + meta.mtime_nsec();
        if let Some((id, _, _, _, Some(old), false)) = &existing
            && *old == digest
        {
            tx.execute(
                "UPDATE files SET size=?1, mtime_ns=?2, inode=?3, scanned_at=?4 WHERE id=?5",
                params![meta.len() as i64, mtime_ns, meta.ino() as i64, now, id],
            )?;
            report.unchanged += 1;
            continue;
        }
        let text = String::from_utf8_lossy(&content);
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let analysis = parsers::analyze(*kind, &file_name, &text);
        let final_kind = analysis.kind_override.unwrap_or(*kind);
        // Config files with nothing to report are not worth indexing.
        if matches!(final_kind, FileKind::Config | FileKind::CredentialFile)
            && analysis.items.is_empty()
            && analysis.findings.is_empty()
            && existing.is_none()
        {
            continue;
        }
        let (_, wt_id, _) = locate_wt(path);
        let project_id = locate_project(path);
        let env = env_from_name(&file_name);
        let file_id = match &existing {
            Some((id, ..)) => {
                tx.execute(
                    "UPDATE files SET worktree_id=?1, project_id=?2, kind=?3, environment=?4, size=?5, mtime_ns=?6, inode=?7, digest=?8, encrypted=?9, deleted=0, scanned_at=?10, root_id=?11 WHERE id=?12",
                    params![wt_id, project_id, final_kind.as_str(), env, meta.len() as i64, mtime_ns, meta.ino() as i64, digest, analysis.encrypted, now, root.id, id],
                )?;
                tx.execute("DELETE FROM occurrences WHERE file_id=?1", [id])?;
                tx.execute("DELETE FROM findings WHERE file_id=?1", [id])?;
                report.updated += 1;
                *id
            }
            None => {
                tx.execute(
                    "INSERT INTO files(path,root_id,worktree_id,project_id,kind,environment,size,mtime_ns,inode,digest,encrypted,deleted,scanned_at)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,0,?12)",
                    params![path_s, root.id, wt_id, project_id, final_kind.as_str(), env, meta.len() as i64, mtime_ns, meta.ino() as i64, digest, analysis.encrypted, now],
                )?;
                report.new += 1;
                tx.last_insert_rowid()
            }
        };
        let mut plaintext_credentials = 0usize;
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO occurrences(file_id,project_id,name,line,role,value_kind,classification,detector,fingerprint,length_class,environment,context)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            )?;
            for it in &analysis.items {
                let (mut class, vk, det) = match (&it.value, it.role) {
                    (Some(v), _) => classify::classify(&it.name, Some(v)),
                    (None, _) => {
                        let (c, _, _) = classify::classify(&it.name, None);
                        (c, ValueKind::Empty, None)
                    }
                };
                if let Some(cc) = context_classification(it.context.as_deref())
                    && (class != Classification::Credential || cc == Classification::Credential)
                {
                    class = cc;
                }
                let vk = if analysis.encrypted && it.value.is_some() {
                    ValueKind::Encrypted
                } else {
                    vk
                };
                let value_kind = if it.value.is_some() || it.role == Role::Requirement {
                    Some(vk.as_str())
                } else {
                    None
                };
                let mut fp = None;
                if let (Some(v), Some(f)) = (&it.value, opts.fingerprinter)
                    && vk == ValueKind::Literal
                    && class != Classification::Public
                    && it.role == Role::Definition
                {
                    fp = Some(f.fingerprint(v.as_bytes()));
                    report.fingerprinted += 1;
                }
                if it.role == Role::Definition
                    && vk == ValueKind::Literal
                    && class == Classification::Credential
                    && matches!(
                        final_kind,
                        FileKind::Dotenv
                            | FileKind::Compose
                            | FileKind::Wrangler
                            | FileKind::McpConfig
                    )
                {
                    plaintext_credentials += 1;
                }
                let lc = it.value.as_deref().map(classify::length_class);
                let ienv = it.environment.clone().or_else(|| env.clone());
                ins.execute(params![
                    file_id,
                    project_id,
                    it.name,
                    it.line.map(|l| l as i64),
                    it.role.as_str(),
                    value_kind,
                    class.as_str(),
                    det,
                    fp,
                    lc,
                    ienv,
                    it.context
                ])?;
                report.occurrences += 1;
            }
        }
        let mut fins = tx.prepare_cached(
            "INSERT INTO findings(kind,severity,file_id,line,detector,name,message,status,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,'open',?8)",
        )?;
        for f in &analysis.findings {
            fins.execute(params![
                f.kind,
                f.severity,
                file_id,
                f.line.map(|l| l as i64),
                f.detector,
                f.name,
                f.message,
                now
            ])?;
            report.findings += 1;
        }
        if plaintext_credentials > 0 {
            fins.execute(params![
                "plaintext_credentials_file",
                "medium",
                file_id,
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                format!("{plaintext_credentials} credential(s) stored unencrypted in this file"),
                now
            ])?;
            report.findings += 1;
        }
    }

    // 4. deletions
    {
        let mut st = tx.prepare("SELECT id, path FROM files WHERE root_id=?1 AND deleted=0")?;
        let rows: Vec<(i64, String)> = st
            .query_map([root.id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        drop(st);
        for (id, p) in rows {
            if !seen_files.contains(&p) {
                tx.execute("UPDATE files SET deleted=1 WHERE id=?1", [id])?;
                tx.execute("DELETE FROM occurrences WHERE file_id=?1", [id])?;
                tx.execute("DELETE FROM findings WHERE file_id=?1", [id])?;
                report.deleted += 1;
            }
        }
    }
    // projects left without files or worktree presence are kept (history); empty pseudo repos are pruned
    tx.execute(
        "DELETE FROM projects WHERE id NOT IN (SELECT DISTINCT project_id FROM files WHERE project_id IS NOT NULL AND deleted=0)
         AND repository_id IN (SELECT id FROM repositories WHERE vcs='none')",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

/// Convenience used by tests and Studio: group occurrences per environment for a project.
pub fn project_environments(reg: &Registry, project_id: i64) -> Result<BTreeMap<String, usize>> {
    let mut st = reg.conn.prepare(
        "SELECT COALESCE(o.environment,'default'), COUNT(*) FROM occurrences o JOIN files f ON f.id=o.file_id AND f.deleted=0
         WHERE o.project_id=?1 GROUP BY 1",
    )?;
    let rows = st.query_map([project_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kinds() {
        assert_eq!(file_kind(Path::new("a/.env")), Some(FileKind::Dotenv));
        assert_eq!(
            file_kind(Path::new("a/.env.production")),
            Some(FileKind::Dotenv)
        );
        assert_eq!(
            file_kind(Path::new("a/.env.example")),
            Some(FileKind::DotenvExample)
        );
        assert_eq!(
            file_kind(Path::new(".github/workflows/ci.yml")),
            Some(FileKind::Workflow)
        );
        assert_eq!(
            file_kind(Path::new("docker-compose.dev.yml")),
            Some(FileKind::Compose)
        );
        assert_eq!(file_kind(Path::new("package-lock.json")), None);
        assert_eq!(
            file_kind(Path::new("x/.mcp.json")),
            Some(FileKind::McpConfig)
        );
        assert_eq!(file_kind(Path::new("README.md")), None);
        assert_eq!(env_from_name(".env.prod"), Some("production".into()));
        assert_eq!(
            env_from_name(".env.development.local"),
            Some("development".into())
        );
        assert_eq!(env_from_name(".env"), Some("default".into()));
        assert_eq!(env_from_name(".env.example"), Some("default".into()));
    }
}
