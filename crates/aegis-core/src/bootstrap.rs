//! `aegis project init` and `aegis project check`: a project's first `aegis.yaml`, and the
//! check that it still names every credential the project uses (ADR 0024).
//!
//! Neither needs a vault, a gateway or a session: they read the project's own files, so an
//! agent, CI or a person can run them before AEGIS is set up. The files go through the same
//! scanner as `aegis scan`, into a registry that only exists in memory. Names are kept;
//! values are never stored, returned or written.

use crate::discovery::{self, ScanOptions, git};
use crate::error::{Error, Result};
use crate::fingerprint::Fingerprinter;
use crate::manifest::{self, MANIFEST_FILE};
use crate::registry::Registry;
use crate::registry::model::Classification;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Prefixes of variables a build publishes to browsers: never credentials to keep.
const PUBLISHED: &[&str] = &[
    "NEXT_PUBLIC_",
    "VITE_",
    "PUBLIC_",
    "REACT_APP_",
    "EXPO_PUBLIC_",
    "NUXT_PUBLIC_",
];

/// A credential the project's files name.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Found {
    pub key: String,
    /// Files that name it, relative to the project.
    pub files: Vec<String>,
    /// Named by a file other people get too (code, `.env.example`, compose), not only by a
    /// local `.env`.
    pub shared: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Created {
    pub manifest: String,
    pub project: String,
    pub environment: String,
    pub keys: BTreeMap<String, String>,
    /// Declared without a reference: their names say production.
    pub left_out: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub ok: bool,
    pub manifest: Option<String>,
    pub project: Option<String>,
    /// Credentials the project uses that no manifest entry declares.
    pub undeclared: Vec<Found>,
    pub errors: Vec<String>,
}

/// The project directory for `start`: the root of its git worktree, else itself.
pub fn project_root(start: &Path) -> Result<PathBuf> {
    let dir =
        std::fs::canonicalize(start).map_err(|e| crate::error::io_ctx(e, "cannot open", start))?;
    Ok(git::enclosing(&dir).map(|i| i.worktree_root).unwrap_or(dir))
}

/// The project's name as a namespace: what its files call it, else its repository.
pub fn project_name(dir: &Path) -> String {
    let fallback = git::inspect(dir)
        .map(|i| git::repo_name(&i))
        .or_else(|| dir.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    namespace(&discovery::project_name(dir, &fallback))
}

/// A name as a namespace.
pub(crate) fn namespace(name: &str) -> String {
    // an npm scope is not part of the name: @acme/web → web
    let name = name.rsplit('/').next().unwrap_or(name);
    let clean: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '-' | '_' | '.' => c,
            _ => '-',
        })
        .collect();
    let clean: String = clean
        .trim_matches(['-', '.', '_'])
        .chars()
        .take(64)
        .collect();
    if clean.is_empty() {
        "project".into()
    } else {
        clean
    }
}

/// A name the scanner reads as a credential (it says TOKEN or KEY) that is a setting about
/// one: `ACCESS_TOKEN_EXPIRE_MINUTES`, `LLM_MAX_TOKENS`, `EVENTS_STREAM_KEY`.
fn is_setting(name: &str) -> bool {
    const TAILS: &[&str] = &[
        "_MINUTES",
        "_HOURS",
        "_SECONDS",
        "_DAYS",
        "_MS",
        "_TTL",
        "_SIZE",
        "_LIMIT",
        "_COUNT",
        "_NAME",
        "_NAMES",
        "_GROUP",
        "_AUDIT",
        "_ARN",
        "_PARAM",
        "_FILE",
        "_PATH",
        "_DIR",
        "_ENABLED",
        "_DISABLED",
        "_VERSION",
        "_HOST",
        "_PORT",
        "_REGION",
        "_PREFIX",
        "_HEADER",
        "_ISSUER",
        "_AUDIENCE",
        "_ALGORITHM",
        "_MODEL",
        "_ENDPOINT",
        "_STREAM_KEY",
        "_LIST_KEY",
        "_CACHE_KEY",
        "_SITE_KEY",
        "_PUBLIC_KEY",
    ];
    let n = name.to_ascii_uppercase();
    TAILS.iter().any(|t| n.ends_with(t))
        || n.contains("_REQUIRE_")
        || (n.contains("MAX") && n.ends_with("_TOKENS"))
        // a token's endpoint is not a token; connection strings are
        || (n.ends_with("_URL") && !is_connection(&n))
}

/// Connection strings carry a password more often than not.
fn is_connection(name: &str) -> bool {
    const TAILS: &[&str] = &[
        "DATABASE_URL",
        "POSTGRES_URL",
        "POSTGRESQL_URL",
        "MYSQL_URL",
        "REDIS_URL",
        "MONGO_URL",
        "MONGODB_URL",
        "MONGO_URI",
        "MONGODB_URI",
        "AMQP_URL",
        "RABBITMQ_URL",
        "_DB_URL",
    ];
    let n = name.to_ascii_uppercase();
    TAILS.iter().any(|t| n.ends_with(t))
}

pub(crate) fn says_production(name: &str) -> bool {
    name.to_ascii_uppercase()
        .split('_')
        .any(|p| matches!(p, "PROD" | "PRODUCTION" | "PRD" | "LIVE"))
}

fn is_test_path(rel: &Path) -> bool {
    rel.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some("test" | "tests" | "__tests__" | "e2e" | "fixtures" | "testdata")
        )
    }) || rel
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.contains(".test.") || n.contains(".spec.") || n.starts_with("test_"))
}

fn is_variable(name: &str) -> bool {
    let mut c = name.chars();
    c.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && c.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 64
}

/// The credentials named by the files of the project at `dir`. Nested repositories,
/// worktrees and directories with a manifest of their own are other projects.
pub fn credentials(dir: &Path) -> Result<Vec<Found>> {
    let mut reg = Registry::in_memory()?;
    discovery::add_root(&reg, dir, &[], false)?;
    let digester = Fingerprinter::for_files(Fingerprinter::random_key());
    discovery::scan(
        &mut reg,
        &ScanOptions {
            max_file_size: discovery::DEFAULT_MAX_FILE_SIZE,
            file_digester: &digester,
            fingerprinter: None,
            gitleaks: false,
            only_root: None,
            progress: None,
        },
    )?;
    let nested: Vec<PathBuf> = {
        let mut st = reg.conn.prepare(
            "SELECT path FROM worktrees UNION SELECT path FROM files WHERE kind='aegis_manifest'",
        )?;
        st.query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .map(PathBuf::from)
            .map(|p| {
                if p.file_name().is_some_and(|n| n == MANIFEST_FILE) {
                    p.parent().map(Path::to_path_buf).unwrap_or(p)
                } else {
                    p
                }
            })
            .filter(|p| p != dir && p.starts_with(dir))
            .collect()
    };
    let mut st = reg.conn.prepare(
        "SELECT o.name, f.path, f.kind, o.classification
         FROM occurrences o JOIN files f ON f.id=o.file_id
         WHERE f.deleted=0 AND (
           (f.kind='dotenv_example')
           OR (f.kind IN ('source','compose') AND o.role IN ('requirement','reference'))
           OR (f.kind='dotenv' AND o.role='definition'))",
    )?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out: BTreeMap<String, (BTreeSet<String>, bool)> = BTreeMap::new();
    for (name, path, kind, class) in rows {
        let path = PathBuf::from(path);
        let Ok(rel) = path.strip_prefix(dir) else {
            continue;
        };
        if !(class == Classification::Credential.as_str() || is_connection(&name))
            || is_setting(&name)
            || !is_variable(&name)
            || name.starts_with("AEGIS_")
            || PUBLISHED.iter().any(|p| name.starts_with(p))
            || is_test_path(rel)
            || nested.iter().any(|n| path.starts_with(n))
        {
            continue;
        }
        let e = out.entry(name).or_default();
        e.0.insert(rel.display().to_string());
        e.1 |= kind != "dotenv";
    }
    Ok(out
        .into_iter()
        .map(|(key, (files, shared))| Found {
            key,
            files: files.into_iter().collect(),
            shared,
        })
        .collect())
}

/// `OPENAI_API_KEY` of `shop` → `aegis://shop/development/openai-api-key`.
fn default_ref(project: &str, environment: &str, key: &str) -> Result<String> {
    let path = key.to_ascii_lowercase().replace('_', "-");
    manifest::normalize_ref(&format!(
        "aegis://{project}/{environment}/{}",
        path.trim_matches('-')
    ))
}

/// Write the project's first `aegis.yaml`: one reference per credential its files name.
/// `refs` overrides the reference of a key (a value already stored under another name) and
/// may add keys the files do not name. An existing manifest is never touched.
pub fn init(
    dir: &Path,
    project: Option<&str>,
    environment: &str,
    refs: &BTreeMap<String, String>,
    dry_run: bool,
) -> Result<(Created, String)> {
    let path = dir.join(MANIFEST_FILE);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(
            Error::conflict(format!("{} already exists", path.display()))
                .with_hint("`aegis project check` lists the credentials it does not declare yet"),
        );
    }
    let project = project
        .map(str::to_string)
        .unwrap_or_else(|| project_name(dir));
    let (made, text) = draft(dir, &project, environment, refs, credentials(dir)?)?;
    if !dry_run {
        write_new(&path, &text)?;
    }
    Ok((made, text))
}

/// Never replaces a file.
pub(crate) fn write_new(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| crate::error::io_ctx(e, "cannot write", path))
}

/// The manifest `init` would write for the credentials in `found`.
pub(crate) fn draft(
    dir: &Path,
    project: &str,
    environment: &str,
    refs: &BTreeMap<String, String>,
    found: Vec<Found>,
) -> Result<(Created, String)> {
    let environment = crate::registry::model::normalize_env(environment);
    let mut keys: BTreeMap<String, String> = BTreeMap::new();
    let mut left_out = vec![];
    for f in found {
        // Never invite anyone to store a production value under a development name.
        if environment != "production" && says_production(&f.key) {
            if !refs.contains_key(&f.key) {
                left_out.push(f.key);
            }
            continue;
        }
        let r = default_ref(project, &environment, &f.key)?;
        keys.insert(f.key, r);
    }
    for (k, r) in refs {
        if !is_variable(k) {
            return Err(Error::invalid(format!("'{k}' is not a variable name")));
        }
        keys.insert(k.clone(), manifest::normalize_ref(r)?);
    }
    let text = render(project, &environment, &keys, &left_out);
    let parsed = manifest::parse(&text)?;
    if let Some(i) = manifest::validate_static(&parsed)
        .into_iter()
        .find(|i| i.severity == "error")
    {
        return Err(Error::invalid(i.message).with_hint("give another name with --project"));
    }
    Ok((
        Created {
            manifest: dir.join(MANIFEST_FILE).display().to_string(),
            project: project.to_string(),
            environment,
            keys,
            left_out,
        },
        text,
    ))
}

fn render(
    project: &str,
    environment: &str,
    keys: &BTreeMap<String, String>,
    left_out: &[String],
) -> String {
    let mut s = format!(
        "# The credentials this project uses, by reference. There are no values here: commit it.\n\
         # Run a program with them: aegis run -- <command>\n\
         # They were found by name, so each starts as optional: a run goes on without it.\n\
         # Delete what is not a credential, and `required: false` where the project needs it.\n\
         version: 1\nproject: {project}\nenvironment: {environment}\n"
    );
    if keys.is_empty() && left_out.is_empty() {
        s.push_str("configuration: {}\n");
        return s;
    }
    s.push_str("configuration:\n");
    for (k, r) in keys {
        s.push_str(&format!("  {k}:\n    ref: {r}\n    required: false\n"));
    }
    for k in left_out {
        s.push_str(&format!(
            "  {k}: {{ required: false }}  # its name says production: not managed here\n"
        ));
    }
    s
}

/// Does the project's manifest declare every credential its shared files name? A key that
/// AEGIS should not manage is declared too, without a source (`KEY: {required: false}`), so
/// that leaving one out is a decision somebody can read.
pub fn check(dir: &Path) -> Result<Check> {
    let path = dir.join(MANIFEST_FILE);
    let found: Vec<Found> = credentials(dir)?.into_iter().filter(|f| f.shared).collect();
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(Check {
            ok: found.is_empty(),
            manifest: None,
            project: None,
            undeclared: found,
            errors: vec![],
        });
    }
    let m = manifest::load(&path)?;
    let errors: Vec<String> = manifest::validate_static(&m)
        .into_iter()
        .filter(|i| i.severity == "error")
        .map(|i| i.message)
        .collect();
    let undeclared: Vec<Found> = found
        .into_iter()
        .filter(|f| !m.configuration.contains_key(&f.key))
        .collect();
    Ok(Check {
        ok: errors.is_empty() && undeclared.is_empty(),
        manifest: Some(path.display().to_string()),
        project: Some(m.project),
        undeclared,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &str = "synthetic-value-that-must-not-leak";

    fn project() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let d = std::fs::canonicalize(t.path()).unwrap().join("shop");
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("tests")).unwrap();
        std::fs::write(d.join("package.json"), r#"{"name": "@acme/shop-web"}"#).unwrap();
        std::fs::write(
            d.join(".env.example"),
            "OPENAI_API_KEY=\nPORT=3000\nNEXT_PUBLIC_MAPS_API_KEY=\nACCESS_TOKEN_EXPIRE_MINUTES=30\nLLM_MAX_TOKENS=900\n",
        )
        .unwrap();
        std::fs::write(d.join(".env"), format!("ANTHROPIC_API_KEY={VALUE}\n")).unwrap();
        std::fs::write(
            d.join("src/a.ts"),
            "export const k = process.env.STRIPE_SECRET_KEY;\n",
        )
        .unwrap();
        std::fs::write(
            d.join("tests/b.ts"),
            "const k = process.env.ONLY_IN_TESTS_TOKEN;\n",
        )
        .unwrap();
        (t, d)
    }

    #[test]
    fn the_first_manifest_names_credentials_and_no_value() {
        let (_t, d) = project();
        let (dry, text) = init(&d, None, "dev", &BTreeMap::new(), true).unwrap();
        assert!(!d.join(MANIFEST_FILE).exists(), "a dry run writes nothing");
        assert_eq!(dry.project, "shop-web");
        assert_eq!(
            dry.keys.keys().collect::<Vec<_>>(),
            ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "STRIPE_SECRET_KEY"]
        );
        let refs = [
            (
                "ANTHROPIC_API_KEY".to_string(),
                "aegis://anthropic/dev/shop".to_string(),
            ),
            ("EXTRA_TOKEN".into(), "aegis://shop/dev/extra".into()),
        ]
        .into();
        let (made, written) = init(&d, Some("shop"), "development", &refs, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(d.join(MANIFEST_FILE)).unwrap(),
            written
        );
        for t in [&text, &written, &serde_json::to_string(&made).unwrap()] {
            assert!(!t.contains(VALUE));
        }
        let m = manifest::load(&d.join(MANIFEST_FILE)).unwrap();
        assert_eq!(m.project, "shop");
        let of = |k: &str| m.configuration[k].source.reference.clone().unwrap();
        assert_eq!(
            of("OPENAI_API_KEY"),
            "aegis://shop/development/openai-api-key"
        );
        assert_eq!(
            of("ANTHROPIC_API_KEY"),
            "aegis://anthropic/development/shop"
        );
        assert_eq!(of("EXTRA_TOKEN"), "aegis://shop/development/extra");
        // an existing manifest is somebody's work
        let e = init(&d, None, "dev", &BTreeMap::new(), false).unwrap_err();
        assert!(e.hint.unwrap().contains("aegis project check"));
        assert!(check(&d).unwrap().ok);
    }

    #[test]
    fn production_names_get_no_development_reference() {
        let (_t, d) = project();
        std::fs::write(
            d.join(".env.example"),
            "PROD_API_TOKEN=\nDATABASE_URL=\nLOGIN_TOKEN_URL=\n",
        )
        .unwrap();
        let (made, _) = init(&d, None, "dev", &BTreeMap::new(), false).unwrap();
        assert_eq!(made.left_out, ["PROD_API_TOKEN"]);
        assert!(made.keys.contains_key("DATABASE_URL"));
        assert!(!made.keys.contains_key("LOGIN_TOKEN_URL"));
        assert!(
            check(&d).unwrap().ok,
            "left out in writing: the check agrees"
        );
        let r = manifest::resolve(&d.join(MANIFEST_FILE), None).unwrap();
        assert!(r.is_ok(), "{:?}", r.issues);
        // nothing is stored yet, and a run goes on without all of it
        let plan = crate::runtime::plan(&r, None, |_| Err(Error::not_found("no value"))).unwrap();
        assert!(plan.injected.is_empty());
        // any other failure to read an optional value is still a failure
        assert!(crate::runtime::plan(&r, None, |_| Err(Error::denied("no"))).is_err());
    }

    #[test]
    fn the_check_fails_until_every_shared_credential_is_declared() {
        let (_t, d) = project();
        let c = check(&d).unwrap();
        assert!(!c.ok && c.manifest.is_none());
        let names = |c: &Check| {
            c.undeclared
                .iter()
                .map(|f| f.key.clone())
                .collect::<Vec<_>>()
        };
        // a key that only this machine's .env names is not everyone's problem
        assert_eq!(names(&c), ["OPENAI_API_KEY", "STRIPE_SECRET_KEY"]);
        assert_eq!(c.undeclared[1].files, ["src/a.ts"]);
        std::fs::write(
            d.join(MANIFEST_FILE),
            "version: 1\nproject: shop\nconfiguration:\n  OPENAI_API_KEY: {ref: aegis://shop/development/openai}\n",
        )
        .unwrap();
        let c = check(&d).unwrap();
        assert!(!c.ok);
        assert_eq!(names(&c), ["STRIPE_SECRET_KEY"]);
        // left out on purpose, in writing
        std::fs::write(
            d.join(MANIFEST_FILE),
            "version: 1\nproject: shop\nconfiguration:\n  OPENAI_API_KEY: {ref: aegis://shop/development/openai}\n  STRIPE_SECRET_KEY: {required: false}\n",
        )
        .unwrap();
        let c = check(&d).unwrap();
        assert!(c.ok, "{c:?}");
    }

    #[test]
    fn a_project_without_credentials_needs_no_manifest() {
        let t = tempfile::tempdir().unwrap();
        let d = std::fs::canonicalize(t.path()).unwrap();
        std::fs::write(d.join("package.json"), r#"{"name": "lib"}"#).unwrap();
        assert!(check(&d).unwrap().ok);
        let (made, _) = init(&d, None, "development", &BTreeMap::new(), false).unwrap();
        assert!(made.keys.is_empty());
        assert!(check(&d).unwrap().ok);
    }

    #[test]
    fn nested_projects_are_not_mixed_in() {
        let (_t, d) = project();
        let git = |dir: &Path, args: &[&str]| {
            let st = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(args)
                .output()
                .unwrap();
            assert!(
                st.status.success(),
                "{}",
                String::from_utf8_lossy(&st.stderr)
            );
        };
        git(&d, &["init", "-q"]);
        git(&d, &["commit", "-q", "--allow-empty", "-m", "x"]);
        let wt = d.join(".claude/worktrees/feature");
        git(&d, &["worktree", "add", "-q", wt.to_str().unwrap()]);
        std::fs::write(wt.join("x.ts"), "process.env.BRANCH_ONLY_TOKEN;\n").unwrap();
        let own = d.join("packages/own");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::write(own.join("x.ts"), "process.env.OWN_MANIFEST_TOKEN;\n").unwrap();
        std::fs::write(own.join(MANIFEST_FILE), "version: 1\nproject: own\n").unwrap();
        let keys: Vec<String> = credentials(&d)
            .unwrap()
            .into_iter()
            .map(|f| f.key)
            .collect();
        assert_eq!(
            keys,
            ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "STRIPE_SECRET_KEY"]
        );
        // the worktree is a project of its own, found from inside it
        assert_eq!(
            project_root(&wt).unwrap(),
            std::fs::canonicalize(&wt).unwrap()
        );
        let keys: Vec<String> = credentials(&wt)
            .unwrap()
            .into_iter()
            .map(|f| f.key)
            .collect();
        assert_eq!(keys, ["BRANCH_ONLY_TOKEN"]);
    }

    #[test]
    fn names_become_namespaces() {
        let t = tempfile::tempdir().unwrap();
        let d = std::fs::canonicalize(t.path()).unwrap();
        for (name, want) in [
            ("@acme/Web App", "web-app"),
            ("--x--", "x"),
            ("ñ", "project"),
        ] {
            std::fs::write(
                d.join("package.json"),
                serde_json::json!({ "name": name }).to_string(),
            )
            .unwrap();
            assert_eq!(project_name(&d), want);
        }
    }
}
