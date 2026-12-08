//! Controlled `.env` generation (spec 2.0 §3.6). `aegis run` remains the way to give values to
//! a process. Some tools only read a file, and for those the owner can write one under these
//! rules:
//!
//! * human-only, never for agents;
//! * production-tier environments only with an explicit flag;
//! * never at a path git would track;
//! * mode 0600, written without following symlinks, never over a file AEGIS did not write
//!   or that changed since (same rule for `clean`, unless forced);
//! * registered (`generated_files`: per key, a keyed fingerprint and the ref it came from,
//!   never a value), so that `status` reports drift and `clean` removes it.

use crate::error::{Error, Result};
use crate::fingerprint::Fingerprinter;
use crate::manifest::Resolved;
use crate::registry::Registry;
use crate::secret::SecretValue;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// What `generated_files.keys` records per key.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Recorded {
    fp: String,
    #[serde(rename = "ref", default)]
    reference: Option<String>,
}

/// One line to write: the key, the ref its value comes from (none for literal manifest
/// values), and the value.
pub type Entry = (String, Option<String>, SecretValue);
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct Generated {
    pub path: String,
    pub project: String,
    pub environment: String,
    pub keys: Vec<String>,
    pub created_at: String,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportReport {
    #[serde(flatten)]
    pub file: Generated,
    /// Brokered refs, optional refs with no value and `as: file` entries are left out.
    pub left_out: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileStatus {
    #[serde(flatten)]
    pub file: Generated,
    /// `current`, `drift` (a source changed), `edited` (the file was changed by hand),
    /// `missing` (the file is gone), or `error`.
    pub state: String,
    /// Keys whose source value differs from the file's (never the values).
    pub changed: Vec<String>,
    pub detail: Option<String>,
}

/// The work tree containing `p`, if any.
fn git_root(p: &Path) -> Option<PathBuf> {
    p.ancestors()
        .find(|a| a.join(".git").exists())
        .map(Path::to_path_buf)
}

/// Refuse a path git would track: inside a work tree and not ignored. Without git, any
/// path inside a work tree is refused.
pub fn refuse_tracked(path: &Path) -> Result<()> {
    let Some(root) = git_root(path.parent().unwrap_or(path)) else {
        return Ok(());
    };
    // The repository is not trusted: no inherited GIT_* environment and no fsmonitor hook.
    let mut git = std::process::Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            git.env_remove(k);
        }
    }
    let ignored = git
        .arg("-C")
        .arg(&root)
        .args(["-c", "core.fsmonitor=false", "check-ignore", "-q", "--"])
        .arg(path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ignored {
        Ok(())
    } else {
        Err(Error::denied(format!(
            "{} is inside the git work tree {} and not ignored: git would track it",
            path.display(),
            root.display()
        ))
        .with_hint(
            "add it to .gitignore, choose a path outside the repository, or use `aegis run`",
        ))
    }
}

/// `KEY="value"` with the escapes dotenv parsers agree on. Values that are not text are
/// refused (use `as: file` with `aegis run`).
fn line(key: &str, v: &SecretValue) -> Result<zeroize::Zeroizing<String>> {
    let text = v.expose_str().ok_or_else(|| {
        Error::unsupported(format!(
            "{key} holds binary data; a .env file cannot carry it (use `as: file` with `aegis run`)"
        ))
    })?;
    let mut s = zeroize::Zeroizing::new(String::with_capacity(text.len() + key.len() + 4));
    s.push_str(key);
    s.push_str("=\"");
    for c in text.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '$' => s.push_str("\\$"),
            '`' => s.push_str("\\`"),
            c => s.push(c),
        }
    }
    s.push_str("\"\n");
    Ok(s)
}

/// Undo `line` for the file's values (for `status`).
fn parse(text: &str) -> BTreeMap<String, zeroize::Zeroizing<String>> {
    let mut out = BTreeMap::new();
    for l in text.lines() {
        let Some((k, rest)) = l.split_once('=') else {
            continue;
        };
        let Some(inner) = rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else {
            continue;
        };
        let mut v = zeroize::Zeroizing::new(String::with_capacity(inner.len()));
        let mut it = inner.chars();
        while let Some(c) = it.next() {
            if c == '\\' {
                match it.next() {
                    Some('n') => v.push('\n'),
                    Some('r') => v.push('\r'),
                    Some(o) => v.push(o),
                    None => {}
                }
            } else {
                v.push(c);
            }
        }
        out.insert(k.to_string(), v);
    }
    out
}

fn get(reg: &Registry, path: &str) -> Result<Option<(Generated, BTreeMap<String, Recorded>)>> {
    Ok(reg
        .conn
        .query_row(
            "SELECT path, project, environment, keys, created_at, created_by FROM generated_files WHERE path=?1",
            [path],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?
        .map(|(path, project, environment, keys, created_at, created_by)| {
            let fps: BTreeMap<String, Recorded> = serde_json::from_str(&keys).unwrap_or_default();
            (
                Generated {
                    path,
                    project,
                    environment,
                    keys: fps.keys().cloned().collect(),
                    created_at,
                    created_by,
                },
                fps,
            )
        }))
}

/// What is at a generated file's path now, compared with what AEGIS wrote there.
enum OnDisk {
    Absent,
    /// Every recorded key with its recorded fingerprint, and no other key.
    Same,
    /// Changed by hand, or replaced by another file.
    Edited,
    /// A symlink, a directory, a file with other hard links, or unreadable.
    Refused(&'static str),
}

/// Generated files are small; anything bigger was not written by AEGIS.
const MAX_GENERATED: u64 = 1 << 20;

fn on_disk(fp: &Fingerprinter, recorded: &BTreeMap<String, Recorded>, path: &Path) -> OnDisk {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let mut f = match crate::paths::open_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return OnDisk::Absent,
        Err(_) => return OnDisk::Refused("cannot open it (a symbolic link?)"),
    };
    let Ok(m) = f.metadata() else {
        return OnDisk::Refused("cannot read it");
    };
    if !m.is_file() {
        return OnDisk::Refused("not a regular file");
    }
    if m.nlink() > 1 {
        return OnDisk::Refused("the file has other hard links");
    }
    if m.len() > MAX_GENERATED {
        return OnDisk::Edited;
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    if f.read_to_string(&mut text).is_err() {
        return OnDisk::Edited;
    }
    let in_file = parse(&text);
    let same = recorded.len() == in_file.len()
        && recorded.iter().all(|(k, r)| {
            in_file
                .get(k)
                .is_some_and(|v| fp.fingerprint(v.as_bytes()) == r.fp)
        });
    if same { OnDisk::Same } else { OnDisk::Edited }
}

pub fn list(reg: &Registry) -> Result<Vec<Generated>> {
    let mut st = reg
        .conn
        .prepare("SELECT path FROM generated_files ORDER BY path")?;
    let paths: Vec<String> = st
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(paths
        .iter()
        .filter_map(|p| get(reg, p).ok().flatten().map(|(g, _)| g))
        .collect())
}

/// Absolute, normalized path of the file to write (its directory must exist).
pub fn target(out: &Path) -> Result<PathBuf> {
    let name = out
        .file_name()
        .ok_or_else(|| Error::invalid("--out must name a file"))?;
    let dir = match out.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from("."),
    };
    let dir =
        std::fs::canonicalize(&dir).map_err(|e| crate::error::io_ctx(e, "cannot resolve", &dir))?;
    Ok(dir.join(name))
}

/// Write the resolved manifest's values to `out`. `values` are the (key, value) pairs a run
/// would inject; `left_out` the keys it would not.
#[allow(clippy::too_many_arguments)]
pub fn export(
    reg: &Registry,
    fp: &Fingerprinter,
    resolved: &Resolved,
    values: Vec<Entry>,
    left_out: Vec<String>,
    out: &Path,
    allow_production: bool,
    by: &str,
) -> Result<ExportReport> {
    crate::admin::require_human("write a .env file")?;
    if crate::registry::model::is_production(&resolved.environment) && !allow_production {
        return Err(Error::denied(format!(
            "{} is a production environment: a production .env file needs --allow-production",
            resolved.environment
        ))
        .with_hint("prefer `aegis run`, which leaves nothing on disk"));
    }
    let path = target(out)?;
    let p = path.display().to_string();
    refuse_tracked(&path)?;
    match get(reg, &p)? {
        // A path AEGIS wrote: replace it only if it still holds exactly what AEGIS wrote.
        Some((_, recorded)) => match on_disk(fp, &recorded, &path) {
            OnDisk::Absent | OnDisk::Same => {}
            OnDisk::Edited => {
                return Err(Error::conflict(format!(
                    "{p} changed since AEGIS wrote it; it is not replaced"
                ))
                .with_hint("move it away, or remove it with `aegis env clean --force --path`"));
            }
            OnDisk::Refused(why) => return Err(Error::denied(format!("{p}: {why}"))),
        },
        None => match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(Error::denied(format!("{p} is a symbolic link")));
            }
            Ok(_) => {
                return Err(Error::conflict(format!(
                    "{p} exists and AEGIS did not write it; choose another path"
                )));
            }
            Err(_) => {}
        },
    }
    let mut text = zeroize::Zeroizing::new(format!(
        "# Written by AEGIS for {} ({}). Do not commit. `aegis env clean` removes it.\n",
        resolved.project, resolved.environment
    ));
    let mut fps = BTreeMap::new();
    for (k, r, v) in &values {
        text.push_str(&line(k, v)?);
        fps.insert(
            k.clone(),
            Recorded {
                fp: fp.fingerprint(v.expose()),
                reference: r.clone(),
            },
        );
    }
    // Write beside the target, then rename: a reader never sees half a file.
    let tmp = path.with_file_name(format!(
        ".{}.aegis-tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| crate::error::io_ctx(e, "cannot create", &tmp))?;
        f.write_all(text.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| crate::error::io_ctx(e, "cannot write", &tmp))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| crate::error::io_ctx(e, "cannot write", &path))?;
    let now = crate::paths::now_rfc3339();
    reg.conn.execute(
        "INSERT INTO generated_files(path, project, environment, keys, created_at, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(path) DO UPDATE SET project=?2, environment=?3, keys=?4, created_at=?5, created_by=?6",
        params![
            p,
            resolved.project,
            resolved.environment,
            serde_json::to_string(&fps)?,
            now,
            by
        ],
    )?;
    let _ = crate::audit::record(
        reg,
        &crate::audit::Actor::human(),
        "env.export",
        None,
        "ok",
        serde_json::json!({"path": p, "project": resolved.project, "environment": resolved.environment,
            "keys": fps.keys().collect::<Vec<_>>(), "left_out": left_out}),
    );
    Ok(ExportReport {
        file: get(reg, &p)?
            .map(|(g, _)| g)
            .ok_or_else(|| Error::internal("not recorded"))?,
        left_out,
    })
}

/// Compare every generated file with what it held and with its sources now. `source`
/// gives the current value of a ref.
pub fn status(
    reg: &Registry,
    fp: &Fingerprinter,
    source: &mut crate::destinations::Source<'_>,
) -> Result<Vec<FileStatus>> {
    let mut out = vec![];
    for g in list(reg)? {
        let (_, recorded) = get(reg, &g.path)?.ok_or_else(|| Error::internal("vanished"))?;
        let st = |state: &str, changed: Vec<String>, detail: Option<String>| FileStatus {
            file: g.clone(),
            state: state.into(),
            changed,
            detail,
        };
        match on_disk(fp, &recorded, Path::new(&g.path)) {
            OnDisk::Same => {}
            OnDisk::Absent => {
                out.push(st("missing", vec![], Some("the file is gone".into())));
                continue;
            }
            OnDisk::Edited => {
                out.push(st(
                    "edited",
                    vec![],
                    Some("changed since AEGIS wrote it".into()),
                ));
                continue;
            }
            OnDisk::Refused(why) => {
                out.push(st("error", vec![], Some(why.into())));
                continue;
            }
        }
        let mut changed = vec![];
        let mut failure = None;
        for (k, r) in &recorded {
            let Some(reference) = &r.reference else {
                continue;
            };
            match source(reference) {
                Ok((v, _)) if fp.fingerprint(v.expose()) == r.fp => {}
                Ok(_) => changed.push(k.clone()),
                Err(e) => {
                    failure = Some(format!("{k}: {}", e.message));
                    break;
                }
            }
        }
        out.push(match (failure, changed.is_empty()) {
            (Some(m), _) => st("error", vec![], Some(m)),
            (None, true) => st("current", vec![], None),
            (None, false) => st(
                "drift",
                changed,
                Some("a source changed; export again".into()),
            ),
        });
    }
    Ok(out)
}

/// What `clean` did with one generated file.
#[derive(Debug, Clone, Serialize)]
pub struct Cleaned {
    pub path: String,
    /// `removed` (overwritten with zeros, unlinked, forgotten), `forgotten` (already gone),
    /// or `skipped` (left in place and still registered).
    pub result: String,
    pub detail: Option<String>,
}

/// Remove generated files (all, or one path): overwritten with zeros, then unlinked, and
/// forgotten. A file that no longer holds what AEGIS wrote (edited by hand, or replaced) is
/// left alone unless `force`; symbolic links, hard-linked files and non-files never are
/// touched.
pub fn clean(
    reg: &Registry,
    fp: &Fingerprinter,
    path: Option<&Path>,
    force: bool,
) -> Result<Vec<Cleaned>> {
    crate::admin::require_human("remove generated .env files")?;
    let paths: Vec<String> = match path {
        Some(p) => {
            let t = target(p)?.display().to_string();
            if get(reg, &t)?.is_none() {
                return Err(Error::not_found(format!("AEGIS did not write {t}")));
            }
            vec![t]
        }
        None => list(reg)?.into_iter().map(|g| g.path).collect(),
    };
    let mut out = vec![];
    for p in paths {
        let path = Path::new(&p);
        let (_, recorded) = get(reg, &p)?.ok_or_else(|| Error::internal("vanished"))?;
        let done = |result: &str, detail: Option<&str>| Cleaned {
            path: p.clone(),
            result: result.into(),
            detail: detail.map(str::to_string),
        };
        let item = match on_disk(fp, &recorded, path) {
            OnDisk::Refused(why) => done("skipped", Some(why)),
            OnDisk::Edited if !force => done(
                "skipped",
                Some("changed since AEGIS wrote it; --force removes it anyway"),
            ),
            OnDisk::Absent => {
                forget(reg, &p)?;
                done("forgotten", Some("the file was already gone"))
            }
            OnDisk::Same | OnDisk::Edited => {
                wipe(path)?;
                forget(reg, &p)?;
                done("removed", None)
            }
        };
        out.push(item);
    }
    Ok(out)
}

/// Overwrite a regular, singly linked file with zeros in place, then unlink it.
fn wipe(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| crate::error::io_ctx(e, "cannot open", path))?;
    let m = f
        .metadata()
        .map_err(|e| crate::error::io_ctx(e, "cannot read", path))?;
    if !m.is_file() || m.nlink() > 1 {
        return Err(Error::denied(format!(
            "{} is not a singly linked regular file",
            path.display()
        )));
    }
    let zeros = [0u8; 8192];
    let mut left = m.len();
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        f.write_all(&zeros[..n])
            .map_err(|e| crate::error::io_ctx(e, "cannot overwrite", path))?;
        left -= n as u64;
    }
    let _ = f.sync_all();
    std::fs::remove_file(path).map_err(|e| crate::error::io_ctx(e, "cannot remove", path))
}

fn forget(reg: &Registry, p: &str) -> Result<()> {
    reg.conn
        .execute("DELETE FROM generated_files WHERE path=?1", [p])?;
    let _ = crate::audit::record(
        reg,
        &crate::audit::Actor::human(),
        "env.clean",
        None,
        "ok",
        serde_json::json!({"path": p}),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_round_trip() {
        for v in [
            "plain",
            "with \"quotes\" and \\ and $HOME and `x`",
            "multi\nline\r\nvalue",
            "",
        ] {
            let l = line("K", &SecretValue::from_str_value(v)).unwrap();
            let back = parse(&l);
            assert_eq!(back["K"].as_str(), v, "{l:?}");
        }
        assert!(line("K", &SecretValue::new(vec![0xff, 0xfe])).is_err());
    }

    proptest::proptest! {
        /// Any text value survives `line` then `parse` unchanged, and stays on one line.
        #[test]
        fn any_text_round_trips(v in "\\PC*|[\\\\\"$`\n\r= #'a-z]{0,64}") {
            let l = line("KEY_1", &SecretValue::from_str_value(&v)).unwrap();
            proptest::prop_assert_eq!(l.matches('\n').count(), 1);
            let back = parse(&l);
            proptest::prop_assert_eq!(back["KEY_1"].as_str(), v.as_str());
        }

        /// `parse` never panics on arbitrary file contents.
        #[test]
        fn parse_never_panics(text in "\\PC*|[A-Z_=\"\\\\\n]{0,80}") {
            let _ = parse(&text);
        }
    }
}
