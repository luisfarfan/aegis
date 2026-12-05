//! Git repository / worktree detection by reading `.git` metadata files directly.
//! Never runs `git` (no hooks, no config-driven command execution).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitInfo {
    pub worktree_root: PathBuf,
    pub common_dir: PathBuf,
    pub branch: Option<String>,
    pub is_main: bool,
    pub remote: Option<String>,
}

fn read_small(p: &Path) -> Option<String> {
    let f = crate::paths::open_nofollow(p).ok()?;
    let mut s = String::new();
    f.take(64 * 1024).read_to_string(&mut s).ok()?;
    Some(s)
}

/// Inspect `dir` (which contains a `.git` entry).
pub fn inspect(dir: &Path) -> Option<GitInfo> {
    let dot = dir.join(".git");
    let meta = fs::symlink_metadata(&dot).ok()?;
    let (gitdir, is_main) = if meta.is_dir() {
        (dot.clone(), true)
    } else if meta.is_file() {
        let content = read_small(&dot)?;
        let line = content
            .lines()
            .find_map(|l| l.strip_prefix("gitdir:"))?
            .trim();
        let p = PathBuf::from(line);
        let p = if p.is_absolute() { p } else { dir.join(p) };
        (p, false)
    } else {
        return None;
    };
    let common = if is_main {
        gitdir.clone()
    } else {
        match read_small(&gitdir.join("commondir")) {
            Some(c) => {
                let p = PathBuf::from(c.trim());
                if p.is_absolute() { p } else { gitdir.join(p) }
            }
            None => gitdir.clone(),
        }
    };
    let common = fs::canonicalize(&common).unwrap_or(common);
    let branch = read_small(&gitdir.join("HEAD")).and_then(|h| {
        h.trim()
            .strip_prefix("ref: refs/heads/")
            .map(str::to_string)
            .or_else(|| Some(format!("detached@{}", &h.trim()[..h.trim().len().min(8)])))
    });
    let remote = read_small(&common.join("config")).and_then(|c| parse_origin(&c));
    Some(GitInfo {
        worktree_root: dir.to_path_buf(),
        common_dir: common,
        branch,
        is_main,
        remote,
    })
}

fn parse_origin(config: &str) -> Option<String> {
    let mut in_origin = false;
    for l in config.lines() {
        let t = l.trim();
        if t.starts_with('[') {
            in_origin = t == "[remote \"origin\"]";
            continue;
        }
        if in_origin
            && let Some(v) = t
                .strip_prefix("url")
                .map(str::trim_start)
                .and_then(|r| r.strip_prefix('='))
        {
            return Some(crate::redact::strip_url_credentials(v.trim()));
        }
    }
    None
}

/// Repository display name: last path segment of origin (without .git) or the main
/// worktree directory name.
pub fn repo_name(info: &GitInfo) -> String {
    if let Some(r) = &info.remote {
        let seg = r
            .trim_end_matches('/')
            .rsplit(['/', ':'])
            .next()
            .unwrap_or(r);
        let seg = seg.trim_end_matches(".git");
        if !seg.is_empty() {
            return seg.to_string();
        }
    }
    let main = if info
        .common_dir
        .file_name()
        .map(|n| n == ".git")
        .unwrap_or(false)
    {
        info.common_dir.parent().map(Path::to_path_buf)
    } else {
        Some(info.common_dir.clone())
    };
    main.and_then(|m| m.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "repository".into())
}

/// Find the git info for the nearest ancestor of `p` (inclusive) that has a `.git` entry.
pub fn enclosing(p: &Path) -> Option<GitInfo> {
    let mut cur = Some(p);
    while let Some(d) = cur {
        if d.join(".git").exists() {
            return inspect(d);
        }
        cur = d.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn main_and_linked_worktree() {
        let t = tempfile::tempdir().unwrap();
        let main = t.path().join("repo");
        fs::create_dir_all(main.join(".git/worktrees/feat")).unwrap();
        fs::write(main.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            main.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://tok:x@github.com/acme/proxima-api.git\n",
        )
        .unwrap();
        let wt = t.path().join("wt-feat");
        fs::create_dir_all(&wt).unwrap();
        fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", main.join(".git/worktrees/feat").display()),
        )
        .unwrap();
        fs::write(main.join(".git/worktrees/feat/commondir"), "../..\n").unwrap();
        fs::write(
            main.join(".git/worktrees/feat/HEAD"),
            "ref: refs/heads/feat/x\n",
        )
        .unwrap();
        let a = inspect(&main).unwrap();
        let b = inspect(&wt).unwrap();
        assert!(a.is_main && !b.is_main);
        assert_eq!(a.common_dir, b.common_dir);
        assert_eq!(b.branch.as_deref(), Some("feat/x"));
        assert_eq!(
            a.remote.as_deref(),
            Some("https://github.com/acme/proxima-api.git")
        );
        assert_eq!(repo_name(&a), "proxima-api");
    }
}
