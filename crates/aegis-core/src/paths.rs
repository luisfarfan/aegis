//! `AEGIS_HOME` layout, restrictive permissions and atomic file writes.
//!
//! ```text
//! $AEGIS_HOME (0700)
//! ├── config.toml          local settings (no secrets)
//! ├── registry.db          SQLite metadata (0600)
//! ├── keys/                identity.txt (file backend), backend marker, retired/
//! ├── vault/               <secret-id>/<version>.age, _system/fingerprint.age
//! ├── run/                 gateway.sock
//! └── .lock                advisory lock for vault mutations
//! ```

use crate::error::{Code, Error, Result, io_ctx};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct AegisHome {
    root: PathBuf,
}

impl AegisHome {
    /// Resolve from `AEGIS_HOME`, else `$XDG_DATA_HOME/aegis`, else `~/.local/share/aegis`.
    pub fn resolve(explicit: Option<&Path>) -> Result<Self> {
        if let Some(p) = explicit {
            return Ok(Self {
                root: p.to_path_buf(),
            });
        }
        if let Some(p) = std::env::var_os("AEGIS_HOME") {
            return Ok(Self {
                root: PathBuf::from(p),
            });
        }
        if let Some(p) = std::env::var_os("XDG_DATA_HOME") {
            return Ok(Self {
                root: PathBuf::from(p).join("aegis"),
            });
        }
        let home = std::env::var_os("HOME")
            .ok_or_else(|| Error::invalid("HOME is not set; set AEGIS_HOME"))?;
        Ok(Self {
            root: PathBuf::from(home).join(".local/share/aegis"),
        })
    }

    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn db_path(&self) -> PathBuf {
        self.root.join("registry.db")
    }
    pub fn keys_dir(&self) -> PathBuf {
        self.root.join("keys")
    }
    pub fn vault_dir(&self) -> PathBuf {
        self.root.join("vault")
    }
    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }
    pub fn socket_path(&self) -> PathBuf {
        self.run_dir().join("gateway.sock")
    }
    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.toml")
    }
    pub fn lock_path(&self) -> PathBuf {
        self.root.join(".lock")
    }

    pub fn is_initialized(&self) -> bool {
        self.db_path().exists() && self.keys_dir().join("backend").exists()
    }

    /// Create the directory tree with 0700 permissions (idempotent).
    pub fn ensure_dirs(&self) -> Result<()> {
        for d in [
            self.root.clone(),
            self.keys_dir(),
            self.keys_dir().join("retired"),
            self.vault_dir(),
            self.vault_dir().join("_system"),
            self.run_dir(),
        ] {
            ensure_private_dir(&d)?;
        }
        Ok(())
    }

    /// Verify that the home and its sensitive files are not group/world accessible.
    pub fn permission_problems(&self) -> Vec<String> {
        let mut problems = vec![];
        let check = |p: &Path, problems: &mut Vec<String>| {
            if let Ok(m) = fs::symlink_metadata(p) {
                let mode = m.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    problems.push(format!(
                        "{} has mode {:o} (expected no group/other access)",
                        p.display(),
                        mode
                    ));
                }
            }
        };
        check(&self.root, &mut problems);
        check(&self.db_path(), &mut problems);
        check(&self.keys_dir(), &mut problems);
        check(&self.keys_dir().join("identity.txt"), &mut problems);
        check(&self.vault_dir(), &mut problems);
        problems
    }
}

pub fn ensure_private_dir(d: &Path) -> Result<()> {
    if !d.exists() {
        fs::create_dir_all(d).map_err(|e| io_ctx(e, "cannot create", d))?;
    }
    let meta = fs::symlink_metadata(d).map_err(|e| io_ctx(e, "cannot stat", d))?;
    if meta.file_type().is_symlink() {
        return Err(Error::new(
            Code::Io,
            format!("{} is a symlink; refusing to use it", d.display()),
        ));
    }
    fs::set_permissions(d, fs::Permissions::from_mode(0o700))
        .map_err(|e| io_ctx(e, "cannot chmod", d))?;
    Ok(())
}

/// Write `data` to `path` atomically: temp file in the same directory (0600, O_EXCL),
/// fsync, rename, fsync directory.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::invalid("path has no parent"))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".aegis-tmp-")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(dir)
        .map_err(|e| io_ctx(e, "cannot create temp file in", dir))?;
    tmp.write_all(data)
        .map_err(|e| io_ctx(e, "cannot write", tmp.path()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| io_ctx(e, "cannot fsync", tmp.path()))?;
    tmp.persist(path)
        .map_err(|e| io_ctx(e.error, "cannot rename into", path))?;
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Open a file for reading without following a final symlink.
pub fn open_nofollow(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// Is `path`, and every directory above it, owned by root and not writable by group or
/// others? Only root can then replace what it names (symlinks are resolved first). Used
/// before running a helper or binary found outside the running binary's own directory.
pub fn root_owned_chain(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(p) = path.canonicalize() else {
        return false;
    };
    p.ancestors()
        .all(|a| fs::metadata(a).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0))
}

pub fn set_private_file(path: &Path) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| io_ctx(e, "cannot chmod", path))
}

pub fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

pub fn now_rfc3339() -> String {
    fmt_ts(now())
}

pub fn fmt_ts(t: time::OffsetDateTime) -> String {
    t.replace_nanosecond(0)
        .unwrap_or(t)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

pub fn parse_ts(s: &str) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
}

/// Disable core dumps for the current process (THREAT_MODEL T9). Best effort.
pub fn set_no_core_dumps() {
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit with a valid pointer to a properly initialized struct.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &lim);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn home_permissions() {
        let t = tempfile::tempdir().unwrap();
        let h = AegisHome::at(t.path().join("h"));
        h.ensure_dirs().unwrap();
        write_atomic(&h.db_path(), b"x").unwrap();
        assert!(
            h.permission_problems().is_empty(),
            "{:?}",
            h.permission_problems()
        );
        let mode = fs::metadata(h.db_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
