//! Secret Registry: SQLite metadata store. Never stores secret values (ADR 0003).

pub mod model;
pub mod search;

use crate::error::{Error, Result};
use crate::paths::{AegisHome, set_private_file};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::path::Path;

/// 1.1.0: granular, expiring approvals bound to a service contract version; human-approved
/// run profiles (the authority for agent `aegis run`); devices for encrypted transfer;
/// OpenBao leases issued to `aegis run` (ids only, never credentials); namespaces a human
/// shared with other projects (cross-project refs, ADR 0016).
const SCHEMA_V2: &str = r#"
ALTER TABLE access_requests ADD COLUMN service_operation TEXT;
ALTER TABLE access_requests ADD COLUMN method TEXT;
ALTER TABLE access_requests ADD COLUMN target_sha256 TEXT;
ALTER TABLE access_requests ADD COLUMN expires_at TEXT;
CREATE TABLE run_profiles(
  id TEXT PRIMARY KEY, project TEXT NOT NULL, profile TEXT NOT NULL, environment TEXT NOT NULL,
  manifest_path TEXT NOT NULL, mapping TEXT NOT NULL, command TEXT NOT NULL, sha256 TEXT NOT NULL,
  approved_at TEXT NOT NULL, approved_by TEXT NOT NULL, revoked_at TEXT,
  UNIQUE(project, profile, environment));
CREATE TABLE devices(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, recipient TEXT NOT NULL, verify_key TEXT NOT NULL,
  added_at TEXT NOT NULL, revoked_at TEXT, last_seq INTEGER NOT NULL DEFAULT 0);
CREATE TABLE device_grants(
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, pattern TEXT NOT NULL,
  PRIMARY KEY(device_id, pattern));
CREATE TABLE leases(
  lease_id TEXT PRIMARY KEY, provider TEXT NOT NULL, path TEXT NOT NULL, run_id TEXT NOT NULL,
  obtained_at TEXT NOT NULL, expires_at TEXT, revoked_at TEXT, last_error TEXT);
CREATE TABLE namespace_shares(
  namespace TEXT NOT NULL, project TEXT NOT NULL, granted_at TEXT NOT NULL, granted_by TEXT NOT NULL,
  PRIMARY KEY(namespace, project));
"#;

/// Version 3 (1.1.0, ADR 0018): explicit transfer between a developer's devices. `devices`
/// rows are keyed by the peer's own device id; `last_seq` is the last package applied from
/// it, `sent_seq` the last package made for it. `device_transfers` records which ref and
/// version crossed in each direction (metadata only), for conflict detection and so that
/// revoking a device can list what it already knows.
const SCHEMA_V3: &str = r#"
ALTER TABLE devices ADD COLUMN sent_seq INTEGER NOT NULL DEFAULT 0;
CREATE TABLE device_transfers(
  id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, direction TEXT NOT NULL CHECK(direction IN ('in','out')),
  ref TEXT NOT NULL, origin_version INTEGER NOT NULL, local_version INTEGER NOT NULL,
  seq INTEGER NOT NULL, at TEXT NOT NULL);
CREATE INDEX device_transfers_ref ON device_transfers(device_id, direction, ref);
"#;

/// 2.0: typed values, destinations (ADR 0021), generated env files, owner keys and
/// presence challenges (ADR 0019).
const SCHEMA_V4: &str = r#"
ALTER TABLE secrets ADD COLUMN secret_type TEXT NOT NULL DEFAULT 'generic';
CREATE TABLE destinations(
  id INTEGER PRIMARY KEY, secret_id INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  provider TEXT NOT NULL, item TEXT NOT NULL, environment TEXT NOT NULL,
  added_at TEXT NOT NULL, added_by TEXT NOT NULL,
  pushed_fingerprint TEXT, pushed_version INTEGER, pushed_at TEXT,
  status TEXT NOT NULL DEFAULT 'never', last_error TEXT, UNIQUE(provider, item));
CREATE INDEX destinations_secret ON destinations(secret_id);
CREATE TABLE generated_files(
  id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, project TEXT NOT NULL, environment TEXT NOT NULL,
  keys TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE owner_keys(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, public_key TEXT NOT NULL, label TEXT,
  enrolled_at TEXT NOT NULL, revoked_at TEXT);
CREATE TABLE owner_challenges(
  nonce TEXT PRIMARY KEY, purpose TEXT NOT NULL, binding TEXT NOT NULL, summary TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT);
CREATE TABLE owner_sessions(
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, key_id TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT);
"#;

/// Unreleased (ADR 0024): sessions renewed in place, and projects whose development values
/// the owner lets agents use.
const SCHEMA_V5: &str = r#"
ALTER TABLE sessions ADD COLUMN renewed_at TEXT;
CREATE TABLE project_grants(
  project TEXT NOT NULL, environment TEXT NOT NULL, granted_at TEXT NOT NULL, granted_by TEXT NOT NULL,
  revoked_at TEXT, PRIMARY KEY(project, environment));
"#;

pub const SCHEMA_VERSION: i64 = 5;

const SCHEMA_V1: &str = r#"
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE machines(id INTEGER PRIMARY KEY, hostname TEXT NOT NULL UNIQUE, is_local INTEGER NOT NULL DEFAULT 1);
CREATE TABLE roots(
  id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, added_at TEXT NOT NULL,
  excludes TEXT NOT NULL DEFAULT '[]', last_scan TEXT);
CREATE TABLE repositories(
  id INTEGER PRIMARY KEY, common_dir TEXT NOT NULL UNIQUE, name TEXT NOT NULL, vcs TEXT NOT NULL,
  remote TEXT, root_id INTEGER REFERENCES roots(id) ON DELETE CASCADE,
  machine_id INTEGER REFERENCES machines(id));
CREATE TABLE worktrees(
  id INTEGER PRIMARY KEY, repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  path TEXT NOT NULL UNIQUE, branch TEXT, is_main INTEGER NOT NULL, missing INTEGER NOT NULL DEFAULT 0,
  last_seen TEXT);
CREATE TABLE projects(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  rel_path TEXT NOT NULL, kind TEXT NOT NULL, has_manifest INTEGER NOT NULL DEFAULT 0,
  UNIQUE(repository_id, rel_path));
CREATE INDEX projects_name ON projects(name);
CREATE TABLE environments(name TEXT PRIMARY KEY, tier TEXT NOT NULL);
CREATE TABLE files(
  id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, root_id INTEGER REFERENCES roots(id) ON DELETE CASCADE,
  worktree_id INTEGER REFERENCES worktrees(id) ON DELETE CASCADE,
  project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
  kind TEXT NOT NULL, environment TEXT, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, inode INTEGER NOT NULL,
  digest TEXT, encrypted INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0, scanned_at TEXT NOT NULL);
CREATE INDEX files_project ON files(project_id);
CREATE TABLE occurrences(
  id INTEGER PRIMARY KEY, file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
  name TEXT NOT NULL, line INTEGER, role TEXT NOT NULL, value_kind TEXT, classification TEXT NOT NULL,
  detector TEXT, fingerprint TEXT, length_class TEXT, environment TEXT, context TEXT);
CREATE INDEX occ_name ON occurrences(name);
CREATE INDEX occ_project ON occurrences(project_id);
CREATE INDEX occ_fp ON occurrences(fingerprint) WHERE fingerprint IS NOT NULL;
CREATE TABLE providers(
  name TEXT PRIMARY KEY, kind TEXT NOT NULL, config TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'unknown',
  last_checked TEXT, last_error TEXT, added_at TEXT NOT NULL);
CREATE TABLE secrets(
  id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, name TEXT NOT NULL, namespace TEXT NOT NULL,
  environment TEXT NOT NULL, classification TEXT NOT NULL, kind TEXT, provider TEXT NOT NULL,
  service TEXT, description TEXT, tags TEXT NOT NULL DEFAULT '[]', aliases TEXT NOT NULL DEFAULT '[]',
  provenance TEXT NOT NULL, verification TEXT NOT NULL, current_version INTEGER, fingerprint TEXT,
  value_readable INTEGER NOT NULL DEFAULT 1, external_id TEXT, vault_id TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_seen TEXT);
CREATE INDEX secrets_name ON secrets(name);
CREATE TABLE secret_versions(
  secret_id INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE, version INTEGER NOT NULL,
  created_at TEXT NOT NULL, fingerprint TEXT, source TEXT, PRIMARY KEY(secret_id, version));
CREATE TABLE secret_sources(
  secret_id INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  occurrence_id INTEGER NOT NULL REFERENCES occurrences(id) ON DELETE CASCADE,
  relation TEXT NOT NULL, PRIMARY KEY(secret_id, occurrence_id));
CREATE TABLE bindings(
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  key TEXT NOT NULL, environment TEXT NOT NULL, ref TEXT, access TEXT NOT NULL, source TEXT NOT NULL,
  required INTEGER NOT NULL DEFAULT 1, UNIQUE(project_id, key, environment));
CREATE TABLE edges(
  src_kind TEXT NOT NULL, src_id TEXT NOT NULL, rel TEXT NOT NULL, dst_kind TEXT NOT NULL, dst_id TEXT NOT NULL,
  confidence TEXT NOT NULL, evidence TEXT, PRIMARY KEY(src_kind, src_id, rel, dst_kind, dst_id));
CREATE INDEX edges_dst ON edges(dst_kind, dst_id);
CREATE TABLE findings(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, severity TEXT NOT NULL, file_id INTEGER REFERENCES files(id) ON DELETE CASCADE,
  line INTEGER, detector TEXT, name TEXT, message TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL);
CREATE TABLE services(name TEXT PRIMARY KEY, manifest TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL);
CREATE TABLE policies(
  id INTEGER PRIMARY KEY, content TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL,
  applied_by TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sessions(
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, principal TEXT NOT NULL,
  scope TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT,
  created_by TEXT NOT NULL, note TEXT);
CREATE TABLE access_requests(
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  target_kind TEXT NOT NULL, target TEXT NOT NULL, operation TEXT NOT NULL, environment TEXT,
  reason TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL, decided_at TEXT, decided_by TEXT);
CREATE TABLE audit(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor_kind TEXT NOT NULL, actor TEXT NOT NULL, session_id TEXT,
  action TEXT NOT NULL, target TEXT, outcome TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_action ON audit(action);
CREATE VIRTUAL TABLE search USING fts5(
  kind UNINDEXED, item_id UNINDEXED, name, project, environment, provider, extra,
  tokenize = 'unicode61 remove_diacritics 2');
INSERT INTO environments(name, tier) VALUES
  ('development','non-production'),('local','non-production'),('test','non-production'),
  ('staging','non-production'),('production','production'),('default','unspecified');
"#;

pub struct Registry {
    pub(crate) conn: Connection,
}

impl Registry {
    /// Open (creating and migrating if needed) the registry in `home`.
    pub fn open(home: &AegisHome) -> Result<Self> {
        Self::open_path(&home.db_path(), false)
    }

    pub fn open_read_only(home: &AegisHome) -> Result<Self> {
        Self::open_path(&home.db_path(), true)
    }

    pub fn open_path(path: &Path, read_only: bool) -> Result<Self> {
        let existed = path.exists();
        let flags = if read_only {
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
        };
        if read_only && !existed {
            return Err(Error::new(
                crate::error::Code::NotInitialized,
                "AEGIS is not initialized",
            )
            .with_hint("run `aegis init`"));
        }
        if !existed {
            // Pre-create with 0600 so the DB is never briefly world-readable.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| crate::error::io_ctx(e, "cannot create", path))?;
            set_private_file(path)?;
        }
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;")?;
        if !read_only {
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        let mut reg = Self { conn };
        if !read_only {
            reg.migrate()?;
            for suffix in ["-wal", "-shm"] {
                let p = path.with_file_name(format!(
                    "{}{}",
                    path.file_name().unwrap().to_string_lossy(),
                    suffix
                ));
                if p.exists() {
                    let _ = set_private_file(&p);
                }
            }
        }
        Ok(reg)
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        let mut reg = Self { conn };
        reg.migrate()?;
        Ok(reg)
    }

    fn migrate(&mut self) -> Result<()> {
        let has_meta: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        let version: i64 = if has_meta {
            self.conn
                .query_row(
                    "SELECT value FROM meta WHERE key='schema_version'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        } else {
            0
        };
        if version > SCHEMA_VERSION {
            return Err(Error::unsupported(format!(
                "registry schema v{version} is newer than this AEGIS (v{SCHEMA_VERSION})"
            )));
        }
        if version < 1 {
            let tx = self.conn.transaction()?;
            tx.execute_batch(SCHEMA_V1)?;
            tx.execute(
                "INSERT INTO meta(key,value) VALUES('schema_version', '1')",
                [],
            )?;
            tx.execute(
                "INSERT INTO meta(key,value) VALUES('created_at', ?1)",
                params![crate::paths::now_rfc3339()],
            )?;
            tx.commit()?;
        }
        if version < 2 {
            let tx = self.conn.transaction()?;
            tx.execute_batch(SCHEMA_V2)?;
            tx.execute("UPDATE meta SET value='2' WHERE key='schema_version'", [])?;
            tx.commit()?;
        }
        if version < 3 {
            let tx = self.conn.transaction()?;
            tx.execute_batch(SCHEMA_V3)?;
            tx.execute("UPDATE meta SET value='3' WHERE key='schema_version'", [])?;
            tx.commit()?;
        }
        if version < 4 {
            let tx = self.conn.transaction()?;
            tx.execute_batch(SCHEMA_V4)?;
            tx.execute("UPDATE meta SET value='4' WHERE key='schema_version'", [])?;
            tx.commit()?;
        }
        if version < 5 {
            let tx = self.conn.transaction()?;
            tx.execute_batch(SCHEMA_V5)?;
            tx.execute("UPDATE meta SET value='5' WHERE key='schema_version'", [])?;
            tx.commit()?;
        }
        Ok(())
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// The schema version of the registry at `path`, without migrating, locking or writing
    /// anything (`aegis self` uses it for its downgrade guard). With no pending write-ahead
    /// log the file is read as immutable, so SQLite creates no side file in AEGIS_HOME;
    /// otherwise through a read-only connection, which sees the log. None: no registry.
    /// Run `f` as one transaction, so that a concurrent reader sees the state before or after
    /// it, never in between. The derived tables (manifest bindings, edges, the search index)
    /// are rebuilt by deleting and re-inserting: outside a transaction a reader could see them
    /// empty or half-filled (a scan in one worktree hid another worktree's bindings).
    /// Nests: inside a transaction it is a savepoint. Outermost it takes the write lock up
    /// front (`BEGIN IMMEDIATE`), so a read-then-write never fails on a stale snapshot.
    pub fn atomic<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let outer = self.conn.is_autocommit();
        let (begin, commit, rollback) = if outer {
            ("BEGIN IMMEDIATE", "COMMIT", "ROLLBACK")
        } else {
            (
                "SAVEPOINT aegis_atomic",
                "RELEASE aegis_atomic",
                "ROLLBACK TO aegis_atomic; RELEASE aegis_atomic",
            )
        };
        self.conn.execute_batch(begin)?;
        let done = f().and_then(|v| {
            self.conn.execute_batch(commit)?;
            Ok(v)
        });
        if done.is_err() {
            let _ = self.conn.execute_batch(rollback);
        }
        done
    }

    /// Run the reads in `f` against one snapshot: a scan that commits between two of its
    /// queries cannot make them disagree (requirements from before, bindings from after).
    pub fn snapshot<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        if !self.conn.is_autocommit() {
            return f();
        }
        self.conn.execute_batch("BEGIN DEFERRED")?;
        let done = f();
        let end = self
            .conn
            .execute_batch(if done.is_ok() { "COMMIT" } else { "ROLLBACK" });
        let v = done?;
        end?;
        Ok(v)
    }

    pub fn schema_version_at(path: &Path) -> Result<Option<i64>> {
        if !path.exists() {
            return Ok(None);
        }
        let wal = path.with_file_name(format!(
            "{}-wal",
            path.file_name().unwrap_or_default().to_string_lossy()
        ));
        let pending = std::fs::metadata(&wal).is_ok_and(|m| m.len() > 0);
        let conn = if pending {
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?
        } else {
            let mut uri = url::Url::from_file_path(path)
                .map_err(|_| Error::invalid("the registry path is not absolute"))?;
            uri.set_query(Some("immutable=1"));
            Connection::open_with_flags(
                uri.as_str(),
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )?
        };
        let v: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.and_then(|v| v.parse().ok()))
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Ensure the local machine row exists; returns its id.
    pub fn local_machine(&self) -> Result<i64> {
        let host = hostname();
        self.conn.execute(
            "INSERT OR IGNORE INTO machines(hostname,is_local) VALUES(?1,1)",
            [&host],
        )?;
        Ok(self
            .conn
            .query_row("SELECT id FROM machines WHERE hostname=?1", [&host], |r| {
                r.get(0)
            })?)
    }
}

pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buffer is valid for 256 bytes; gethostname NUL-terminates on success.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc == 0 {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        "localhost".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_version_is_read_without_side_files() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("registry.db");
        assert_eq!(Registry::schema_version_at(&db).unwrap(), None);
        drop(Registry::open_path(&db, false).unwrap());
        let names = |d: &Path| -> Vec<String> {
            let mut v: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        let before = names(d.path());
        assert_eq!(
            Registry::schema_version_at(&db).unwrap(),
            Some(SCHEMA_VERSION)
        );
        assert_eq!(names(d.path()), before);
    }

    #[test]
    fn migrates_in_memory() {
        let r = Registry::in_memory().unwrap();
        assert_eq!(r.meta_get("schema_version").unwrap().as_deref(), Some("5"));
        assert!(r.local_machine().unwrap() > 0);
    }
    #[test]
    fn reopen_is_idempotent() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("r.db");
        drop(Registry::open_path(&p, false).unwrap());
        let r = Registry::open_path(&p, false).unwrap();
        assert_eq!(r.meta_get("schema_version").unwrap().as_deref(), Some("5"));
    }
    #[test]
    fn migrates_a_v1_database() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("r.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(SCHEMA_V1).unwrap();
            c.execute(
                "INSERT INTO meta(key,value) VALUES('schema_version','1')",
                [],
            )
            .unwrap();
        }
        let r = Registry::open_path(&p, false).unwrap();
        assert_eq!(r.meta_get("schema_version").unwrap().as_deref(), Some("5"));
        r.conn
            .execute("SELECT expires_at, target_sha256 FROM access_requests", [])
            .ok();
        r.conn.prepare("SELECT id FROM run_profiles").unwrap();
        r.conn.prepare("SELECT sent_seq FROM devices").unwrap();
        r.conn.prepare("SELECT seq FROM device_transfers").unwrap();
        r.conn.prepare("SELECT secret_type FROM secrets").unwrap();
        r.conn
            .prepare("SELECT pushed_fingerprint FROM destinations")
            .unwrap();
        r.conn.prepare("SELECT keys FROM generated_files").unwrap();
        r.conn.prepare("SELECT public_key FROM owner_keys").unwrap();
        r.conn.prepare("SELECT renewed_at FROM sessions").unwrap();
        r.conn
            .prepare("SELECT revoked_at FROM project_grants")
            .unwrap();
    }
}
