//! Error type. **Invariant:** no variant ever carries a secret value. Messages contain
//! identifiers (refs, names, paths) only. See THREAT_MODEL T10.

use std::fmt;

/// Stable error codes, also used as CLI exit-code families and MCP error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    InvalidInput,
    NotFound,
    Conflict,
    Denied,
    NotInitialized,
    Locked,
    Crypto,
    Io,
    Provider,
    Unsupported,
    Internal,
}

impl Code {
    /// Stable process exit codes (documented in docs/cli.md).
    pub fn exit_code(self) -> i32 {
        match self {
            Code::InvalidInput => 2,
            Code::NotFound => 3,
            Code::Conflict => 4,
            Code::Denied => 5,
            Code::NotInitialized => 6,
            Code::Locked => 7,
            Code::Crypto => 8,
            Code::Io => 9,
            Code::Provider => 10,
            Code::Unsupported => 11,
            Code::Internal => 70,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Error {
    pub code: Code,
    pub message: String,
    pub hint: Option<String>,
}

impl Error {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
        }
    }
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
    pub fn invalid(m: impl Into<String>) -> Self {
        Self::new(Code::InvalidInput, m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(Code::NotFound, m)
    }
    pub fn denied(m: impl Into<String>) -> Self {
        Self::new(Code::Denied, m)
    }
    pub fn conflict(m: impl Into<String>) -> Self {
        Self::new(Code::Conflict, m)
    }
    pub fn unsupported(m: impl Into<String>) -> Self {
        Self::new(Code::Unsupported, m)
    }
    pub fn internal(m: impl Into<String>) -> Self {
        Self::new(Code::Internal, m)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if let Some(h) = &self.hint {
            write!(f, " (hint: {h})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        // SQLite errors can echo bound parameters only in constraint messages that we never
        // build from values; still, keep the message generic.
        match e {
            rusqlite::Error::QueryReturnedNoRows => Error::not_found("record not found"),
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Error::conflict("registry constraint violation")
            }
            rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DatabaseBusy => {
                Error::new(Code::Locked, "registry is busy")
            }
            other => Error::new(
                Code::Internal,
                format!("registry error: {}", sqlite_kind(&other)),
            ),
        }
    }
}

fn sqlite_kind(e: &rusqlite::Error) -> String {
    match e {
        rusqlite::Error::SqliteFailure(f, _) => format!("{:?}", f.code),
        rusqlite::Error::InvalidColumnType(i, n, _) => format!("invalid column type {i} {n}"),
        _ => "sqlite failure".into(),
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::new(Code::Io, format!("I/O error: {}", e.kind()))
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::invalid(format!(
            "invalid JSON at line {} column {}",
            e.line(),
            e.column()
        ))
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Helper for building I/O errors with a path for context (paths are metadata, not secrets).
pub fn io_ctx(e: std::io::Error, what: &str, path: &std::path::Path) -> Error {
    Error::new(Code::Io, format!("{what} {}: {}", path.display(), e.kind()))
}
