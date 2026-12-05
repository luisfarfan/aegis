//! Optional Gitleaks integration (complement to AEGIS' own detectors).
//! Runs `gitleaks dir --redact=100` and keeps only rule id, file and line.

use crate::error::{Error, Result};
use crate::registry::Registry;
use rusqlite::{OptionalExtension, params};
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Hit {
    #[serde(rename = "RuleID")]
    pub rule_id: String,
    #[serde(rename = "File")]
    pub file: String,
    #[serde(rename = "StartLine", default)]
    pub start_line: i64,
}

pub fn available() -> bool {
    Command::new("gitleaks")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run(root: &Path) -> Result<Vec<Hit>> {
    if !available() {
        return Err(Error::unsupported("gitleaks binary not found on PATH"));
    }
    let out = Command::new("gitleaks")
        .args([
            "dir",
            "--no-banner",
            "--redact=100",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--log-level",
            "error",
            "--max-target-megabytes",
            "1",
        ])
        .arg(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| {
            Error::new(
                crate::error::Code::Io,
                format!("cannot run gitleaks: {}", e.kind()),
            )
        })?;
    if !out.status.success() {
        return Err(Error::new(
            crate::error::Code::Provider,
            "gitleaks exited with an error",
        ));
    }
    // Defensive: we parse only the fields we need; redacted secrets are discarded anyway.
    let hits: Vec<Hit> = serde_json::from_slice(&out.stdout).unwrap_or_default();
    Ok(hits)
}

/// Store hits as findings, skipping lines already flagged by AEGIS detectors.
pub fn store(reg: &Registry, hits: &[Hit]) -> Result<usize> {
    let now = crate::paths::now_rfc3339();
    let mut n = 0;
    for h in hits {
        let file_id: Option<i64> = reg
            .conn
            .query_row(
                "SELECT id FROM files WHERE path=?1 AND deleted=0",
                [&h.file],
                |r| r.get(0),
            )
            .optional()?;
        let Some(file_id) = file_id else { continue };
        let dup: Option<i64> = reg
            .conn
            .query_row(
                "SELECT id FROM findings WHERE file_id=?1 AND line=?2",
                params![file_id, h.start_line],
                |r| r.get(0),
            )
            .optional()?;
        if dup.is_some() {
            continue;
        }
        reg.conn.execute(
            "INSERT INTO findings(kind,severity,file_id,line,detector,message,status,created_at) VALUES('hardcoded_credential','high',?1,?2,?3,?4,'open',?5)",
            params![file_id, h.start_line, format!("gitleaks:{}", h.rule_id), format!("gitleaks rule {} matched", h.rule_id), now],
        )?;
        n += 1;
    }
    Ok(n)
}
