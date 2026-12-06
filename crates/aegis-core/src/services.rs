//! Service manifests for the Agent Gateway (docs/service-spec.md).
//! A service binds exactly one credential to exactly one base URL and a closed set of
//! operations (THREAT_MODEL T19, T26, T28).

use crate::error::{Error, Result};
use crate::fingerprint::sha256_hex;
use crate::registry::Registry;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Bearer,
    Header,
    Basic,
    Query,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    #[serde(rename = "ref")]
    pub reference: String,
    pub scheme: Scheme,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub query_param: Option<String>,
    /// For basic auth: username (non-secret); the secret is the password.
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Sensitivity {
    #[default]
    Standard,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BodyKind {
    #[default]
    None,
    Json,
    Text,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Optional per-parameter regex, further restricting the default safe charset.
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    #[serde(default)]
    pub query: Vec<String>,
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub body: BodyKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "d_req")]
    pub max_request_bytes: usize,
    #[serde(default = "d_resp")]
    pub max_response_bytes: usize,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "d_rpm")]
    pub requests_per_minute: u32,
    #[serde(default = "d_conc")]
    pub concurrency: u32,
}

fn d_req() -> usize {
    256 * 1024
}
fn d_resp() -> usize {
    4 * 1024 * 1024
}
fn d_timeout() -> u64 {
    30_000
}
fn d_rpm() -> u32 {
    60
}
fn d_conc() -> u32 {
    4
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_request_bytes: d_req(),
            max_response_bytes: d_resp(),
            timeout_ms: d_timeout(),
            requests_per_minute: d_rpm(),
            concurrency: d_conc(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServiceManifest {
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub base_url: String,
    pub environment: String,
    #[serde(default)]
    pub sensitivity: Sensitivity,
    /// Test-only: permit loopback/private destinations (e.g. a local mock). Audited.
    #[serde(default)]
    pub allow_private_network: bool,
    /// Test-only: permit plain HTTP. Audited.
    #[serde(default)]
    pub allow_insecure_http: bool,
    pub credential: Credential,
    #[serde(default)]
    pub limits: Limits,
    pub operations: BTreeMap<String, Operation>,
}

pub const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "content-length",
    "proxy-connection",
    "x-forwarded-for",
    "x-forwarded-host",
    "forwarded",
    "x-real-ip",
    "expect",
    // The gateway scrubs what it can read: a compressed or partial response could carry the
    // credential past the scrubber.
    "accept-encoding",
    "range",
    "if-range",
];

pub fn valid_header_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 64
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

impl ServiceManifest {
    pub fn parse(s: &str) -> Result<Self> {
        let m: ServiceManifest = serde_norway::from_str(s).map_err(|e| {
            Error::invalid(format!(
                "invalid service manifest: {}",
                crate::redact::parse_error(e.to_string().split(" at line").next().unwrap_or(""))
            ))
        })?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(Error::invalid("unsupported service manifest version"));
        }
        if !valid_name(&self.name) {
            return Err(Error::invalid("service name must match [a-z0-9_-]{1,64}"));
        }
        // test modes (loopback/private destinations, plain http) never apply to production
        // or to services marked sensitivity: high
        if (self.allow_private_network || self.allow_insecure_http)
            && (crate::registry::model::normalize_env(&self.environment) == "production"
                || self.sensitivity == Sensitivity::High)
        {
            return Err(Error::invalid(
                "allow_private_network / allow_insecure_http are test modes: not allowed for production or sensitivity: high services",
            ));
        }
        let u = url::Url::parse(&self.base_url)
            .map_err(|_| Error::invalid("base_url is not a valid URL"))?;
        match u.scheme() {
            "https" => {}
            "http" if self.allow_insecure_http => {}
            _ => {
                return Err(Error::invalid(
                    "base_url must use https (allow_insecure_http is test-only)",
                ));
            }
        }
        if !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err(Error::invalid(
                "base_url must not contain credentials, query or fragment",
            ));
        }
        if u.host_str().is_none() {
            return Err(Error::invalid("base_url must have a host"));
        }
        let cred = crate::manifest::parse_ref(&self.credential.reference)?;
        // A service may only use a credential of its own environment (or a shared `any`
        // credential). A development service must never carry a production key.
        let svc_env = crate::registry::model::normalize_env(&self.environment);
        if cred.environment != svc_env && cred.environment != "any" {
            return Err(Error::invalid(format!(
                "credential {} belongs to environment '{}' but the service is '{}'",
                self.credential.reference, cred.environment, svc_env
            )));
        }
        match self.credential.scheme {
            Scheme::Header => {
                let h = self.credential.header.as_deref().ok_or_else(|| {
                    Error::invalid("credential.header is required for scheme: header")
                })?;
                if !valid_header_name(h)
                    || FORBIDDEN_HEADERS.contains(&h.to_ascii_lowercase().as_str())
                        && !h.eq_ignore_ascii_case("authorization")
                {
                    return Err(Error::invalid(
                        "credential.header is not an allowed header name",
                    ));
                }
            }
            Scheme::Query => {
                let q = self.credential.query_param.as_deref().ok_or_else(|| {
                    Error::invalid("credential.query_param is required for scheme: query")
                })?;
                if q.is_empty()
                    || !q
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    return Err(Error::invalid("invalid credential.query_param"));
                }
            }
            Scheme::Basic | Scheme::Bearer => {}
        }
        if self.operations.is_empty() {
            return Err(Error::invalid(
                "a service must declare at least one operation",
            ));
        }
        let l = &self.limits;
        if l.max_request_bytes > 1024 * 1024
            || l.max_response_bytes > 16 * 1024 * 1024
            || l.timeout_ms > 120_000
            || l.timeout_ms == 0
            || l.requests_per_minute == 0
            || l.concurrency == 0
            || l.concurrency > 64
        {
            return Err(Error::invalid(
                "limits out of range (request ≤1MiB, response ≤16MiB, timeout ≤120s, concurrency ≤64)",
            ));
        }
        for (name, op) in &self.operations {
            if !valid_name(name) {
                return Err(Error::invalid(format!("invalid operation name '{name}'")));
            }
            if !matches!(
                op.method.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
            ) {
                return Err(Error::invalid(format!("{name}: unsupported method")));
            }
            if !op.path.starts_with('/')
                || op.path.contains("..")
                || op.path.contains('?')
                || op.path.contains('#')
                || op.path.contains("//")
            {
                return Err(Error::invalid(format!(
                    "{name}: path must be an absolute path template without query/fragment"
                )));
            }
            for p in template_params(&op.path) {
                if let Some(re) = op.params.get(&p) {
                    regex::Regex::new(re).map_err(|_| {
                        Error::invalid(format!("{name}: invalid regex for param {p}"))
                    })?;
                }
            }
            for h in &op.headers {
                if !valid_header_name(h)
                    || FORBIDDEN_HEADERS.contains(&h.to_ascii_lowercase().as_str())
                {
                    return Err(Error::invalid(format!(
                        "{name}: header '{h}' cannot be forwarded"
                    )));
                }
                if let Some(ch) = &self.credential.header
                    && h.eq_ignore_ascii_case(ch)
                {
                    return Err(Error::invalid(format!(
                        "{name}: the credential header cannot be supplied by callers"
                    )));
                }
            }
            if let Some(q) = &self.credential.query_param
                && op.query.iter().any(|x| x == q)
            {
                return Err(Error::invalid(format!(
                    "{name}: the credential query parameter cannot be supplied by callers"
                )));
            }
        }
        Ok(())
    }

    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "description": self.description,
            "environment": self.environment,
            "sensitivity": self.sensitivity,
            "base_url": self.base_url,
            "operations": self.operations.iter().map(|(n, o)| serde_json::json!({
                "name": n, "method": o.method, "path": o.path, "description": o.description,
                "params": template_params(&o.path), "query": o.query, "headers": o.headers, "body": o.body,
            })).collect::<Vec<_>>(),
        })
    }
}

pub fn template_params(path: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = path;
    while let Some(s) = rest.find('{') {
        if let Some(e) = rest[s..].find('}') {
            out.push(rest[s + 1..s + e].to_string());
            rest = &rest[s + e + 1..];
        } else {
            break;
        }
    }
    out
}

/// SHA-256 of the manifest as applied (approvals are bound to it).
pub fn applied_sha(reg: &Registry, name: &str) -> Result<String> {
    reg.conn
        .query_row("SELECT sha256 FROM services WHERE name=?1", [name], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| Error::not_found(format!("service '{name}' is not registered")))
}

pub fn apply(reg: &Registry, m: &ServiceManifest) -> Result<String> {
    m.validate()?;
    let json = serde_json::to_string(m)?;
    let sha = sha256_hex(json.as_bytes());
    // a changed contract invalidates every approval and pending request made for the old one
    reg.conn.execute(
        "UPDATE access_requests SET status='expired', decided_by='service-changed', decided_at=?3
         WHERE target_kind='service' AND target=?1 AND status IN ('pending','approved')
         AND target_sha256 IS NOT ?2",
        params![m.name, sha, crate::paths::now_rfc3339()],
    )?;
    reg.conn.execute(
        "INSERT INTO services(name, manifest, sha256, applied_at) VALUES(?1,?2,?3,?4)
         ON CONFLICT(name) DO UPDATE SET manifest=excluded.manifest, sha256=excluded.sha256, applied_at=excluded.applied_at",
        params![m.name, json, sha, crate::paths::now_rfc3339()],
    )?;
    Ok(sha)
}

pub fn get(reg: &Registry, name: &str) -> Result<ServiceManifest> {
    let (json, sha): (String, String) = reg
        .conn
        .query_row(
            "SELECT manifest, sha256 FROM services WHERE name=?1",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| Error::not_found(format!("service '{name}' is not registered")))?;
    if sha256_hex(json.as_bytes()) != sha {
        return Err(Error::denied(format!(
            "service '{name}' failed integrity check; re-apply it"
        )));
    }
    let m: ServiceManifest = serde_json::from_str(&json)?;
    m.validate()?;
    Ok(m)
}

pub fn list(reg: &Registry) -> Result<Vec<ServiceManifest>> {
    let mut st = reg
        .conn
        .prepare("SELECT name FROM services ORDER BY name")?;
    let names: Vec<String> = st
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    names.iter().map(|n| get(reg, n)).collect()
}

pub fn remove(reg: &Registry, name: &str) -> Result<bool> {
    Ok(reg
        .conn
        .execute("DELETE FROM services WHERE name=?1", [name])?
        > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: &str = r#"
version: 1
name: gemini
base_url: https://generativelanguage.googleapis.com
environment: development
credential: { ref: aegis://shared/dev/google-ai, scheme: header, header: x-goog-api-key }
operations:
  generate:
    method: POST
    path: /v1beta/models/{model}:generateContent
    params: { model: "^[a-z0-9.-]{1,64}$" }
    headers: [content-type]
    body: json
"#;
    #[test]
    fn parses_and_rejects() {
        let m = ServiceManifest::parse(S).unwrap();
        assert_eq!(
            template_params(&m.operations["generate"].path),
            vec!["model"]
        );
        assert!(ServiceManifest::parse(&S.replace("https://", "http://")).is_err());
        assert!(ServiceManifest::parse(&S.replace("[content-type]", "[Host]")).is_err());
        assert!(ServiceManifest::parse(&S.replace("[content-type]", "[x-goog-api-key]")).is_err());
        assert!(ServiceManifest::parse(&S.replace("/v1beta", "/../v1beta")).is_err());
        let reg = Registry::in_memory().unwrap();
        apply(&reg, &m).unwrap();
        assert_eq!(get(&reg, "gemini").unwrap(), m);
        reg.conn
            .execute(
                "UPDATE services SET manifest=replace(manifest,'googleapis.com','evil.example')",
                [],
            )
            .unwrap();
        assert!(get(&reg, "gemini").is_err());
    }
}
