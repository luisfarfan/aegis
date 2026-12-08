//! Configuration Resolver: `aegis.yaml` (schema v1, see docs/manifest-spec.md and
//! schemas/aegis.manifest.v1.schema.json).
//!
//! Precedence (deterministic, documented):
//! 1. the entry's `environments.<target>` block,
//! 2. the entry's top-level source (`value` / `ref` / `default`) — only if it is
//!    environment-compatible with the target (refs carry their environment),
//! 3. a key provided by exactly one import (local keys always win over imports).
//!
//! There is **no** fallback between environments (THREAT_MODEL T36) and no arbitrary
//! choice between several candidates (T37): ambiguity is an error.

use crate::discovery::classify;
use crate::error::{Error, Result};
use crate::registry::model::{Access, Classification, normalize_env};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const MANIFEST_FILE: &str = "aegis.yaml";
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueType {
    String,
    Url,
    Integer,
    Boolean,
    Port,
    Json,
}

impl ValueType {
    pub fn check(&self, v: &str) -> bool {
        match self {
            ValueType::String => true,
            ValueType::Url => url::Url::parse(v).is_ok(),
            ValueType::Integer => v.trim().parse::<i64>().is_ok(),
            ValueType::Boolean => matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "true" | "false" | "1" | "0" | "yes" | "no"
            ),
            ValueType::Port => v.trim().parse::<u16>().map(|p| p > 0).unwrap_or(false),
            ValueType::Json => serde_json::from_str::<serde_json::Value>(v).is_ok(),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            ValueType::String => "string",
            ValueType::Url => "url",
            ValueType::Integer => "integer",
            ValueType::Boolean => "boolean",
            ValueType::Port => "port",
            ValueType::Json => "json",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    #[serde(
        default,
        deserialize_with = "scalar_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub value: Option<String>,
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(flatten)]
    pub source: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(
        default,
        deserialize_with = "scalar_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub default: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub value_type: Option<ValueType>,
    /// `file`: `aegis run` writes the value to a private file for the run and sets the
    /// variable to its path (ADR 0020). Default: the value itself.
    #[serde(default, rename = "as", skip_serializing_if = "Option::is_none")]
    pub inject_as: Option<InjectAs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environments: Option<BTreeMap<String, Source>>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InjectAs {
    Env,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub path: String,
    #[serde(default)]
    pub keys: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default)]
    pub environment: Option<String>,
    /// Pinned argv for `aegis run --profile`. When set, `aegis run` refuses other commands.
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// Parent environment variables passed through (default: PATH, HOME, LANG, TERM, TMPDIR, USER, SHELL).
    #[serde(default)]
    pub inherit_env: Option<Vec<String>>,
    /// Restrict the injected keys (default: all runtime/value entries).
    #[serde(default)]
    pub keys: Option<Vec<String>>,
    /// Allow running this profile from an agent session (see docs/agent-integration.md).
    #[serde(default)]
    pub allow_agents: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u32,
    pub project: String,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub environments: Option<Vec<String>>,
    #[serde(default)]
    pub imports: Vec<Import>,
    #[serde(default)]
    pub exports: Vec<String>,
    #[serde(default)]
    pub configuration: BTreeMap<String, Entry>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

fn scalar_opt<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let v: Option<serde_json::Value> = Option::deserialize(d)?;
    Ok(match v {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        Some(serde_json::Value::Bool(b)) => Some(b.to_string()),
        Some(_) => return Err(serde::de::Error::custom("expected a scalar value")),
    })
}

// ---------------------------------------------------------------- references

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretRef {
    pub scheme: String,
    pub namespace: String,
    pub environment: String,
    pub path: String,
}

impl SecretRef {
    pub fn to_uri(&self) -> String {
        format!(
            "{}://{}/{}/{}",
            self.scheme, self.namespace, self.environment, self.path
        )
    }
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
        && !s.starts_with('.')
}

/// Parse `aegis://<namespace>/<env>/<path...>`.
pub fn parse_ref(s: &str) -> Result<SecretRef> {
    if s.len() > 256 {
        return Err(Error::invalid("reference too long"));
    }
    let rest = s.strip_prefix("aegis://").ok_or_else(|| {
        Error::invalid(format!(
            "unsupported reference scheme in '{s}' (expected aegis://)"
        ))
    })?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 3 || parts.iter().any(|p| !valid_segment(p)) {
        return Err(Error::invalid(format!(
            "invalid reference '{s}': expected aegis://<namespace>/<environment>/<path> with lowercase segments"
        )));
    }
    Ok(SecretRef {
        scheme: "aegis".into(),
        namespace: parts[0].into(),
        environment: normalize_env(parts[1]),
        path: parts[2..].join("/"),
    })
}

/// Normalized environment of a ref, accepting the short forms (`dev`, `prod`).
pub fn ref_environment(s: &str) -> Option<String> {
    parse_ref(s).ok().map(|r| r.environment)
}

pub fn normalize_ref(s: &str) -> Result<String> {
    let r = parse_ref(s)?;
    // keep the author's env spelling out of identity: canonical form uses normalized env
    Ok(r.to_uri())
}

fn env_compatible(source_env: &str, target_env: &str) -> bool {
    source_env == "any" || source_env == target_env
}

// ---------------------------------------------------------------- loading

/// Read a manifest. The file must be a regular file, not a symlink: manifests live in
/// working trees that agents and cloned repositories control, and a manifest swapped for
/// a link to another file (the vault identity, say) must not be read at all.
pub fn load(path: &Path) -> Result<Manifest> {
    use std::io::Read;
    let f = crate::paths::open_nofollow(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            Error::denied(format!(
                "{} is a symbolic link; manifests must be regular files",
                path.display()
            ))
        } else {
            crate::error::io_ctx(e, "cannot read manifest", path)
        }
    })?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(Error::invalid(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(Error::invalid(format!(
            "{} exceeds {} bytes",
            path.display(),
            MAX_MANIFEST_BYTES
        )));
    }
    let mut s = String::new();
    f.take(MAX_MANIFEST_BYTES + 1)
        .read_to_string(&mut s)
        .map_err(|e| crate::error::io_ctx(e, "cannot read manifest", path))?;
    parse(&s).map_err(|e| Error::invalid(format!("{}: {}", path.display(), e.message)))
}

pub fn parse(s: &str) -> Result<Manifest> {
    let m: Manifest = serde_norway::from_str(s).map_err(|e| {
        let loc = e
            .location()
            .map(|l| format!(" at line {}", l.line()))
            .unwrap_or_default();
        // serde_norway messages name fields/types, never values of other fields
        Error::invalid(format!(
            "invalid aegis.yaml{loc}: {}",
            sanitize_yaml_error(&e.to_string())
        ))
    })?;
    if m.version != 1 {
        return Err(Error::invalid(format!(
            "unsupported manifest version {} (supported: 1)",
            m.version
        )));
    }
    Ok(m)
}

fn sanitize_yaml_error(s: &str) -> String {
    crate::redact::parse_error(s.split(" at line").next().unwrap_or(s))
}

/// Locate the manifest for a directory: walks up to the enclosing worktree root.
pub fn find_manifest(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(d) = cur {
        let p = d.join(MANIFEST_FILE);
        if p.is_file() {
            return Some(p);
        }
        if d.join(".git").exists() {
            return None;
        }
        cur = d.parent();
    }
    None
}

// ---------------------------------------------------------------- validation

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Issue {
    pub severity: String,
    pub key: Option<String>,
    pub code: String,
    pub message: String,
}

fn issue(sev: &str, key: Option<&str>, code: &str, msg: String) -> Issue {
    Issue {
        severity: sev.into(),
        key: key.map(str::to_string),
        code: code.into(),
        message: msg,
    }
}

/// Static validation of one manifest (no imports, no registry).
pub fn validate_static(m: &Manifest) -> Vec<Issue> {
    let mut out = vec![];
    if !valid_project(&m.project) {
        out.push(issue(
            "error",
            None,
            "invalid_project",
            format!(
                "project name '{}' must match [a-z0-9][a-z0-9._-]*",
                m.project
            ),
        ));
    }
    let declared_envs: Option<BTreeSet<String>> = m
        .environments
        .as_ref()
        .map(|v| v.iter().map(|e| normalize_env(e)).collect());
    for (key, e) in &m.configuration {
        if !crate::discovery::dotenv::is_valid_key(key) || key.contains('.') || key.contains('-') {
            out.push(issue(
                "error",
                Some(key),
                "invalid_key",
                format!("'{key}' is not a valid environment variable name"),
            ));
        }
        check_source(&mut out, key, &e.source, e.value_type);
        if e.alias.is_some()
            && (e.source != Source::default() || e.environments.is_some() || e.default.is_some())
        {
            out.push(issue(
                "error",
                Some(key),
                "alias_with_source",
                format!("{key}: an alias cannot also define a source"),
            ));
        }
        if let Some(a) = &e.alias
            && !m.configuration.contains_key(a)
        {
            out.push(issue(
                "error",
                Some(key),
                "broken_alias",
                format!("{key}: alias target '{a}' is not declared"),
            ));
        }
        if let Some(d) = &e.default {
            if e.source.reference.is_some() {
                out.push(issue(
                    "error",
                    Some(key),
                    "default_with_ref",
                    format!("{key}: a ref cannot have a default (no implicit fallback)"),
                ));
            }
            let (class, _, det) = classify::classify(key, Some(d));
            if det.is_some() || class == Classification::Credential {
                out.push(issue(
                    "error",
                    Some(key),
                    "secret_in_manifest",
                    format!("{key}: defaults must not contain credentials"),
                ));
            }
            if let Some(t) = e.value_type
                && !t.check(d)
            {
                out.push(issue(
                    "error",
                    Some(key),
                    "type_mismatch",
                    format!("{key}: default is not a valid {}", t.as_str()),
                ));
            }
        }
        if let Some(envs) = &e.environments {
            for (env, src) in envs {
                let ne = normalize_env(env);
                if let Some(decl) = &declared_envs
                    && !decl.contains(&ne)
                {
                    out.push(issue(
                        "error",
                        Some(key),
                        "undeclared_environment",
                        format!("{key}: environment '{env}' is not in `environments`"),
                    ));
                }
                check_source(&mut out, key, src, e.value_type);
                if let Some(r) = &src.reference
                    && let Some(re) = ref_environment(r)
                    && !env_compatible(&re, &ne)
                {
                    out.push(issue(
                        "error",
                        Some(key),
                        "environment_mismatch",
                        format!("{key}: environments.{env} points to a '{re}' reference"),
                    ));
                }
            }
        }
    }
    // alias cycles
    for key in m.configuration.keys() {
        let mut seen = BTreeSet::new();
        let mut cur = key.as_str();
        while let Some(next) = m.configuration.get(cur).and_then(|e| e.alias.as_deref()) {
            if !seen.insert(cur.to_string()) || next == key {
                out.push(issue(
                    "error",
                    Some(key),
                    "alias_cycle",
                    format!("{key}: alias cycle detected"),
                ));
                break;
            }
            cur = next;
        }
    }
    for (name, p) in &m.profiles {
        if let Some(cmd) = &p.command
            && cmd.is_empty()
        {
            out.push(issue(
                "error",
                None,
                "empty_command",
                format!("profile {name}: command must not be empty"),
            ));
        }
        if let Some(keys) = &p.keys {
            for k in keys {
                if !m.configuration.contains_key(k) {
                    out.push(issue(
                        "error",
                        Some(k),
                        "unknown_key",
                        format!("profile {name}: key {k} is not declared"),
                    ));
                }
            }
        }
    }
    for k in &m.exports {
        if !m.configuration.contains_key(k) {
            out.push(issue(
                "error",
                Some(k),
                "unknown_export",
                format!("export {k} is not declared"),
            ));
        }
    }
    out
}

fn valid_project(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '/'))
}

fn check_source(out: &mut Vec<Issue>, key: &str, s: &Source, t: Option<ValueType>) {
    if s.value.is_some() && s.reference.is_some() {
        out.push(issue(
            "error",
            Some(key),
            "value_and_ref",
            format!("{key}: use either `value` or `ref`, not both"),
        ));
    }
    if let Some(r) = &s.reference
        && let Err(e) = parse_ref(r)
    {
        out.push(issue(
            "error",
            Some(key),
            "invalid_ref",
            format!("{key}: {}", e.message),
        ));
    }
    match (s.access, &s.reference, &s.value) {
        (Some(Access::Brokered | Access::Runtime), None, _) => out.push(issue(
            "error",
            Some(key),
            "access_without_ref",
            format!("{key}: access runtime/brokered requires a `ref`"),
        )),
        (Some(Access::Value), Some(_), _) => out.push(issue(
            "error",
            Some(key),
            "ref_with_value_access",
            format!("{key}: refs use access runtime or brokered"),
        )),
        _ => {}
    }
    if s.service.is_some() && s.access != Some(Access::Brokered) {
        out.push(issue(
            "error",
            Some(key),
            "service_without_brokered",
            format!("{key}: `service` requires access: brokered"),
        ));
    }
    if s.access == Some(Access::Brokered) && s.service.is_none() {
        out.push(issue(
            "warning",
            Some(key),
            "brokered_without_service",
            format!("{key}: brokered entries should name the gateway `service`"),
        ));
    }
    if let Some(v) = &s.value {
        let (class, _, det) = classify::classify(key, Some(v));
        if det.is_some() || (class == Classification::Credential && !v.is_empty()) {
            out.push(issue("error", Some(key), "secret_in_manifest", format!("{key}: aegis.yaml must not contain secret values; store it with `aegis import` and use `ref`")));
        }
        if let Some(t) = t
            && !t.check(v)
        {
            out.push(issue(
                "error",
                Some(key),
                "type_mismatch",
                format!("{key}: value is not a valid {}", t.as_str()),
            ));
        }
    }
}

// ---------------------------------------------------------------- resolution

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Resolution {
    /// Non-secret literal from the manifest.
    Value {
        value: String,
    },
    /// Non-secret default (only for optional entries).
    Default {
        value: String,
    },
    Ref {
        #[serde(rename = "ref")]
        reference: String,
        access: Access,
        service: Option<String>,
    },
    Missing,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ResolvedEntry {
    pub key: String,
    pub required: bool,
    pub value_type: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub as_file: bool,
    pub resolution: Resolution,
    pub origin: String,
    pub via_alias: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Resolved {
    pub project: String,
    pub environment: String,
    pub manifest: String,
    pub entries: Vec<ResolvedEntry>,
    pub issues: Vec<Issue>,
}

impl Resolved {
    pub fn errors(&self) -> impl Iterator<Item = &Issue> {
        self.issues.iter().filter(|i| i.severity == "error")
    }
    pub fn is_ok(&self) -> bool {
        self.errors().next().is_none()
    }
    pub fn refs(&self) -> Vec<(&str, &str, Access)> {
        self.entries
            .iter()
            .filter_map(|e| match &e.resolution {
                Resolution::Ref {
                    reference, access, ..
                } => Some((e.key.as_str(), reference.as_str(), *access)),
                _ => None,
            })
            .collect()
    }
}

fn resolve_source(src: &Source) -> Option<Resolution> {
    if let Some(r) = &src.reference {
        let access = src.access.unwrap_or(Access::Runtime);
        return Some(Resolution::Ref {
            reference: normalize_ref(r).unwrap_or_else(|_| r.clone()),
            access,
            service: src.service.clone(),
        });
    }
    src.value
        .as_ref()
        .map(|v| Resolution::Value { value: v.clone() })
}

/// Resolve `manifest_path` for `environment` (defaults to the manifest's `environment`).
pub fn resolve(manifest_path: &Path, environment: Option<&str>) -> Result<Resolved> {
    let mut stack = vec![];
    resolve_inner(manifest_path, environment, &mut stack)
}

fn resolve_inner(
    manifest_path: &Path,
    environment: Option<&str>,
    stack: &mut Vec<PathBuf>,
) -> Result<Resolved> {
    // The manifest itself must not be a link (see `load`); its directories may be.
    if std::fs::symlink_metadata(manifest_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(Error::denied(format!(
            "{} is a symbolic link; manifests must be regular files",
            manifest_path.display()
        )));
    }
    let canon = std::fs::canonicalize(manifest_path)
        .map_err(|e| crate::error::io_ctx(e, "cannot read manifest", manifest_path))?;
    if stack.contains(&canon) {
        let chain: Vec<String> = stack
            .iter()
            .chain([&canon])
            .map(|p| p.display().to_string())
            .collect();
        return Err(Error::invalid(format!(
            "import cycle detected: {}",
            chain.join(" -> ")
        )));
    }
    if stack.len() > 16 {
        return Err(Error::invalid("imports nested too deeply (max 16)"));
    }
    stack.push(canon.clone());
    let m = load(&canon)?;
    let env = normalize_env(
        environment
            .or(m.environment.as_deref())
            .unwrap_or("development"),
    );
    let mut issues = validate_static(&m);
    if let Some(declared) = &m.environments {
        let declared: BTreeSet<String> = declared.iter().map(|e| normalize_env(e)).collect();
        if !declared.contains(&env) {
            issues.push(issue(
                "error",
                None,
                "environment_not_allowed",
                format!("environment '{env}' is not declared by {}", m.project),
            ));
        }
    }
    // imports
    let mut imported: BTreeMap<String, Vec<(ResolvedEntry, String)>> = BTreeMap::new();
    for imp in &m.imports {
        let p = canon.parent().unwrap_or(Path::new(".")).join(&imp.path);
        let p = if p.is_dir() { p.join(MANIFEST_FILE) } else { p };
        let sub = match resolve_inner(&p, Some(&env), stack) {
            Ok(s) => s,
            Err(e) if e.message.starts_with("import cycle") => return Err(e),
            Err(e) => {
                issues.push(issue(
                    "error",
                    None,
                    "broken_import",
                    format!("import {}: {}", imp.path, e.message),
                ));
                continue;
            }
        };
        let sub_m = load(&p)?;
        for se in sub.entries {
            if !sub_m.exports.contains(&se.key) {
                continue; // only explicitly exported keys can be shared
            }
            if let Some(keys) = &imp.keys
                && !keys.contains(&se.key)
            {
                continue;
            }
            imported
                .entry(se.key.clone())
                .or_default()
                .push((se, sub.project.clone()));
        }
        for i in sub.issues.into_iter().filter(|i| i.severity == "error") {
            issues.push(issue(
                "error",
                i.key.as_deref(),
                &i.code,
                format!("(via {}) {}", sub.project, i.message),
            ));
        }
        if let Some(keys) = &imp.keys {
            for k in keys {
                if !sub_m.exports.contains(k) {
                    issues.push(issue(
                        "error",
                        Some(k),
                        "not_exported",
                        format!("{k} is not exported by {}", sub_m.project),
                    ));
                }
            }
        }
    }
    let origin = canon.display().to_string();
    let mut entries: Vec<ResolvedEntry> = vec![];
    for (key, e) in &m.configuration {
        if e.alias.is_some() {
            continue;
        }
        let required = e.required.unwrap_or(e.default.is_none());
        let mut res: Option<Resolution> = None;
        if let Some(envs) = &e.environments
            && let Some((_, src)) = envs.iter().find(|(k, _)| normalize_env(k) == env)
        {
            res = resolve_source(src);
        }
        if res.is_none()
            && let Some(r) = resolve_source(&e.source)
        {
            if let Resolution::Ref { reference, .. } = &r {
                match ref_environment(reference) {
                    Some(re) if !env_compatible(&re, &env) => {
                        issues.push(issue(
                                "error",
                                Some(key),
                                "environment_mismatch",
                                format!("{key}: reference targets '{re}' but resolving '{env}' (no cross-environment fallback)"),
                            ));
                        res = Some(Resolution::Missing);
                    }
                    _ => res = Some(r),
                }
            } else {
                res = Some(r);
            }
        }
        if res.is_none()
            && let Some(d) = &e.default
        {
            res = Some(Resolution::Default { value: d.clone() });
        }
        if res.is_none()
            && let Some(cands) = imported.get(key)
        {
            if cands.len() == 1 {
                res = Some(cands[0].0.resolution.clone());
            } else {
                let from: Vec<&str> = cands.iter().map(|c| c.1.as_str()).collect();
                issues.push(issue(
                    "error",
                    Some(key),
                    "ambiguous",
                    format!(
                        "{key}: provided by several imports ({}) — declare it locally",
                        from.join(", ")
                    ),
                ));
            }
        }
        let res = res.unwrap_or(Resolution::Missing);
        if res == Resolution::Missing
            && required
            && !issues
                .iter()
                .any(|i| i.key.as_deref() == Some(key) && i.code == "environment_mismatch")
        {
            issues.push(issue(
                "error",
                Some(key),
                "missing",
                format!("{key}: required but has no source for '{env}'"),
            ));
        }
        entries.push(ResolvedEntry {
            key: key.clone(),
            required,
            value_type: e.value_type.map(|t| t.as_str().to_string()),
            as_file: e.inject_as == Some(InjectAs::File),
            resolution: res,
            origin: origin.clone(),
            via_alias: None,
        });
    }
    // imported keys not declared locally
    for (key, cands) in &imported {
        if m.configuration.contains_key(key) {
            continue;
        }
        if cands.len() > 1 {
            let from: Vec<&str> = cands.iter().map(|c| c.1.as_str()).collect();
            issues.push(issue(
                "error",
                Some(key),
                "ambiguous",
                format!(
                    "{key}: provided by several imports ({}) — declare it locally",
                    from.join(", ")
                ),
            ));
            continue;
        }
        let mut e = cands[0].0.clone();
        e.origin = format!("import:{}", cands[0].1);
        entries.push(e);
    }
    // aliases resolve to their target
    for (key, e) in &m.configuration {
        if let Some(target) = &e.alias {
            let mut t = target.clone();
            let mut hops = 0;
            while let Some(next) = m.configuration.get(&t).and_then(|x| x.alias.clone()) {
                t = next;
                hops += 1;
                if hops > 32 {
                    break;
                }
            }
            if let Some(te) = entries.iter().find(|x| x.key == t).cloned() {
                entries.push(ResolvedEntry {
                    key: key.clone(),
                    via_alias: Some(t),
                    ..te
                });
            }
        }
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    stack.pop();
    Ok(Resolved {
        project: m.project,
        environment: env,
        manifest: origin,
        entries,
        issues,
    })
}

/// Generate a `.env.example` without real values.
pub fn generate_example(m: &Manifest) -> String {
    let mut out = format!(
        "# Generated by AEGIS from aegis.yaml (project: {}). Contains no secret values.\n",
        m.project
    );
    for (key, e) in &m.configuration {
        let mut notes = vec![];
        if let Some(t) = e.value_type {
            notes.push(format!("type={}", t.as_str()));
        }
        if let Some(a) = e.source.access {
            notes.push(format!("access={a}"));
        }
        if let Some(r) = &e.source.reference {
            notes.push(format!("ref={r}"));
        }
        if let Some(a) = &e.alias {
            notes.push(format!("alias of {a}"));
        }
        notes.push(if e.required.unwrap_or(e.default.is_none()) {
            "required".into()
        } else {
            "optional".into()
        });
        if let Some(d) = &e.description {
            out.push_str(&format!("# {}\n", d.replace('\n', " ")));
        }
        out.push_str(&format!("# {}\n", notes.join(", ")));
        let public = e
            .source
            .value
            .as_ref()
            .or(e.default.as_ref())
            .filter(|v| classify::classify(key, Some(v)).0 == Classification::Public);
        out.push_str(&format!("{key}={}\n", public.cloned().unwrap_or_default()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn write(dir: &Path, rel: &str, s: &str) -> PathBuf {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, s).unwrap();
        p
    }

    const BASE: &str = r#"
version: 1
project: proxima-studio
environment: development
environments: [development, production]
configuration:
  APP_ENV:
    value: development
  GEMINI_API_KEY:
    ref: aegis://shared/dev/google-ai
    access: brokered
    service: gemini
  DATABASE_URL:
    type: url
    environments:
      development: { ref: aegis://proxima/dev/studio/database, access: runtime }
      production: { ref: aegis://proxima/prod/studio/database, access: runtime }
  LOG_LEVEL:
    default: info
  OLD_DB:
    alias: DATABASE_URL
"#;

    #[test]
    fn resolves_development() {
        let t = tempfile::tempdir().unwrap();
        let p = write(t.path(), "a/aegis.yaml", BASE);
        let r = resolve(&p, None).unwrap();
        assert!(r.is_ok(), "{:?}", r.issues);
        let db = r.entries.iter().find(|e| e.key == "DATABASE_URL").unwrap();
        assert_eq!(
            db.resolution,
            Resolution::Ref {
                reference: "aegis://proxima/development/studio/database".into(),
                access: Access::Runtime,
                service: None
            }
        );
        let alias = r.entries.iter().find(|e| e.key == "OLD_DB").unwrap();
        assert_eq!(alias.via_alias.as_deref(), Some("DATABASE_URL"));
    }

    #[test]
    fn no_cross_env_fallback() {
        let t = tempfile::tempdir().unwrap();
        let p = write(t.path(), "a/aegis.yaml", BASE);
        let r = resolve(&p, Some("prod")).unwrap();
        // GEMINI ref is dev-only: must not be used for production
        let g = r
            .entries
            .iter()
            .find(|e| e.key == "GEMINI_API_KEY")
            .unwrap();
        assert_eq!(g.resolution, Resolution::Missing);
        assert!(r.issues.iter().any(
            |i| i.code == "environment_mismatch" && i.key.as_deref() == Some("GEMINI_API_KEY")
        ));
        let db = r.entries.iter().find(|e| e.key == "DATABASE_URL").unwrap();
        assert!(
            matches!(&db.resolution, Resolution::Ref { reference, .. } if reference.contains("/production/"))
        );
    }

    #[test]
    fn rejects_undeclared_env_and_secret_values() {
        let t = tempfile::tempdir().unwrap();
        let p = write(t.path(), "a/aegis.yaml", BASE);
        let r = resolve(&p, Some("staging")).unwrap();
        assert!(r.issues.iter().any(|i| i.code == "environment_not_allowed"));
        let bad = parse("version: 1\nproject: x\nconfiguration:\n  API_TOKEN:\n    value: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n").unwrap();
        assert!(
            validate_static(&bad)
                .iter()
                .any(|i| i.code == "secret_in_manifest")
        );
    }

    #[test]
    fn detects_cycles_and_broken_refs() {
        let t = tempfile::tempdir().unwrap();
        write(
            t.path(),
            "a/aegis.yaml",
            "version: 1\nproject: a\nimports: [{path: ../b}]\nexports: [X]\nconfiguration:\n  X: {value: '1'}\n",
        );
        let b = write(
            t.path(),
            "b/aegis.yaml",
            "version: 1\nproject: b\nimports: [{path: ../a}]\nconfiguration: {}\n",
        );
        let e = resolve(&b, None).unwrap_err();
        assert!(e.message.contains("import cycle"));
        let m = parse("version: 1\nproject: c\nconfiguration:\n  A: {alias: B}\n  B: {alias: A}\n  C: {ref: 'aegis://BAD'}\n").unwrap();
        let issues = validate_static(&m);
        assert!(issues.iter().any(|i| i.code == "alias_cycle"));
        assert!(issues.iter().any(|i| i.code == "invalid_ref"));
    }

    #[test]
    fn imports_shared_and_ambiguity() {
        let t = tempfile::tempdir().unwrap();
        write(
            t.path(),
            "shared/aegis.yaml",
            "version: 1\nproject: shared\nexports: [GEMINI_API_KEY]\nconfiguration:\n  GEMINI_API_KEY: {ref: aegis://shared/dev/google-ai, access: brokered, service: gemini}\n  PRIVATE: {value: '1'}\n",
        );
        write(
            t.path(),
            "other/aegis.yaml",
            "version: 1\nproject: other\nexports: [GEMINI_API_KEY]\nconfiguration:\n  GEMINI_API_KEY: {ref: aegis://other/dev/google-ai, access: brokered, service: gemini}\n",
        );
        let app = write(
            t.path(),
            "app/aegis.yaml",
            "version: 1\nproject: app\nimports: [{path: ../shared}]\nconfiguration: {}\n",
        );
        let r = resolve(&app, None).unwrap();
        assert!(r.is_ok(), "{:?}", r.issues);
        assert_eq!(
            r.entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(),
            vec!["GEMINI_API_KEY"]
        );
        let amb = write(
            t.path(),
            "amb/aegis.yaml",
            "version: 1\nproject: amb\nimports: [{path: ../shared}, {path: ../other}]\nconfiguration: {}\n",
        );
        let r = resolve(&amb, None).unwrap();
        assert!(r.issues.iter().any(|i| i.code == "ambiguous"));
    }

    #[test]
    fn example_has_no_secrets() {
        let m = parse(BASE).unwrap();
        let ex = generate_example(&m);
        assert!(ex.contains("APP_ENV=development"));
        assert!(ex.contains("GEMINI_API_KEY=\n"));
    }

    proptest! {
        #[test]
        fn parse_never_panics(s in "\\PC{0,300}") {
            let _ = parse(&s);
        }
        #[test]
        fn ref_parse_never_panics(s in "aegis://[a-z/._-]{0,60}") {
            let _ = parse_ref(&s);
        }
    }
}
