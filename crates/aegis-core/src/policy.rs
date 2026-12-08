//! Policy Engine (ADR 0007): YAML policies, deny by default, deny overrides allow.
//! Policies only take effect after `apply` (validated, hashed, audited).

use crate::error::{Code, Error, Result};
use crate::fingerprint::sha256_hex;
use crate::registry::Registry;
use crate::registry::model::{PrincipalKind, normalize_env};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

pub const OPERATIONS: &[&str] = &[
    "inventory.read",
    "secret.describe",
    "secret.read",
    "secret.write",
    "secret.import",
    "runtime.inject",
    "service.invoke",
    "access.request",
    "provider.read",
    "session.create",
    "policy.apply",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PrincipalMatch {
    pub kind: PrincipalKind,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub effect: Effect,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub principals: Vec<PrincipalMatch>,
    pub operations: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub environments: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub providers: Vec<String>,
    /// `service.invoke` only: operation names (globs) of the service manifest.
    #[serde(default)]
    pub service_operations: Vec<String>,
    /// `service.invoke` only: HTTP methods (e.g. GET, HEAD for read-only access).
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub require_approval: bool,
    /// e.g. "30m", "2h", "1d"
    #[serde(default)]
    pub max_session_ttl: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    #[serde(default = "default_deny")]
    pub default: Effect,
    /// Refuse every agent request that does not come from another OS user than the one that
    /// owns `AEGIS_HOME` (separate-user mode, ADR 0014).
    #[serde(default)]
    pub require_isolation: bool,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

fn default_deny() -> Effect {
    Effect::Deny
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            version: 1,
            default: Effect::Deny,
            require_isolation: false,
            rules: vec![],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub principal_kind: Option<PrincipalKind>,
    #[serde(default)]
    pub principal: String,
    pub operation: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    /// For `service.invoke`: the operation name from the service manifest.
    #[serde(default)]
    pub service_operation: Option<String>,
    /// For `service.invoke`: the HTTP method of that operation.
    #[serde(default)]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Decision {
    pub allowed: bool,
    pub rule: Option<String>,
    pub requires_approval: bool,
    pub max_session_ttl_secs: Option<i64>,
    pub reason: String,
}

pub fn parse_duration(s: &str) -> Result<i64> {
    parse_duration_up_to(s, 30)
}

/// A duration of at most `max_days` days (machine identities allow 90).
pub fn parse_duration_up_to(s: &str, max_days: i64) -> Result<i64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: i64 = num
        .parse()
        .map_err(|_| Error::invalid(format!("invalid duration '{s}'")))?;
    let mult = match unit {
        "s" => 1,
        "m" | "" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => {
            return Err(Error::invalid(format!(
                "invalid duration unit in '{s}' (use s, m, h, d)"
            )));
        }
    };
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| Error::invalid("duration too large"))?;
    if secs <= 0 || secs > max_days * 86400 {
        return Err(Error::invalid(format!(
            "duration must be between 1s and {max_days}d"
        )));
    }
    Ok(secs)
}

/// Invalid patterns never reach here: `Policy::validate` refuses them, so a deny rule can
/// never be silently disabled by a malformed glob.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    globset::GlobBuilder::new(pattern)
        .literal_separator(false)
        .build()
        .map(|g| g.compile_matcher().is_match(value))
        .unwrap_or(false)
}

fn field_matches(patterns: &[String], value: Option<&str>, normalize: bool, deny: bool) -> bool {
    if patterns.is_empty() {
        return true;
    }
    match value {
        None => deny, // a deny rule with constraints still applies when the field is absent
        Some(v) => {
            let v = if normalize {
                normalize_env(v)
            } else {
                v.to_string()
            };
            patterns.iter().any(|p| {
                let p = if normalize {
                    normalize_env(p)
                } else {
                    p.clone()
                };
                glob_match(&p, &v)
            })
        }
    }
}

impl Policy {
    pub fn parse(s: &str) -> Result<Self> {
        let p: Policy = serde_norway::from_str(s).map_err(|e| {
            let line = e
                .location()
                .map(|l| format!(" at line {}", l.line()))
                .unwrap_or_default();
            Error::invalid(format!(
                "invalid policy{line}: {}",
                crate::redact::parse_error(e.to_string().split(" at line").next().unwrap_or(""))
            ))
        })?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(Error::invalid("unsupported policy version (supported: 1)"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for r in &self.rules {
            if !ids.insert(&r.id) {
                return Err(Error::invalid(format!("duplicate rule id '{}'", r.id)));
            }
            if r.operations.is_empty() {
                return Err(Error::invalid(format!("rule '{}' has no operations", r.id)));
            }
            for op in &r.operations {
                if op != "*" && !OPERATIONS.contains(&op.as_str()) {
                    return Err(Error::invalid(format!(
                        "rule '{}': unknown operation '{op}'",
                        r.id
                    )));
                }
            }
            if r.effect == Effect::Allow && r.principals.is_empty() {
                return Err(Error::invalid(format!(
                    "allow rule '{}' must name principals",
                    r.id
                )));
            }
            if r.effect == Effect::Allow
                && r.operations.iter().any(|o| o == "*")
                && r.principals
                    .iter()
                    .any(|p| p.kind == PrincipalKind::Agent || p.kind == PrincipalKind::Unknown)
            {
                return Err(Error::invalid(format!(
                    "rule '{}': wildcard operations cannot be granted to agents",
                    r.id
                )));
            }
            if r.principals
                .iter()
                .any(|p| p.kind == PrincipalKind::Unknown)
                && r.effect == Effect::Allow
            {
                return Err(Error::invalid(format!(
                    "rule '{}': unknown principals cannot be allowed",
                    r.id
                )));
            }
            if r.effect == Effect::Allow
                && r.operations.iter().any(|o| o == "secret.read")
                && r.principals.iter().any(|p| p.kind == PrincipalKind::Agent)
            {
                return Err(Error::invalid(format!(
                    "rule '{}': agents cannot be granted secret.read (use brokered services)",
                    r.id
                )));
            }
            for pat in r
                .projects
                .iter()
                .chain(&r.services)
                .chain(&r.secrets)
                .chain(&r.environments)
                .chain(&r.providers)
                .chain(&r.service_operations)
                .chain(&r.methods)
                .chain(r.principals.iter().filter_map(|p| p.name.as_ref()))
            {
                globset::Glob::new(pat).map_err(|_| {
                    Error::invalid(format!("rule '{}': invalid pattern '{pat}'", r.id))
                })?;
            }
            if let Some(t) = &r.max_session_ttl {
                parse_duration(t)?;
            }
        }
        Ok(())
    }

    fn rule_matches(r: &Rule, q: &Request) -> bool {
        let deny = r.effect == Effect::Deny;
        let kind = q.principal_kind.unwrap_or(PrincipalKind::Unknown);
        let principal_ok = r.principals.is_empty() && deny
            || r.principals.iter().any(|p| {
                p.kind == kind
                    && p.name
                        .as_ref()
                        .map(|n| glob_match(n, &q.principal))
                        .unwrap_or(true)
            });
        principal_ok
            && r.operations.iter().any(|o| o == "*" || o == &q.operation)
            && field_matches(&r.projects, q.project.as_deref(), false, deny)
            && field_matches(&r.environments, q.environment.as_deref(), true, deny)
            && field_matches(&r.services, q.service.as_deref(), false, deny)
            && field_matches(&r.secrets, q.secret.as_deref(), false, deny)
            && field_matches(&r.providers, q.provider.as_deref(), false, deny)
            && field_matches(
                &r.service_operations,
                q.service_operation.as_deref(),
                false,
                deny,
            )
            && field_matches(
                &r.methods
                    .iter()
                    .map(|m| m.to_ascii_uppercase())
                    .collect::<Vec<_>>(),
                q.method.as_deref().map(str::to_ascii_uppercase).as_deref(),
                false,
                deny,
            )
    }

    pub fn evaluate(&self, q: &Request) -> Decision {
        let kind = q.principal_kind.unwrap_or(PrincipalKind::Unknown);
        if kind == PrincipalKind::Unknown {
            return Decision {
                allowed: false,
                rule: None,
                requires_approval: false,
                max_session_ttl_secs: None,
                reason: "unknown principal".into(),
            };
        }
        if let Some(r) = self
            .rules
            .iter()
            .find(|r| r.effect == Effect::Deny && Self::rule_matches(r, q))
        {
            return Decision {
                allowed: false,
                rule: Some(r.id.clone()),
                requires_approval: false,
                max_session_ttl_secs: None,
                reason: format!("denied by rule '{}'", r.id),
            };
        }
        // The human administrator is implicitly allowed (subject to deny rules above).
        if kind == PrincipalKind::Human {
            return Decision {
                allowed: true,
                rule: Some("builtin:human-admin".into()),
                requires_approval: false,
                max_session_ttl_secs: None,
                reason: "human administrator".into(),
            };
        }
        let matching: Vec<&Rule> = self
            .rules
            .iter()
            .filter(|r| r.effect == Effect::Allow && Self::rule_matches(r, q))
            .collect();
        if let Some(best) = matching.iter().min_by_key(|r| r.require_approval) {
            let ttl = matching
                .iter()
                .filter_map(|r| {
                    r.max_session_ttl
                        .as_deref()
                        .and_then(|t| parse_duration(t).ok())
                })
                .min();
            return Decision {
                allowed: true,
                rule: Some(best.id.clone()),
                requires_approval: best.require_approval,
                max_session_ttl_secs: ttl,
                reason: format!("allowed by rule '{}'", best.id),
            };
        }
        // `default: allow` covers read-only metadata only. Everything that reads or writes a
        // value, calls a service, issues sessions or changes configuration needs a rule.
        if self.default == Effect::Allow
            && matches!(
                q.operation.as_str(),
                "inventory.read" | "secret.describe" | "access.request"
            )
        {
            return Decision {
                allowed: true,
                rule: Some("default".into()),
                requires_approval: false,
                max_session_ttl_secs: None,
                reason: "policy default allow (non-sensitive operation)".into(),
            };
        }
        Decision {
            allowed: false,
            rule: None,
            requires_approval: false,
            max_session_ttl_secs: None,
            reason: "no rule allows this request (default deny)".into(),
        }
    }
}

// ---------------------------------------------------------------- storage

#[derive(Debug, Clone, Serialize)]
pub struct AppliedPolicy {
    pub id: i64,
    pub sha256: String,
    pub applied_at: String,
    pub applied_by: String,
    pub rules: usize,
}

pub fn apply(reg: &Registry, content: &str, applied_by: &str) -> Result<AppliedPolicy> {
    let p = Policy::parse(content)?;
    let sha = sha256_hex(content.as_bytes());
    let now = crate::paths::now_rfc3339();
    let tx = reg.conn.unchecked_transaction()?;
    tx.execute("UPDATE policies SET active=0", [])?;
    tx.execute(
        "INSERT INTO policies(content,sha256,applied_at,applied_by,active) VALUES(?1,?2,?3,?4,1)",
        params![content, sha, now, applied_by],
    )?;
    let id = tx.last_insert_rowid();
    reg.meta_set("active_policy_sha256", &sha)?;
    tx.commit()?;
    Ok(AppliedPolicy {
        id,
        sha256: sha,
        applied_at: now,
        applied_by: applied_by.into(),
        rules: p.rules.len(),
    })
}

/// Load the active policy. Verifies the stored content against its recorded hash and the
/// hash pinned in `meta` (tamper detection, THREAT_MODEL T14). No policy ⇒ default deny.
pub fn active(reg: &Registry) -> Result<Policy> {
    let row: Option<(String, String)> = reg
        .conn
        .query_row(
            "SELECT content, sha256 FROM policies WHERE active=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((content, sha)) = row else {
        return Ok(Policy::default());
    };
    let pinned = reg.meta_get("active_policy_sha256")?;
    if sha256_hex(content.as_bytes()) != sha || pinned.as_deref() != Some(sha.as_str()) {
        return Err(
            Error::new(Code::Denied, "active policy failed integrity check")
                .with_hint("re-apply the policy with `aegis policy apply`"),
        );
    }
    Policy::parse(&content)
}

pub fn active_info(reg: &Registry) -> Result<Option<AppliedPolicy>> {
    Ok(reg
        .conn
        .query_row(
            "SELECT id, sha256, applied_at, applied_by, content FROM policies WHERE active=1",
            [],
            |r| {
                let c: String = r.get(4)?;
                Ok(AppliedPolicy {
                    id: r.get(0)?,
                    sha256: r.get(1)?,
                    applied_at: r.get(2)?,
                    applied_by: r.get(3)?,
                    rules: Policy::parse(&c).map(|p| p.rules.len()).unwrap_or(0),
                })
            },
        )
        .optional()?)
}

// ---------------------------------------------------------------- policy tests

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCase {
    pub name: String,
    pub request: Request,
    pub expect: Effect,
    #[serde(default)]
    pub expect_approval: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestSuite {
    pub cases: Vec<TestCase>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TestResult {
    pub name: String,
    pub passed: bool,
    pub decision: Decision,
}

pub fn run_tests(policy: &Policy, suite: &str) -> Result<Vec<TestResult>> {
    let s: TestSuite = serde_norway::from_str(suite).map_err(|e| {
        Error::invalid(format!(
            "invalid policy test file: {}",
            crate::redact::parse_error(&e.to_string())
        ))
    })?;
    Ok(s.cases
        .into_iter()
        .map(|c| {
            let d = policy.evaluate(&c.request);
            let passed = (d.allowed == (c.expect == Effect::Allow))
                && c.expect_approval
                    .map(|a| a == d.requires_approval)
                    .unwrap_or(true);
            TestResult {
                name: c.name,
                passed,
                decision: d,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: &str = r#"
version: 1
default: deny
rules:
  - id: claude-dev-gemini
    effect: allow
    principals: [{kind: agent, name: "claude-*"}]
    operations: [inventory.read, service.invoke, access.request]
    projects: ["proxima-*"]
    environments: [dev]
    services: [gemini]
    require_approval: true
    max_session_ttl: 2h
  - id: no-prod-for-agents
    effect: deny
    principals: [{kind: agent}]
    operations: ["*"]
    environments: [production]
"#;
    fn req(kind: PrincipalKind, op: &str, env: &str) -> Request {
        Request {
            principal_kind: Some(kind),
            principal: "claude-code".into(),
            operation: op.into(),
            project: Some("proxima-studio".into()),
            environment: Some(env.into()),
            service: Some("gemini".into()),
            ..Default::default()
        }
    }
    #[test]
    fn evaluation() {
        let p = Policy::parse(P).unwrap();
        let d = p.evaluate(&req(PrincipalKind::Agent, "service.invoke", "development"));
        assert!(d.allowed && d.requires_approval);
        assert_eq!(d.max_session_ttl_secs, Some(7200));
        assert!(
            !p.evaluate(&req(PrincipalKind::Agent, "service.invoke", "production"))
                .allowed
        );
        assert!(
            !p.evaluate(&req(PrincipalKind::Agent, "runtime.inject", "development"))
                .allowed
        );
        assert!(
            !p.evaluate(&req(
                PrincipalKind::Unknown,
                "inventory.read",
                "development"
            ))
            .allowed
        );
        assert!(
            p.evaluate(&req(PrincipalKind::Human, "secret.read", "development"))
                .allowed
        );
        let mut other = req(PrincipalKind::Agent, "service.invoke", "development");
        other.principal = "codex".into();
        assert!(!other.principal.is_empty() && !p.evaluate(&other).allowed);
    }
    #[test]
    fn validation_rejects_dangerous_grants() {
        assert!(Policy::parse("version: 1\nrules:\n  - {id: a, effect: allow, principals: [{kind: agent}], operations: [secret.read]}\n").is_err());
        assert!(Policy::parse("version: 1\nrules:\n  - {id: a, effect: allow, principals: [{kind: agent}], operations: ['*']}\n").is_err());
        assert!(
            Policy::parse(
                "version: 1\nrules:\n  - {id: a, effect: allow, operations: [inventory.read]}\n"
            )
            .is_err()
        );
        assert!(Policy::parse("version: 1\nrules:\n  - {id: a, effect: allow, principals: [{kind: ci}], operations: [bogus]}\n").is_err());
    }
    #[test]
    fn policy_tamper_detected() {
        let reg = Registry::in_memory().unwrap();
        assert!(
            !active(&reg)
                .unwrap()
                .evaluate(&req(PrincipalKind::Agent, "inventory.read", "development"))
                .allowed
        );
        apply(&reg, P, "tester").unwrap();
        assert_eq!(active(&reg).unwrap().rules.len(), 2);
        reg.conn.execute("UPDATE policies SET content=replace(content,'require_approval: true','require_approval: false')", []).unwrap();
        assert!(active(&reg).is_err());
    }
    #[test]
    fn durations() {
        assert_eq!(parse_duration("30m").unwrap(), 1800);
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("40d").is_err());
    }
}
