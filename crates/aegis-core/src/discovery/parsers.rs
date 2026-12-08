//! Structured parsers per file kind. All parsers are pure functions over file content:
//! they never execute, source, or evaluate anything (THREAT_MODEL T34).
//! Values are only held transiently so the scanner can classify/fingerprint them.

use super::classify::{detect, detect_in_text};
use super::dotenv;
use crate::registry::model::{FileKind, Role};
use regex::Regex;
use std::sync::LazyLock;
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub struct Item {
    pub name: String,
    pub line: Option<usize>,
    pub role: Role,
    pub value: Option<String>,
    pub context: Option<String>,
    pub environment: Option<String>,
}

impl Drop for Item {
    fn drop(&mut self) {
        if let Some(v) = self.value.as_mut() {
            v.zeroize();
        }
    }
}

#[derive(Debug, Clone)]
pub struct FindingDraft {
    pub kind: &'static str,
    pub severity: &'static str,
    pub line: Option<usize>,
    pub detector: Option<String>,
    pub name: Option<String>,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Analysis {
    pub items: Vec<Item>,
    pub findings: Vec<FindingDraft>,
    pub encrypted: bool,
    pub kind_override: Option<FileKind>,
}

fn item(
    name: &str,
    line: Option<usize>,
    role: Role,
    value: Option<String>,
    context: Option<&str>,
) -> Item {
    Item {
        name: name.to_string(),
        line,
        role,
        value,
        context: context.map(str::to_string),
        environment: None,
    }
}

fn line_of(content: &str, needle: &str) -> Option<usize> {
    content
        .find(needle)
        .map(|p| content[..p].matches('\n').count() + 1)
}

pub fn analyze(kind: FileKind, file_name: &str, content: &str) -> Analysis {
    match kind {
        FileKind::Dotenv => analyze_dotenv(content, false),
        FileKind::DotenvExample => analyze_dotenv(content, true),
        FileKind::Compose => analyze_compose(content),
        FileKind::Dockerfile => analyze_dockerfile(content),
        FileKind::McpConfig => analyze_mcp(file_name, content),
        FileKind::Terraform => analyze_terraform(file_name, content),
        FileKind::Workflow => analyze_workflow(content),
        FileKind::Wrangler => analyze_wrangler(file_name, content),
        FileKind::Source | FileKind::Cdk => analyze_source(file_name, content),
        FileKind::Config | FileKind::Sops => analyze_config(file_name, content),
        FileKind::Manifest => Analysis::default(), // handled by the resolver
        FileKind::CredentialFile => analyze_credential_file(file_name, content),
    }
}

fn analyze_dotenv(content: &str, example: bool) -> Analysis {
    let parsed = dotenv::parse(content);
    let mut a = Analysis::default();
    if dotenv::is_sops(&parsed) {
        a.encrypted = true;
        a.kind_override = Some(FileKind::Sops);
    }
    for e in &parsed.entries {
        if a.encrypted && e.key.starts_with("sops_") {
            continue;
        }
        let role = if example {
            Role::Requirement
        } else {
            Role::Definition
        };
        if example && detect(&e.value).is_some() {
            a.findings.push(FindingDraft {
                kind: "credential_in_example",
                severity: "high",
                line: Some(e.line),
                detector: detect(&e.value).map(str::to_string),
                name: Some(e.key.clone()),
                message: format!("{} in an example file looks like a real credential", e.key),
            });
        }
        a.items.push(item(
            &e.key,
            Some(e.line),
            role,
            Some(e.value.clone()),
            None,
        ));
    }
    for err in &parsed.errors {
        a.findings.push(FindingDraft {
            kind: "parse_error",
            severity: "info",
            line: Some(err.line),
            detector: None,
            name: None,
            message: format!("dotenv line {} not parsed: {}", err.line, err.reason),
        });
    }
    a
}

fn yaml_value(content: &str) -> Option<serde_json::Value> {
    serde_norway::from_str::<serde_json::Value>(content).ok()
}

fn scalar_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

static INTERP_VAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?-][^}]*)?\}|\$([A-Z_][A-Z0-9_]*)").unwrap()
});

fn push_interpolations(a: &mut Analysis, content: &str, value: &str, context: &str) {
    for c in INTERP_VAR.captures_iter(value) {
        let n = c.get(1).or_else(|| c.get(2)).unwrap().as_str();
        let line = line_of(content, value);
        a.items
            .push(item(n, line, Role::Reference, None, Some(context)));
    }
}

fn analyze_compose(content: &str) -> Analysis {
    let mut a = Analysis::default();
    let Some(doc) = yaml_value(content) else {
        return a;
    };
    let Some(services) = doc.get("services").and_then(|s| s.as_object()) else {
        return a;
    };
    for (svc, def) in services {
        let ctx = format!("compose:{svc}");
        match def.get("environment") {
            Some(serde_json::Value::Object(m)) => {
                for (k, v) in m {
                    let val = scalar_string(v);
                    if let Some(s) = &val {
                        push_interpolations(&mut a, content, s, &ctx);
                    }
                    let line = line_of(content, &format!("{k}:"));
                    a.items.push(item(
                        k,
                        line,
                        if val.is_some() {
                            Role::Definition
                        } else {
                            Role::Requirement
                        },
                        val,
                        Some(&ctx),
                    ));
                }
            }
            Some(serde_json::Value::Array(list)) => {
                for e in list.iter().filter_map(|x| x.as_str()) {
                    let (k, v) = match e.split_once('=') {
                        Some((k, v)) => (k.trim(), Some(v.to_string())),
                        None => (e.trim(), None),
                    };
                    if !dotenv::is_valid_key(k) {
                        continue;
                    }
                    if let Some(s) = &v {
                        push_interpolations(&mut a, content, s, &ctx);
                    }
                    let line = line_of(content, e);
                    a.items.push(item(
                        k,
                        line,
                        if v.is_some() {
                            Role::Definition
                        } else {
                            Role::Requirement
                        },
                        v,
                        Some(&ctx),
                    ));
                }
            }
            _ => {}
        }
        if let Some(sec) = def.get("secrets").and_then(|s| s.as_array()) {
            for s in sec {
                let name = s
                    .as_str()
                    .map(str::to_string)
                    .or_else(|| s.get("source").and_then(|x| x.as_str()).map(str::to_string));
                if let Some(n) = name {
                    a.items.push(item(
                        &n,
                        line_of(content, &n),
                        Role::Declaration,
                        None,
                        Some("compose-secret"),
                    ));
                }
            }
        }
    }
    a
}

fn analyze_dockerfile(content: &str) -> Analysis {
    let mut a = Analysis::default();
    for (i, raw) in content.lines().enumerate() {
        let l = raw.trim();
        let (role, rest) = if let Some(r) = l.strip_prefix("ENV ") {
            (Role::Definition, r)
        } else if let Some(r) = l.strip_prefix("ARG ") {
            (Role::Requirement, r)
        } else {
            continue;
        };
        let rest = rest.trim();
        let pairs: Vec<(String, Option<String>)> = if rest.contains('=') {
            rest.split_whitespace()
                .filter_map(|p| {
                    p.split_once('=')
                        .map(|(k, v)| (k.to_string(), Some(v.trim_matches('"').to_string())))
                        .or(Some((p.to_string(), None)))
                })
                .collect()
        } else {
            let mut it = rest.splitn(2, char::is_whitespace);
            let k = it.next().unwrap_or("").to_string();
            vec![(k, it.next().map(|v| v.trim().to_string()))]
        };
        for (k, v) in pairs {
            if !dotenv::is_valid_key(&k) {
                continue;
            }
            let (class, vk, det) = super::classify::classify(&k, v.as_deref());
            if class == crate::registry::model::Classification::Credential
                && vk == crate::registry::model::ValueKind::Literal
            {
                a.findings.push(FindingDraft {
                    kind: "credential_in_image",
                    severity: "high",
                    line: Some(i + 1),
                    detector: det.map(str::to_string),
                    name: Some(k.clone()),
                    message: format!("{k} is baked into the image with a literal value"),
                });
            }
            let role = if role == Role::Requirement && v.is_some() {
                Role::Requirement
            } else {
                role
            };
            a.items
                .push(item(&k, Some(i + 1), role, v, Some("dockerfile")));
        }
    }
    a
}

/// A credential file: report what it is (from its content), never what it holds.
fn analyze_credential_file(file_name: &str, content: &str) -> Analysis {
    use crate::secret_type::SecretType;
    let mut a = Analysis::default();
    let lower = file_name.to_ascii_lowercase();
    let keystore = [".p12", ".pfx", ".jks", ".keystore"]
        .iter()
        .any(|e| lower.ends_with(e));
    let (detector, what) = match crate::importers::detect_file_type(content.as_bytes()) {
        SecretType::PrivateKey => ("private-key", "a private key"),
        SecretType::ServiceAccountJson => ("service-account-json", "service account credentials"),
        _ if keystore => ("keystore", "a keystore"),
        _ => return a,
    };
    a.findings.push(FindingDraft {
        kind: "credential_file",
        severity: "high",
        line: None,
        detector: Some(detector.into()),
        name: Some(file_name.to_string()),
        message: format!(
            "{file_name} holds {what}; store it with `aegis import file` and give it to processes with `as: file`"
        ),
    });
    a
}

fn analyze_mcp(file_name: &str, content: &str) -> Analysis {
    let mut a = Analysis::default();
    let doc: Option<serde_json::Value> = if file_name.ends_with(".toml") {
        toml::from_str::<toml::Value>(content)
            .ok()
            .and_then(|t| serde_json::to_value(t).ok())
    } else {
        serde_json::from_str(&strip_jsonc(content)).ok()
    };
    let Some(doc) = doc else { return a };
    let servers = doc
        .get("mcpServers")
        .or_else(|| doc.get("mcp_servers"))
        .or_else(|| doc.get("servers"))
        .and_then(|s| s.as_object())
        .cloned()
        .unwrap_or_default();
    for (srv, def) in servers {
        let ctx = format!("mcp:{srv}");
        for field in ["env", "headers"] {
            if let Some(m) = def.get(field).and_then(|e| e.as_object()) {
                for (k, v) in m {
                    let val = scalar_string(v);
                    let name = if field == "headers" {
                        format!("{srv}.header.{k}")
                    } else {
                        k.clone()
                    };
                    if let Some(s) = &val {
                        push_interpolations(&mut a, content, s, &ctx);
                        if let Some(det) = detect(s).or_else(|| {
                            (field == "headers"
                                && k.eq_ignore_ascii_case("authorization")
                                && s.len() > 16
                                && !s.contains("${"))
                            .then_some("authorization-header")
                        }) {
                            a.findings.push(FindingDraft {
                                kind: "credential_in_mcp_config",
                                severity: "high",
                                line: line_of(content, k),
                                detector: Some(det.to_string()),
                                name: Some(name.clone()),
                                message: format!(
                                    "MCP server '{srv}' has a literal credential in {field}.{k}"
                                ),
                            });
                        }
                    }
                    a.items.push(item(
                        &name,
                        line_of(content, k),
                        Role::Definition,
                        val,
                        Some(&ctx),
                    ));
                }
            }
        }
    }
    a
}

/// Remove `//` and `/* */` comments outside of strings (for JSONC files).
pub fn strip_jsonc(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
            i += 1;
        } else if c == b'"' {
            in_str = true;
            out.push(c);
            i += 1;
        } else if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn expr_str(e: &hcl::Expression) -> Option<String> {
    match e {
        hcl::Expression::String(s) => Some(s.clone()),
        hcl::Expression::Bool(b) => Some(b.to_string()),
        hcl::Expression::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn analyze_terraform(file_name: &str, content: &str) -> Analysis {
    let mut a = Analysis::default();
    let body: hcl::Body = match hcl::from_str(content) {
        Ok(b) => b,
        Err(_) => {
            a.findings.push(FindingDraft {
                kind: "parse_error",
                severity: "info",
                line: None,
                detector: None,
                name: None,
                message: "terraform file could not be parsed".into(),
            });
            return a;
        }
    };
    if file_name.ends_with(".tfvars") {
        for attr in body.attributes() {
            let key = attr.key();
            let val = expr_str(attr.expr());
            a.items.push(item(
                key,
                line_of(content, key),
                Role::Definition,
                val,
                Some("terraform-tfvars"),
            ));
        }
        return a;
    }
    for block in body.blocks() {
        let labels: Vec<&str> = block.labels().iter().map(|l| l.as_str()).collect();
        let attr = |name: &str| {
            block
                .body()
                .attributes()
                .find(|x| x.key() == name)
                .and_then(|x| expr_str(x.expr()))
        };
        match (block.identifier(), labels.first().copied()) {
            ("variable", _) => {
                let Some(name) = labels.first() else { continue };
                let sensitive = attr("sensitive").as_deref() == Some("true");
                let ctx = if sensitive {
                    "terraform-variable-sensitive"
                } else {
                    "terraform-variable"
                };
                a.items.push(item(
                    name,
                    line_of(content, &format!("variable \"{name}\"")),
                    Role::Requirement,
                    None,
                    Some(ctx),
                ));
            }
            (
                "resource" | "data",
                Some(
                    t @ ("aws_ssm_parameter"
                    | "aws_secretsmanager_secret"
                    | "aws_secretsmanager_secret_version"),
                ),
            ) => {
                let name = attr("name").or_else(|| attr("secret_id"));
                if let Some(n) = name {
                    let ctx = if t == "aws_ssm_parameter" {
                        "aws-ssm"
                    } else {
                        "aws-secretsmanager"
                    };
                    let role = if block.identifier() == "data" {
                        Role::Reference
                    } else {
                        Role::Declaration
                    };
                    a.items
                        .push(item(&n, line_of(content, &n), role, None, Some(ctx)));
                    if t == "aws_ssm_parameter"
                        && block.identifier() == "resource"
                        && let Some(v) = attr("value")
                        && (detect(&v).is_some() || attr("type").as_deref() == Some("SecureString"))
                    {
                        a.findings.push(FindingDraft {
                            kind: "credential_in_iac",
                            severity: "high",
                            line: line_of(content, &n),
                            detector: detect(&v).map(str::to_string),
                            name: Some(n.clone()),
                            message: format!(
                                "SSM parameter {n} has a literal value in Terraform state/source"
                            ),
                        });
                    }
                }
            }
            (
                "resource",
                Some(
                    t @ ("github_actions_secret"
                    | "github_actions_environment_secret"
                    | "cloudflare_workers_secret"
                    | "cloudflare_worker_secret"),
                ),
            ) => {
                if let Some(n) = attr("secret_name").or_else(|| attr("name")) {
                    let ctx = if t.starts_with("github") {
                        "github-actions-secret"
                    } else {
                        "cloudflare-secret"
                    };
                    a.items.push(item(
                        &n,
                        line_of(content, &n),
                        Role::Declaration,
                        None,
                        Some(ctx),
                    ));
                }
            }
            _ => {}
        }
    }
    for (det, line) in detect_in_text(content) {
        a.findings.push(FindingDraft {
            kind: "hardcoded_credential",
            severity: "high",
            line: Some(line),
            detector: Some(det.to_string()),
            name: None,
            message: format!("possible hardcoded credential ({det})"),
        });
    }
    a
}

static GHA_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{\{\s*(secrets|vars)\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}").unwrap()
});

fn analyze_workflow(content: &str) -> Analysis {
    let mut a = Analysis::default();
    for (i, l) in content.lines().enumerate() {
        for c in GHA_SECRET.captures_iter(l) {
            let ctx = if &c[1] == "secrets" {
                "github-actions-secret"
            } else {
                "github-actions-variable"
            };
            a.items
                .push(item(&c[2], Some(i + 1), Role::Declaration, None, Some(ctx)));
        }
    }
    for (det, line) in detect_in_text(content) {
        a.findings.push(FindingDraft {
            kind: "hardcoded_credential",
            severity: "high",
            line: Some(line),
            detector: Some(det.to_string()),
            name: None,
            message: format!("possible hardcoded credential in workflow ({det})"),
        });
    }
    a
}

fn analyze_wrangler(file_name: &str, content: &str) -> Analysis {
    let mut a = Analysis::default();
    let doc: Option<serde_json::Value> = if file_name.ends_with(".toml") {
        toml::from_str::<toml::Value>(content)
            .ok()
            .and_then(|t| serde_json::to_value(t).ok())
    } else {
        serde_json::from_str(&strip_jsonc(content)).ok()
    };
    let Some(doc) = doc else { return a };
    let mut scopes: Vec<(Option<String>, &serde_json::Value)> = vec![(None, &doc)];
    if let Some(envs) = doc.get("env").and_then(|e| e.as_object()) {
        for (n, v) in envs {
            scopes.push((Some(crate::registry::model::normalize_env(n)), v));
        }
    }
    for (env, scope) in scopes {
        if let Some(vars) = scope.get("vars").and_then(|v| v.as_object()) {
            for (k, v) in vars {
                let mut it = item(
                    k,
                    line_of(content, k),
                    Role::Definition,
                    scalar_string(v),
                    Some("cloudflare-var"),
                );
                it.environment = env.clone();
                a.items.push(it);
            }
        }
        for (field, ctx, key) in [
            ("kv_namespaces", "cloudflare-binding:kv", "binding"),
            ("d1_databases", "cloudflare-binding:d1", "binding"),
            ("r2_buckets", "cloudflare-binding:r2", "binding"),
            ("services", "cloudflare-binding:service", "binding"),
            ("queues", "cloudflare-binding:queue", "binding"),
            ("hyperdrive", "cloudflare-binding:hyperdrive", "binding"),
        ] {
            if let Some(list) = scope.get(field).and_then(|v| v.as_array()) {
                for b in list {
                    if let Some(n) = b.get(key).and_then(|x| x.as_str()) {
                        let mut it =
                            item(n, line_of(content, n), Role::Declaration, None, Some(ctx));
                        it.environment = env.clone();
                        a.items.push(it);
                    }
                }
            }
        }
        // Newer wrangler: secrets.required = ["NAME", ...]
        if let Some(req) = scope
            .get("secrets")
            .and_then(|s| s.get("required"))
            .and_then(|r| r.as_array())
        {
            for n in req.iter().filter_map(|x| x.as_str()) {
                let mut it = item(
                    n,
                    line_of(content, n),
                    Role::Requirement,
                    None,
                    Some("cloudflare-secret"),
                );
                it.environment = env.clone();
                a.items.push(it);
            }
        }
    }
    a
}

static JS_ENV: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)",
        r#"process\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"#,
        r"import\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)",
        r#"Deno\.env\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"#,
        r"Bun\.env\.([A-Za-z_][A-Za-z0-9_]*)",
    ]
    .iter()
    .map(|r| Regex::new(r).unwrap())
    .collect()
});
static PY_ENV: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"os\.environ\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"#,
        r#"os\.environ\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"#,
        r#"os\.getenv\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"#,
        r#"env\(\s*['"]([A-Z_][A-Z0-9_]*)['"]"#,
    ]
    .iter()
    .map(|r| Regex::new(r).unwrap())
    .collect()
});
static RS_ENV: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"env::var(?:_os)?\(\s*"([A-Za-z_][A-Za-z0-9_]*)""#,
        r#"(?:option_)?env!\(\s*"([A-Za-z_][A-Za-z0-9_]*)""#,
    ]
    .iter()
    .map(|r| Regex::new(r).unwrap())
    .collect()
});
static SH_ENV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{?([A-Z][A-Z0-9_]{2,})").unwrap());
static CDK_SSM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"StringParameter\.(?:valueForStringParameter|valueFromLookup|valueForSecureStringParameter|fromStringParameterName|fromSecureStringParameterAttributes|fromStringParameterAttributes)\([^,]+,\s*(?:\{\s*parameterName:\s*)?['"`]([^'"`]+)['"`]"#).unwrap()
});
static CDK_SM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"Secret\.(?:fromSecretNameV2|fromSecretName|fromSecretPartialArn|fromSecretCompleteArn)\([^,]+,\s*[^,]+,\s*['"`]([^'"`]+)['"`]|secretName:\s*['"`]([^'"`]+)['"`]"#).unwrap()
});

const SHELL_BUILTINS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "SHELL",
    "PWD",
    "OLDPWD",
    "TERM",
    "LANG",
    "TMPDIR",
    "IFS",
    "PS1",
    "HOSTNAME",
    "UID",
    "EUID",
    "RANDOM",
    "LINENO",
    "SECONDS",
    "BASH_SOURCE",
    "BASH",
    "FUNCNAME",
    "OSTYPE",
    "PPID",
    "SHLVL",
    "EDITOR",
    "CI",
    "PIPESTATUS",
];

fn analyze_source(file_name: &str, content: &str) -> Analysis {
    let mut a = Analysis::default();
    let ext = file_name.rsplit('.').next().unwrap_or("");
    let (lang, regs): (&str, Option<&Vec<Regex>>) = match ext {
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "cts" => ("js", Some(&JS_ENV)),
        "py" => ("python", Some(&PY_ENV)),
        "rs" => ("rust", Some(&RS_ENV)),
        "sh" | "bash" | "zsh" => ("shell", None),
        _ => ("other", None),
    };
    let ctx = format!("code:{lang}");
    let mut seen = std::collections::HashSet::new();
    for (i, l) in content.lines().enumerate() {
        if l.len() > 4096 {
            continue;
        }
        if let Some(regs) = regs {
            for r in regs {
                for c in r.captures_iter(l) {
                    let n = c.get(1).unwrap().as_str();
                    if seen.insert((n.to_string(), i)) {
                        a.items
                            .push(item(n, Some(i + 1), Role::Reference, None, Some(&ctx)));
                    }
                }
            }
        }
        if lang == "shell" && !l.trim_start().starts_with('#') {
            for c in SH_ENV.captures_iter(l) {
                let n = &c[1];
                if !SHELL_BUILTINS.contains(&n) && seen.insert((n.to_string(), i)) {
                    a.items
                        .push(item(n, Some(i + 1), Role::Reference, None, Some(&ctx)));
                }
            }
        }
        if lang == "js" && content.contains("aws-cdk-lib") {
            a.kind_override = Some(FileKind::Cdk);
            if let Some(c) = CDK_SSM.captures(l) {
                a.items.push(item(
                    &c[1],
                    Some(i + 1),
                    Role::Reference,
                    None,
                    Some("aws-ssm"),
                ));
            }
            if let Some(c) = CDK_SM.captures(l) {
                let n = c.get(1).or_else(|| c.get(2)).unwrap().as_str();
                a.items.push(item(
                    n,
                    Some(i + 1),
                    Role::Reference,
                    None,
                    Some("aws-secretsmanager"),
                ));
            }
        }
    }
    for (det, line) in detect_in_text(content) {
        a.findings.push(FindingDraft {
            kind: "hardcoded_credential",
            severity: "high",
            line: Some(line),
            detector: Some(det.to_string()),
            name: None,
            message: format!("possible hardcoded credential ({det})"),
        });
    }
    a
}

fn analyze_config(file_name: &str, content: &str) -> Analysis {
    let mut a = Analysis::default();
    // SOPS-encrypted structured files: keys are cleartext, values ENC[...]
    let doc: Option<serde_json::Value> = if file_name.ends_with(".json") {
        serde_json::from_str(content).ok()
    } else if file_name.ends_with(".yaml") || file_name.ends_with(".yml") {
        yaml_value(content)
    } else {
        None
    };
    if let Some(d) = &doc
        && d.get("sops")
            .map(|s| s.get("mac").is_some())
            .unwrap_or(false)
    {
        a.encrypted = true;
        a.kind_override = Some(FileKind::Sops);
        if let Some(obj) = d.as_object() {
            for (k, v) in obj.iter().filter(|(k, _)| k.as_str() != "sops") {
                let val = scalar_string(v);
                a.items.push(item(
                    k,
                    line_of(content, k),
                    Role::Definition,
                    val,
                    Some("sops"),
                ));
            }
        }
        return a;
    }
    for (det, line) in detect_in_text(content) {
        a.findings.push(FindingDraft {
            kind: "hardcoded_credential",
            severity: "high",
            line: Some(line),
            detector: Some(det.to_string()),
            name: None,
            message: format!("possible hardcoded credential ({det})"),
        });
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    fn names(a: &Analysis) -> Vec<String> {
        a.items.iter().map(|i| i.name.clone()).collect()
    }
    #[test]
    fn compose_env_map_and_list() {
        let c = "services:\n  api:\n    environment:\n      DB_URL: ${DATABASE_URL}\n      PORT: 8080\n  web:\n    environment:\n      - NODE_ENV=production\n      - SECRET_KEY\n";
        let a = analyze(FileKind::Compose, "docker-compose.yml", c);
        let n = names(&a);
        assert!(
            n.contains(&"DB_URL".into())
                && n.contains(&"DATABASE_URL".into())
                && n.contains(&"SECRET_KEY".into())
        );
    }
    #[test]
    fn mcp_literal_credential_flagged() {
        let c = r#"{"mcpServers":{"gh":{"command":"x","env":{"GITHUB_TOKEN":"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}},"ok":{"env":{"K":"${K}"}}}}"#;
        let a = analyze(FileKind::McpConfig, ".mcp.json", c);
        assert_eq!(a.findings.len(), 1);
        assert!(names(&a).contains(&"GITHUB_TOKEN".into()));
    }
    #[test]
    fn terraform_blocks() {
        let c = r#"
variable "db_password" { sensitive = true }
data "aws_ssm_parameter" "k" { name = "/proxima/prod/api/key" }
resource "aws_secretsmanager_secret" "s" { name = "proxima/prod/db" }
resource "github_actions_secret" "g" {
  repository  = "r"
  secret_name = "DEPLOY_KEY"
}
"#;
        let a = analyze(FileKind::Terraform, "main.tf", c);
        let n = names(&a);
        assert_eq!(
            n,
            vec![
                "db_password",
                "/proxima/prod/api/key",
                "proxima/prod/db",
                "DEPLOY_KEY"
            ]
        );
    }
    #[test]
    fn source_refs_multi_language() {
        let js = analyze(
            FileKind::Source,
            "a.ts",
            "const k = process.env.GEMINI_API_KEY; const d = process.env['DATABASE_URL'];",
        );
        assert_eq!(names(&js), vec!["GEMINI_API_KEY", "DATABASE_URL"]);
        let py = analyze(
            FileKind::Source,
            "a.py",
            "x = os.getenv('A')\ny = os.environ['B']\n",
        );
        assert_eq!(names(&py), vec!["A", "B"]);
        let rs = analyze(
            FileKind::Source,
            "a.rs",
            "let x = std::env::var(\"RUST_KEY\");",
        );
        assert_eq!(names(&rs), vec!["RUST_KEY"]);
        let sh = analyze(
            FileKind::Source,
            "a.sh",
            "echo $HOME ${API_TOKEN}\n# $IGNORED_X\n",
        );
        assert_eq!(names(&sh), vec!["API_TOKEN"]);
    }
    #[test]
    fn cdk_refs() {
        let ts = "import * as cdk from 'aws-cdk-lib';\nconst p = ssm.StringParameter.valueForStringParameter(this, '/app/dev/key');\nconst s = sm.Secret.fromSecretNameV2(this, 'Id', 'app/dev/db');\n";
        let a = analyze(FileKind::Source, "stack.ts", ts);
        assert_eq!(names(&a), vec!["/app/dev/key", "app/dev/db"]);
        assert_eq!(a.kind_override, Some(FileKind::Cdk));
    }
    #[test]
    fn workflow_and_wrangler() {
        let w = analyze(
            FileKind::Workflow,
            "ci.yml",
            "env:\n  T: ${{ secrets.NPM_TOKEN }}\n  V: ${{ vars.REGION }}\n",
        );
        assert_eq!(names(&w), vec!["NPM_TOKEN", "REGION"]);
        let wr = analyze(
            FileKind::Wrangler,
            "wrangler.toml",
            "name='w'\n[vars]\nAPI_BASE='https://x'\n[[kv_namespaces]]\nbinding='CACHE'\nid='1'\n[env.production.vars]\nAPI_BASE='https://y'\n",
        );
        assert_eq!(names(&wr), vec!["API_BASE", "CACHE", "API_BASE"]);
        assert_eq!(wr.items[2].environment.as_deref(), Some("production"));
    }
    #[test]
    fn sops_yaml_detected() {
        let c =
            "api_key: ENC[AES256_GCM,data:xx,type:str]\nsops:\n  mac: ENC[x]\n  version: 3.9.0\n";
        let a = analyze(FileKind::Config, "secrets.enc.yaml", c);
        assert!(a.encrypted);
        assert_eq!(names(&a), vec!["api_key"]);
    }
    #[test]
    fn jsonc_strip() {
        assert_eq!(strip_jsonc("{\"a\":\"//x\" // c\n}"), "{\"a\":\"//x\" \n}");
    }
}
