//! The small input rules Studio 2.1.0 applied in its forms, kept identical.

/// Default namespace for an import: the project name, sanitized (`[^a-z0-9_.-]` → `-`).
pub fn namespace_for(project: Option<&str>) -> String {
    let p = project.unwrap_or("").to_lowercase();
    let s: String = p
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if s.trim_matches('-').is_empty() {
        "app".into()
    } else {
        s
    }
}

/// Environment guessed from a dotenv file name, as Studio 2.1.0 did: `.env.dev`/`.env.local`
/// → development, `.env.prod` → production, `.env.stage` → staging, `.env.<other>` → other,
/// `.env` → development.
pub fn environment_for(file: &str) -> String {
    let name = file.rsplit('/').next().unwrap_or(file).to_lowercase();
    let suffix: String = name
        .strip_prefix(".env.")
        .unwrap_or("")
        .chars()
        .take_while(|c| c.is_ascii_lowercase())
        .collect();
    match suffix.as_str() {
        "" | "dev" | "local" => "development".into(),
        "prod" => "production".into(),
        "stage" => "staging".into(),
        other => other.into(),
    }
}

/// A finding whose file can be imported (a dotenv file).
pub fn is_dotenv(file: &str) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file);
    name.starts_with(".env")
}

/// Turn what the owner typed into a reference search (`aegis://a/b:c` → `a b c`).
pub fn ref_query(typed: &str) -> Option<String> {
    let q = typed
        .trim()
        .trim_start_matches("aegis://")
        .replace(['/', ':'], " ");
    let q = q.trim().to_string();
    (q.chars().count() >= 2).then_some(q)
}

/// The namespace and environment of a reference (`aegis://a/dev/k` → `a`, `development`).
pub fn ref_scope(reference: &str) -> Option<(String, String)> {
    let r = aegis_core::manifest::parse_ref(reference).ok()?;
    Some((r.namespace, r.environment))
}

/// Provider names: `[a-z0-9_-]{1,64}`.
pub fn provider_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Approval lifetimes offered for an agent request: (label, seconds). 1 h is the default.
pub const TTLS: &[(&str, i64)] = &[
    ("15 minutes", 900),
    ("1 hour", 3600),
    ("8 hours", 28_800),
    ("1 day", 86_400),
];
pub const DEFAULT_TTL: usize = 1;

/// Secret types the core accepts (`aegis_core::secret_type`).
pub const SECRET_TYPES: &[&str] = &[
    "generic",
    "api_key",
    "token",
    "password",
    "connection_string",
    "service_account_json",
    "certificate",
    "private_key",
    "file",
];

/// Types entered from a file rather than typed.
pub fn is_file_type(t: &str) -> bool {
    matches!(
        t,
        "certificate" | "private_key" | "file" | "service_account_json"
    )
}

/// Destination kinds Studio can write to (ADR 0021).
pub const WRITABLE_KINDS: &[&str] = &["aws-ssm", "aws-secrets-manager", "github", "cloudflare"];

/// `/Users/x/code` → `~/code` for display.
pub fn short_path(p: &str) -> String {
    match std::env::var("HOME") {
        Ok(h) if !h.is_empty() && p.starts_with(&h) => format!("~{}", &p[h.len()..]),
        _ => p.to_string(),
    }
}

/// An absolute path, as the core requires for every path Studio sends.
pub fn absolute(p: &str) -> Result<String, String> {
    let p = p.trim();
    let expanded = match (p.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(h)) => format!("{h}/{rest}"),
        _ => p.to_string(),
    };
    if std::path::Path::new(&expanded).is_absolute() {
        Ok(expanded)
    } else {
        Err("give an absolute path".into())
    }
}

/// Read a policy file the owner picked (≤1 MiB, regular file) so it can be sent as content:
/// on the owner plane the custodian cannot read files in the owner's home.
pub fn read_policy(path: &str) -> Result<String, String> {
    let p = std::path::Path::new(path);
    let m = std::fs::metadata(p).map_err(|_| format!("cannot read {path}"))?;
    if !m.is_file() || m.len() > 1024 * 1024 {
        return Err(format!("{path} is not a regular file under 1 MiB"));
    }
    std::fs::read_to_string(p).map_err(|_| format!("cannot read {path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces() {
        assert_eq!(namespace_for(Some("acme-billing")), "acme-billing");
        assert_eq!(namespace_for(Some("My App")), "my-app");
        assert_eq!(namespace_for(None), "app");
        assert_eq!(namespace_for(Some("###")), "app");
    }

    #[test]
    fn environments() {
        assert_eq!(environment_for("/x/.env.prod"), "production");
        assert_eq!(environment_for("/x/.env.production"), "production");
        assert_eq!(environment_for(".env.stage"), "staging");
        assert_eq!(environment_for(".env.staging"), "staging");
        assert_eq!(environment_for(".env.local"), "development");
        assert_eq!(environment_for(".env.test"), "test");
        assert_eq!(environment_for(".env"), "development");
        assert!(is_dotenv("/a/.env.dev") && !is_dotenv("/a/config.yaml"));
    }

    #[test]
    fn queries_and_names() {
        assert_eq!(
            ref_query("aegis://shared/dev:llm").as_deref(),
            Some("shared dev llm")
        );
        assert_eq!(ref_query("a"), None);
        assert!(provider_name_ok("bao_lab-1"));
        assert!(
            !provider_name_ok("Bao") && !provider_name_ok("") && !provider_name_ok(&"a".repeat(65))
        );
    }

    #[test]
    fn paths() {
        assert!(absolute("relative").is_err());
        assert_eq!(absolute("/tmp").unwrap(), "/tmp");
        assert!(read_policy("/").is_err());
    }
}
