//! Classification of configuration entries by name and (transiently) by value shape,
//! plus high-confidence credential detectors. Nothing here stores or returns values.

use crate::registry::model::{Classification, ValueKind};
use regex::Regex;
use std::sync::LazyLock;

pub struct Detector {
    pub id: &'static str,
    pub re: Regex,
}

pub static DETECTORS: LazyLock<Vec<Detector>> = LazyLock::new(|| {
    let d = |id, re: &str| Detector {
        id,
        re: Regex::new(re).expect("detector regex"),
    };
    vec![
        d("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        d("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        d(
            "github-fine-grained-pat",
            r"\bgithub_pat_[A-Za-z0-9_]{60,}\b",
        ),
        d("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        d(
            "stripe-secret-key",
            r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}",
        ),
        d("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        d("anthropic-api-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
        d(
            "openai-api-key",
            r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}",
        ),
        d("private-key", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
        d("age-identity", r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{20,}"),
        d(
            "jwt",
            r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        ),
        d(
            "url-with-password",
            r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,20}://[^/\s:@'\x22]{1,64}:[^/\s@'\x22]{1,128}@[^\s'\x22]+",
        ),
        d(
            "sendgrid-api-key",
            r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}",
        ),
        d("aegis-canary", r"\bAEGIS-CANARY-[A-Za-z0-9]{8,}"),
    ]
});

/// Every detector match in `text`, with no length cut-off (output guards: unlike source
/// files, a payload's single long line is exactly where a leak would be).
pub fn detect_all(text: &str) -> Vec<&'static str> {
    let mut out = vec![];
    for d in DETECTORS.iter() {
        if d.re.is_match(text) && !out.contains(&d.id) {
            if d.id == "url-with-password" && (text.contains("${") || text.contains("{{")) {
                continue;
            }
            out.push(d.id);
        }
    }
    out
}

/// First detector that matches `value`.
pub fn detect(value: &str) -> Option<&'static str> {
    if value.len() < 8 {
        return None;
    }
    DETECTORS
        .iter()
        .find(|d| d.re.is_match(value))
        .map(|d| d.id)
}

/// All detector matches in a text, as (detector id, 1-based line).
pub fn detect_in_text(text: &str) -> Vec<(&'static str, usize)> {
    let mut out = vec![];
    for (i, line) in text.lines().enumerate() {
        if line.len() > 4096 {
            continue; // minified bundles: skip, too noisy
        }
        for d in DETECTORS.iter() {
            if d.re.is_match(line) {
                // url-with-password on a line that interpolates its password is not a leak
                if d.id == "url-with-password" && (line.contains("${") || line.contains("{{")) {
                    continue;
                }
                out.push((d.id, i + 1));
                break;
            }
        }
    }
    out
}

static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:<[^>]*>|\[[^\]]*\]|changeme|change[-_]me|replace[-_]?me|todo|tbd|xxx+|x{4,}.*|\*{3,}|dummy|example|placeholder|none|null|nil|your[-_ ].*|.*[-_]here|sk-\.\.\.|\.\.\.|secret|password|test|fake.*|insert[-_ ].*)$").unwrap()
});

static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:aegis://|op://|bao://|vault:|sops://|arn:aws:(?:secretsmanager|ssm):|ssm:/|\{\{resolve:|\$\{\{\s*(?:secrets|vars)\.)").unwrap()
});

pub fn value_kind(v: &str) -> ValueKind {
    let t = v.trim();
    if t.is_empty() {
        ValueKind::Empty
    } else if t.starts_with("ENC[") {
        ValueKind::Encrypted
    } else if REFERENCE.is_match(t) {
        ValueKind::Reference
    } else if PLACEHOLDER.is_match(t) {
        ValueKind::Placeholder
    } else if t.contains("${")
        || (t.starts_with('$')
            && t.len() > 1
            && t[1..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_'))
    {
        ValueKind::Interpolated
    } else {
        ValueKind::Literal
    }
}

static CREDENTIAL_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:SECRET|TOKEN|PASSWORD|PASSWD|_PWD$|^PWD_|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?$|SIGNING_?KEY|ENCRYPTION_?KEY|MASTER_?KEY|_SALT$|_DSN$|^DSN$|SERVICE_ACCOUNT|_KEY$|AUTH_KEY|BEARER|WEBHOOK_SECRET|_PASS$|CLIENT_SECRET|CONNECTION_STRING)").unwrap()
});

static CONNECTION_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:DATABASE_URL|_DB_URL$|POSTGRES(?:QL)?_URL|MYSQL_URL|REDIS_URL|MONGO(?:DB)?_URI|MONGO(?:DB)?_URL|AMQP_URL|RABBITMQ_URL|_URI$|ELASTICSEARCH_URL|KAFKA_.*URL|SMTP_URL)").unwrap()
});

static PUBLIC_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:NODE_ENV|APP_ENV|ENV|ENVIRONMENT|PORT|HOST|HOSTNAME|LOG_LEVEL|LOGLEVEL|DEBUG|TZ|LANG|RUST_LOG|PYTHONPATH|NEXT_PUBLIC_.*|VITE_.*|PUBLIC_.*|REACT_APP_.*|EXPO_PUBLIC_.*|NUXT_PUBLIC_.*|.*_(?:ENABLED|DISABLED|REGION|HOST|PORT|TIMEOUT|VERSION|LEVEL|MODE|ENV|NAME|BUCKET|PATH|DIR|SIZE|LIMIT|COUNT|TTL|MS|SECONDS|ENDPOINT|URL|BASE_URL|DOMAIN|ORIGIN|ORIGINS|FLAG|MODEL))$").unwrap()
});

static IDENTIFIER_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:_ID$|_ACCOUNT$|_USER$|_USERNAME$|_EMAIL$|_TENANT$|_ORG$)").unwrap()
});

/// Classify a configuration entry. `value` is optional (requirements have none).
pub fn classify(
    name: &str,
    value: Option<&str>,
) -> (Classification, ValueKind, Option<&'static str>) {
    let vk = value.map(value_kind).unwrap_or(ValueKind::Empty);
    if vk == ValueKind::Reference {
        return (Classification::Reference, vk, None);
    }
    let detector = match (value, vk) {
        (Some(v), ValueKind::Literal) => detect(v),
        _ => None,
    };
    if detector.is_some() {
        return (Classification::Credential, vk, detector);
    }
    if CREDENTIAL_NAME.is_match(name) {
        return (Classification::Credential, vk, None);
    }
    if CONNECTION_NAME.is_match(name) {
        return (Classification::Sensitive, vk, None);
    }
    if PUBLIC_NAME.is_match(name) {
        return (Classification::Public, vk, None);
    }
    if let Some(v) = value {
        let t = v.trim();
        if vk == ValueKind::Literal
            && (t.parse::<f64>().is_ok()
                || matches!(
                    t.to_ascii_lowercase().as_str(),
                    "true" | "false" | "yes" | "no" | "on" | "off"
                ))
        {
            return (Classification::Public, vk, None);
        }
    }
    if IDENTIFIER_NAME.is_match(name) {
        return (Classification::Sensitive, vk, None);
    }
    (Classification::Unclassified, vk, None)
}

pub fn length_class(v: &str) -> &'static str {
    match v.len() {
        0 => "0",
        1..=8 => "1-8",
        9..=32 => "9-32",
        33..=128 => "33-128",
        _ => ">128",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifies() {
        assert_eq!(
            classify(
                "GEMINI_API_KEY",
                Some("AIzaSyD-FAKEFAKEFAKEFAKEFAKEFAKEFAKE1234")
            )
            .0,
            Classification::Credential
        );
        assert_eq!(
            classify("NODE_ENV", Some("development")).0,
            Classification::Public
        );
        assert_eq!(
            classify("DATABASE_URL", Some("postgres://u:p4ss@db:5432/x")).0,
            Classification::Credential
        );
        assert_eq!(
            classify("DATABASE_URL", Some("postgres://db:5432/x")).0,
            Classification::Sensitive
        );
        assert_eq!(
            classify("X", Some("aegis://shared/dev/x")).0,
            Classification::Reference
        );
        assert_eq!(
            classify("FEATURE_THING", Some("hello")).0,
            Classification::Unclassified
        );
        assert_eq!(classify("WORKERS", Some("4")).0, Classification::Public);
        assert_eq!(value_kind("your-api-key-here"), ValueKind::Placeholder);
        assert_eq!(value_kind("${OTHER}"), ValueKind::Interpolated);
        assert_eq!(value_kind("ENC[AES256_GCM,data:abc]"), ValueKind::Encrypted);
    }
    #[test]
    fn detectors_find_known_shapes() {
        assert_eq!(detect("AKIAABCDEFGHIJKLMNOP"), Some("aws-access-key-id"));
        assert_eq!(
            detect("ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            Some("github-token")
        );
        assert_eq!(detect("AEGIS-CANARY-abc12345"), Some("aegis-canary"));
        assert_eq!(detect("hello world"), None);
        let hits = detect_in_text("const k = 'sk_live_abcdefghijklmnop1234';\nok\n");
        assert_eq!(hits, vec![("stripe-secret-key", 1)]);
    }
}
