//! Provider Adapters (docs/adapters.md).
//!
//! Every adapter declares its real capabilities; nothing is simulated. In v1 all remote
//! adapters are **read-only**: no remote writes, rotations or deletions are implemented
//! (OpenBao lease revocation is the only remote mutation, for dynamic credentials AEGIS
//! itself obtained).

#[cfg(feature = "aws")]
pub mod aws;
#[cfg(feature = "remote")]
pub mod http;
#[cfg(feature = "remote")]
pub mod leases;
pub mod local;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

use crate::error::{Error, Result};
use crate::registry::Registry;
use crate::registry::model::normalize_env;
use crate::secret::SecretValue;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ProviderConfig {
    Dotenv {
        path: String,
    },
    Sops {
        path: String,
    },
    AwsSsm {
        #[serde(default)]
        profile: Option<String>,
        region: String,
        path_prefix: String,
        #[serde(default)]
        endpoint_url: Option<String>,
    },
    AwsSecretsManager {
        #[serde(default)]
        profile: Option<String>,
        region: String,
        #[serde(default)]
        name_prefix: Option<String>,
        #[serde(default)]
        endpoint_url: Option<String>,
    },
    Github {
        owner: String,
        #[serde(default)]
        repo: Option<String>,
        #[serde(default)]
        api_base: Option<String>,
        #[serde(default)]
        token_env: Option<String>,
    },
    Cloudflare {
        account_id: String,
        #[serde(default)]
        api_base: Option<String>,
        #[serde(default)]
        token_env: Option<String>,
        #[serde(default)]
        scripts: Vec<String>,
    },
    Openbao {
        address: String,
        #[serde(default = "default_mount")]
        mount: String,
        #[serde(default)]
        path_prefix: String,
        #[serde(default)]
        token_env: Option<String>,
        #[serde(default)]
        namespace: Option<String>,
    },
}

fn default_mount() -> String {
    "secret".into()
}

impl ProviderConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Dotenv { .. } => "dotenv",
            Self::Sops { .. } => "sops",
            Self::AwsSsm { .. } => "aws-ssm",
            Self::AwsSecretsManager { .. } => "aws-secrets-manager",
            Self::Github { .. } => "github",
            Self::Cloudflare { .. } => "cloudflare",
            Self::Openbao { .. } => "openbao",
        }
    }

    pub fn validate(&self) -> Result<()> {
        let check_url = |u: &str| -> Result<()> {
            let p = url::Url::parse(u).map_err(|_| Error::invalid(format!("invalid URL '{u}'")))?;
            let loopback = matches!(
                p.host_str(),
                Some("127.0.0.1") | Some("localhost") | Some("[::1]")
            );
            if p.scheme() != "https" && !(p.scheme() == "http" && loopback) {
                return Err(Error::invalid(
                    "provider endpoints must use https (http only for loopback test servers)",
                ));
            }
            if !p.username().is_empty() || p.password().is_some() {
                return Err(Error::invalid("provider URLs must not embed credentials"));
            }
            Ok(())
        };
        match self {
            Self::AwsSsm {
                endpoint_url: Some(u),
                ..
            }
            | Self::AwsSecretsManager {
                endpoint_url: Some(u),
                ..
            } => check_url(u)?,
            Self::Github {
                api_base: Some(u), ..
            }
            | Self::Cloudflare {
                api_base: Some(u), ..
            } => check_url(u)?,
            Self::Openbao { address, .. } => check_url(address)?,
            _ => {}
        }
        for env in [self.token_env()].into_iter().flatten() {
            if !crate::discovery::dotenv::is_valid_key(env) {
                return Err(Error::invalid(
                    "token_env must be an environment variable name",
                ));
            }
        }
        Ok(())
    }

    pub fn token_env(&self) -> Option<&str> {
        match self {
            Self::Github { token_env, .. } => Some(token_env.as_deref().unwrap_or("GITHUB_TOKEN")),
            Self::Cloudflare { token_env, .. } => {
                Some(token_env.as_deref().unwrap_or("CLOUDFLARE_API_TOKEN"))
            }
            Self::Openbao { token_env, .. } => Some(token_env.as_deref().unwrap_or("BAO_TOKEN")),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub struct Capabilities {
    pub discovery: bool,
    pub list_metadata: bool,
    pub read: bool,
    pub write: bool,
    pub rotate: bool,
    pub dynamic_credentials: bool,
    pub revoke: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilityReport {
    pub kind: &'static str,
    pub capabilities: Capabilities,
    pub notes: Vec<&'static str>,
}

pub fn capabilities(kind: &str) -> CapabilityReport {
    let c = |discovery, list_metadata, read, dynamic_credentials, revoke| Capabilities {
        discovery,
        list_metadata,
        read,
        write: false,
        rotate: false,
        dynamic_credentials,
        revoke,
    };
    match kind {
        "dotenv" => CapabilityReport {
            kind: "dotenv",
            capabilities: c(true, true, true, false, false),
            notes: vec!["local files; import never deletes the original"],
        },
        "aegis-vault" => CapabilityReport {
            kind: "aegis-vault",
            capabilities: Capabilities {
                write: true,
                ..c(true, true, true, false, false)
            },
            notes: vec!["local age-encrypted vault; versions are append-only"],
        },
        "sops" => CapabilityReport {
            kind: "sops",
            capabilities: c(true, true, local::sops_available(), false, false),
            notes: vec![
                "keys are listed without decrypting",
                "read requires the `sops` binary and access to its keys",
            ],
        },
        "aws-ssm" => CapabilityReport {
            kind: "aws-ssm",
            capabilities: Capabilities {
                write: cfg!(feature = "aws"),
                ..c(true, true, cfg!(feature = "aws"), false, false)
            },
            notes: vec![
                "DescribeParameters for metadata (no decryption)",
                "GetParameter WithDecryption only on authorized read",
                "destinations: PutParameter SecureString (`aegis sync apply`)",
            ],
        },
        "aws-secrets-manager" => CapabilityReport {
            kind: "aws-secrets-manager",
            capabilities: Capabilities {
                write: cfg!(feature = "aws"),
                ..c(true, true, cfg!(feature = "aws"), false, false)
            },
            notes: vec![
                "ListSecrets for metadata",
                "GetSecretValue only on authorized read",
                "destinations: PutSecretValue, CreateSecret when missing (`aegis sync apply`)",
                "rotation is AWS-managed; AEGIS does not trigger it",
            ],
        },
        "github" => CapabilityReport {
            kind: "github",
            capabilities: Capabilities {
                write: true,
                ..c(true, true, false, false, false)
            },
            notes: vec![
                "Actions secrets are write-only: GitHub's API never returns secret values",
                "destinations: repository and environment secrets, sealed to the repository key",
                "variables are readable but are not secrets",
            ],
        },
        "cloudflare" => CapabilityReport {
            kind: "cloudflare",
            capabilities: Capabilities {
                write: true,
                ..c(true, true, false, false, false)
            },
            notes: vec![
                "Worker secrets are write-only: names and binding types only",
                "destinations: Worker secrets (secret_text)",
                "plain-text vars are readable metadata",
            ],
        },
        "openbao" => CapabilityReport {
            kind: "openbao",
            capabilities: c(true, true, true, true, true),
            notes: vec![
                "KV v2 metadata listing and authorized reads",
                "dynamic credentials via secret engines; AEGIS revokes only leases it obtained",
            ],
        },
        _ => CapabilityReport {
            kind: "unknown",
            capabilities: c(false, false, false, false, false),
            notes: vec![],
        },
    }
}

/// Metadata about a remote/local item. Never carries values.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ItemMeta {
    pub external_id: String,
    pub name: String,
    pub item_kind: String,
    pub environment: Option<String>,
    pub value_readable: bool,
    pub updated_at: Option<String>,
    pub detail: Option<String>,
}

pub fn infer_env(path: &str) -> Option<String> {
    for seg in path.split(['/', ':', '.', '_', '-']) {
        let n = normalize_env(seg);
        if matches!(
            n.as_str(),
            "development" | "production" | "staging" | "test"
        ) {
            return Some(n);
        }
    }
    None
}

// ---------------------------------------------------------------- registry storage

#[derive(Debug, Clone, Serialize)]
pub struct ProviderInfo {
    pub name: String,
    pub kind: String,
    pub config: serde_json::Value,
    pub status: String,
    pub last_checked: Option<String>,
    pub last_error: Option<String>,
    pub items: i64,
    pub capabilities: CapabilityReport,
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub fn add(reg: &Registry, name: &str, cfg: &ProviderConfig) -> Result<()> {
    if !valid_name(name) {
        return Err(Error::invalid("provider name must match [a-z0-9_-]{1,64}"));
    }
    cfg.validate()?;
    // Never replace a provider in place: refs linked to it would silently start resolving
    // against another endpoint (and its token variable).
    let exists: bool = reg
        .conn
        .query_row("SELECT 1 FROM providers WHERE name=?1", [name], |_| {
            Ok(true)
        })
        .optional()?
        .unwrap_or(false);
    if exists {
        return Err(Error::conflict(format!("provider '{name}' already exists"))
            .with_hint(format!("remove it first: aegis providers remove {name}")));
    }
    reg.conn.execute(
        "INSERT INTO providers(name, kind, config, status, added_at) VALUES(?1,?2,?3,'unknown',?4)",
        params![
            name,
            cfg.kind(),
            serde_json::to_string(cfg)?,
            crate::paths::now_rfc3339()
        ],
    )?;
    Ok(())
}

pub fn get(reg: &Registry, name: &str) -> Result<ProviderConfig> {
    let s: String = reg
        .conn
        .query_row("SELECT config FROM providers WHERE name=?1", [name], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| Error::not_found(format!("provider '{name}' not configured")))?;
    Ok(serde_json::from_str(&s)?)
}

pub fn remove(reg: &Registry, name: &str) -> Result<bool> {
    reg.conn
        .execute("DELETE FROM secrets WHERE provider=?1", [name])?;
    Ok(reg
        .conn
        .execute("DELETE FROM providers WHERE name=?1", [name])?
        > 0)
}

pub fn list(reg: &Registry) -> Result<Vec<ProviderInfo>> {
    let mut st = reg.conn.prepare(
        "SELECT p.name, p.kind, p.config, p.status, p.last_checked, p.last_error, (SELECT COUNT(*) FROM secrets s WHERE s.provider=p.name) FROM providers p ORDER BY p.name",
    )?;
    let rows = st.query_map([], |r| {
        let kind: String = r.get(1)?;
        let cfg: String = r.get(2)?;
        Ok(ProviderInfo {
            name: r.get(0)?,
            capabilities: capabilities(&kind),
            kind,
            config: serde_json::from_str(&cfg).unwrap_or(serde_json::Value::Null),
            status: r.get(3)?,
            last_checked: r.get(4)?,
            last_error: r.get(5)?,
            items: r.get(6)?,
        })
    })?;
    let mut v: Vec<ProviderInfo> = rows.collect::<rusqlite::Result<_>>()?;
    // the local vault is always present
    let n: i64 = reg.conn.query_row(
        "SELECT COUNT(*) FROM secrets WHERE provider='aegis-vault'",
        [],
        |r| r.get(0),
    )?;
    v.insert(
        0,
        ProviderInfo {
            name: "aegis-vault".into(),
            kind: "aegis-vault".into(),
            config: serde_json::json!({}),
            status: "ok".into(),
            last_checked: None,
            last_error: None,
            items: n,
            capabilities: capabilities("aegis-vault"),
        },
    );
    Ok(v)
}

/// Store a listing result: upsert items as registry secrets with provider provenance,
/// remove items no longer reported.
pub fn store_listing(
    reg: &Registry,
    name: &str,
    cfg: &ProviderConfig,
    items: &[ItemMeta],
) -> Result<usize> {
    let now = crate::paths::now_rfc3339();
    let tx = reg.conn.unchecked_transaction()?;
    for it in items {
        let r = format!(
            "{}://{}/{}",
            cfg.kind(),
            name,
            it.external_id.trim_start_matches('/')
        );
        let env = it.environment.clone().unwrap_or_else(|| "default".into());
        let class = match it.item_kind.as_str() {
            "variable" | "binding" | "parameter:String" | "parameter:StringList" => "public",
            _ => "credential",
        };
        let verification = if it.value_readable {
            "unverified"
        } else {
            "write_only"
        };
        tx.execute(
            "INSERT INTO secrets(ref,name,namespace,environment,classification,kind,provider,provenance,verification,value_readable,external_id,description,created_at,updated_at,last_seen)
             VALUES(?1,?2,?3,?4,?5,?6,?7,'identified_provider',?8,?9,?10,?11,?12,?12,?12)
             ON CONFLICT(ref) DO UPDATE SET name=excluded.name, environment=excluded.environment, classification=excluded.classification,
               kind=excluded.kind, verification=excluded.verification, value_readable=excluded.value_readable, description=excluded.description,
               updated_at=excluded.updated_at, last_seen=excluded.last_seen",
            params![r, it.name, name, env, class, it.item_kind, name, verification, it.value_readable, it.external_id, it.detail, now],
        )?;
    }
    let removed = tx.execute("DELETE FROM secrets WHERE provider=?1 AND (last_seen IS NULL OR last_seen != ?2) AND ref NOT LIKE 'aegis://%'", params![name, now])?;
    tx.execute(
        "UPDATE providers SET status='ok', last_checked=?1, last_error=NULL WHERE name=?2",
        params![now, name],
    )?;
    tx.commit()?;
    let _ = removed;
    Ok(items.len())
}

pub fn mark_error(reg: &Registry, name: &str, err: &Error) -> Result<()> {
    reg.conn.execute(
        "UPDATE providers SET status='error', last_checked=?1, last_error=?2 WHERE name=?3",
        params![
            crate::paths::now_rfc3339(),
            err.message.chars().take(200).collect::<String>(),
            name
        ],
    )?;
    Ok(())
}

// ---------------------------------------------------------------- dispatch

/// List metadata (no values).
#[cfg(feature = "remote")]
pub async fn list_metadata(cfg: &ProviderConfig) -> Result<Vec<ItemMeta>> {
    match cfg {
        ProviderConfig::Dotenv { path } => local::dotenv_list(path),
        ProviderConfig::Sops { path } => local::sops_list(path),
        ProviderConfig::Github { .. } => http::github_list(cfg).await,
        ProviderConfig::Cloudflare { .. } => http::cloudflare_list(cfg).await,
        ProviderConfig::Openbao { .. } => http::openbao_list(cfg).await,
        #[cfg(feature = "aws")]
        ProviderConfig::AwsSsm { .. } => aws::ssm_list(cfg).await,
        #[cfg(feature = "aws")]
        ProviderConfig::AwsSecretsManager { .. } => aws::sm_list(cfg).await,
        #[cfg(not(feature = "aws"))]
        ProviderConfig::AwsSsm { .. } | ProviderConfig::AwsSecretsManager { .. } => Err(
            Error::unsupported("this build has no AWS support (feature `aws`)"),
        ),
    }
}

/// External ids of OpenBao dynamic credentials: `lease:<engine path>#<field>`.
pub const LEASE_PREFIX: &str = "lease:";

const WRITE_ONLY_ALTERNATIVES: &str = "keep the source value in the AEGIS vault (`aegis secret put`) or in a provider that can serve it (OpenBao, AWS, SOPS), and treat this provider as a deployment target";

/// Link a logical `aegis://` ref to a value held by a provider, so that `aegis run` and the
/// gateway can resolve it. Human-only (the CLI refuses agent contexts). Refuses:
/// write-only upstream items (GitHub Actions secrets, Cloudflare Worker secrets), refs
/// whose environment differs from the provider item's, and refs that already hold a value
/// in the AEGIS vault.
pub fn link(
    reg: &Registry,
    reference: &str,
    provider: &str,
    external_id: &str,
) -> Result<crate::registry::model::SecretView> {
    let cfg = get(reg, provider)?;
    let r = crate::manifest::parse_ref(reference)?;
    if external_id.is_empty()
        || external_id.len() > 512
        || external_id.chars().any(|c| c.is_control())
    {
        return Err(Error::invalid("invalid external id"));
    }
    // One source of truth, from this side too: an item that a ref deploys to cannot become
    // the source of a ref (destinations::add refuses the reverse).
    let deployed_from: Option<String> = reg
        .conn
        .query_row(
            "SELECT s.ref FROM destinations d JOIN secrets s ON s.id=d.secret_id
             WHERE d.provider=?1 AND d.item=?2",
            rusqlite::params![provider, external_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(src) = deployed_from {
        return Err(Error::conflict(format!(
            "{provider}:{external_id} is a destination of {src}; a destination cannot also be a source"
        )));
    }
    let kind = cfg.kind();
    if let Some(rest) = external_id.strip_prefix(LEASE_PREFIX) {
        if kind != "openbao" {
            return Err(Error::unsupported(
                "dynamic credentials (lease:) are only available from OpenBao providers",
            ));
        }
        let ok = rest.split_once('#').is_some_and(|(p, f)| {
            !p.is_empty()
                && !p.contains("..")
                && !f.is_empty()
                && f.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        });
        if !ok {
            return Err(Error::invalid(
                "lease references look like lease:<engine path>#<field>, e.g. lease:database/creds/app#password",
            ));
        }
    } else {
        let readable = match kind {
            "github" => !external_id.contains("/secrets/"),
            "cloudflare" => false,
            k => capabilities(k).capabilities.read,
        };
        if !readable {
            let why = match kind {
                "github" => "GitHub Actions secrets are write-only: GitHub's API never returns their values".to_string(),
                "cloudflare" => "Cloudflare Worker secrets are write-only: Cloudflare's API never returns their values".to_string(),
                "sops" => "the `sops` binary is not installed, so SOPS values cannot be decrypted here".to_string(),
                k => format!("{k} values cannot be read by this build"),
            };
            return Err(Error::unsupported(format!(
                "{why}. Alternatives: {WRITE_ONLY_ALTERNATIVES}"
            )));
        }
    }
    // Environment of the provider item: from the last sync, else from its path.
    let synced: Option<String> = reg
        .conn
        .query_row(
            "SELECT environment FROM secrets WHERE provider=?1 AND external_id=?2 AND ref NOT LIKE 'aegis://%'",
            params![provider, external_id],
            |row| row.get(0),
        )
        .optional()?;
    let file_env = match &cfg {
        ProviderConfig::Dotenv { path } | ProviderConfig::Sops { path } => {
            std::path::Path::new(path)
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(infer_env)
        }
        _ => None,
    };
    let item_env = synced
        .filter(|e| e != "default")
        .or_else(|| infer_env(external_id.trim_start_matches(LEASE_PREFIX)))
        .or(file_env);
    if let Some(e) = item_env
        && e != r.environment
    {
        return Err(Error::denied(format!(
            "the provider item belongs to {e} but the ref is for {}; link it to an aegis://…/{e}/… ref",
            r.environment
        )));
    }
    let has_value: bool = reg
        .conn
        .query_row(
            "SELECT 1 FROM secrets s JOIN secret_versions v ON v.secret_id = s.id WHERE s.ref=?1 AND s.provider=?2",
            params![r.to_uri(), crate::secrets::VAULT_PROVIDER],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if has_value {
        return Err(Error::conflict(format!(
            "{} already has a value in the AEGIS vault; use another ref",
            r.to_uri()
        )));
    }
    crate::secrets::link_remote(reg, reference, provider, external_id, true)
}

/// Read a value. Authorization is the caller's responsibility.
#[cfg(feature = "remote")]
pub async fn read(cfg: &ProviderConfig, external_id: &str) -> Result<SecretValue> {
    match cfg {
        ProviderConfig::Dotenv { path } => local::dotenv_read(path, external_id),
        _ if external_id.starts_with(LEASE_PREFIX) => Err(Error::unsupported(
            "dynamic credentials (lease:) are issued only by `aegis run`, which revokes them when the command exits",
        )),
        ProviderConfig::Sops { path } => local::sops_read(path, external_id),
        ProviderConfig::Github { .. } => http::github_read(cfg, external_id).await,
        ProviderConfig::Cloudflare { .. } => Err(Error::unsupported(
            "Cloudflare Worker secrets are write-only; their values cannot be read",
        )),
        ProviderConfig::Openbao { .. } => http::openbao_read(cfg, external_id).await,
        #[cfg(feature = "aws")]
        ProviderConfig::AwsSsm { .. } => aws::ssm_read(cfg, external_id).await,
        #[cfg(feature = "aws")]
        ProviderConfig::AwsSecretsManager { .. } => aws::sm_read(cfg, external_id).await,
        #[cfg(not(feature = "aws"))]
        ProviderConfig::AwsSsm { .. } | ProviderConfig::AwsSecretsManager { .. } => Err(
            Error::unsupported("this build has no AWS support (feature `aws`)"),
        ),
    }
}

/// What a destination holds now (ADR 0021).
pub enum Remote {
    /// The item does not exist.
    Missing,
    /// The provider returned the current value (used only to compare fingerprints).
    Value {
        value: SecretValue,
        version: Option<i64>,
    },
    /// The item exists but the provider never returns values (GitHub, Cloudflare).
    WriteOnly { updated_at: Option<String> },
}

/// Read the state of a destination item.
#[cfg(feature = "remote")]
pub async fn remote_state(cfg: &ProviderConfig, item: &str) -> Result<Remote> {
    let write_only = |o: Option<Option<String>>| match o {
        None => Remote::Missing,
        Some(updated_at) => Remote::WriteOnly { updated_at },
    };
    match cfg {
        ProviderConfig::Github { .. } => http::github_secret_state(cfg, item).await.map(write_only),
        ProviderConfig::Cloudflare { .. } => http::cloudflare_secret_state(cfg, item)
            .await
            .map(write_only),
        #[cfg(feature = "aws")]
        ProviderConfig::AwsSsm { .. } => Ok(match aws::ssm_state(cfg, item).await? {
            None => Remote::Missing,
            Some((value, v)) => Remote::Value {
                value,
                version: Some(v),
            },
        }),
        #[cfg(feature = "aws")]
        ProviderConfig::AwsSecretsManager { .. } => Ok(match aws::sm_state(cfg, item).await? {
            None => Remote::Missing,
            Some(value) => Remote::Value {
                value,
                version: None,
            },
        }),
        other => Err(Error::unsupported(format!(
            "{} cannot be a destination{}",
            other.kind(),
            if matches!(
                other,
                ProviderConfig::AwsSsm { .. } | ProviderConfig::AwsSecretsManager { .. }
            ) {
                " in this build (feature `aws`)"
            } else {
                ""
            }
        ))),
    }
}

/// Push a value to a destination item; returns the provider's new version when it has one.
#[cfg(feature = "remote")]
pub async fn push(cfg: &ProviderConfig, item: &str, value: &SecretValue) -> Result<Option<i64>> {
    match cfg {
        ProviderConfig::Github { .. } => http::github_secret_write(cfg, item, value)
            .await
            .map(|_| None),
        ProviderConfig::Cloudflare { .. } => http::cloudflare_secret_write(cfg, item, value)
            .await
            .map(|_| None),
        #[cfg(feature = "aws")]
        ProviderConfig::AwsSsm { .. } => aws::ssm_write(cfg, item, value).await.map(Some),
        #[cfg(feature = "aws")]
        ProviderConfig::AwsSecretsManager { .. } => {
            aws::sm_write(cfg, item, value).await.map(|_| None)
        }
        other => Err(Error::unsupported(format!(
            "{} cannot be a destination",
            other.kind()
        ))),
    }
}

/// Connectivity check: list with a tiny budget.
#[cfg(feature = "remote")]
pub async fn check(cfg: &ProviderConfig) -> Result<usize> {
    list_metadata(cfg).await.map(|v| v.len())
}

/// Blocking helper for synchronous callers (CLI).
#[cfg(feature = "remote")]
pub fn block_on<F: std::future::Future>(f: F) -> Result<F::Output> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::internal("cannot start async runtime"))?;
    Ok(rt.block_on(f))
}

#[cfg(feature = "remote")]
pub fn sync(reg: &Registry, name: &str) -> Result<usize> {
    let cfg = get(reg, name)?;
    match block_on(list_metadata(&cfg))? {
        Ok(items) => store_listing(reg, name, &cfg, &items),
        Err(e) => {
            mark_error(reg, name, &e)?;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capabilities_are_honest() {
        assert!(!capabilities("github").capabilities.read);
        assert!(!capabilities("cloudflare").capabilities.read);
        // write = can be a sync destination (ADR 0021); nothing rotates
        for (k, write) in [
            ("github", true),
            ("cloudflare", true),
            ("aws-ssm", cfg!(feature = "aws")),
            ("aws-secrets-manager", cfg!(feature = "aws")),
            ("openbao", false),
            ("dotenv", false),
            ("sops", false),
        ] {
            let c = capabilities(k).capabilities;
            assert_eq!(c.write, write, "{k} write");
            assert!(!c.rotate, "{k} must not claim rotate");
        }
        assert_eq!(
            infer_env("/proxima/prod/api/key").as_deref(),
            Some("production")
        );
        assert_eq!(infer_env("svc/dev/db").as_deref(), Some("development"));
    }
    #[test]
    fn config_validation() {
        let bad = ProviderConfig::Github {
            owner: "o".into(),
            repo: None,
            api_base: Some("http://evil.example".into()),
            token_env: None,
        };
        assert!(bad.validate().is_err());
        let ok = ProviderConfig::Github {
            owner: "o".into(),
            repo: None,
            api_base: Some("http://127.0.0.1:9".into()),
            token_env: None,
        };
        assert!(ok.validate().is_ok());
    }
}
