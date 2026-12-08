//! Domain vocabulary shared by every module.

use serde::{Deserialize, Serialize};

macro_rules! str_enum {
    ($(#[$m:meta])* $name:ident { $($var:ident => $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($var),+ }
        impl $name {
            pub fn as_str(&self) -> &'static str { match self { $($name::$var => $s),+ } }
            pub fn parse(s: &str) -> Option<Self> { match s { $($s => Some($name::$var),)+ _ => None } }
            pub fn all() -> &'static [$name] { &[$($name::$var),+] }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.as_str()) }
        }
    };
}

str_enum!(
    /// How sensitive a configuration item is.
    Classification {
        Public => "public",
        Sensitive => "sensitive",
        Credential => "credential",
        Unclassified => "unclassified",
        Reference => "reference",
    }
);

str_enum!(
    /// What an occurrence of a variable name in a file means.
    Role {
        Definition => "definition",
        Requirement => "requirement",
        Reference => "reference",
        Declaration => "declaration",
    }
);

str_enum!(
    ValueKind {
        Empty => "empty",
        Placeholder => "placeholder",
        Literal => "literal",
        Reference => "reference",
        Interpolated => "interpolated",
        Encrypted => "encrypted",
    }
);

str_enum!(
    /// Provenance of a logical secret (spec §9).
    Provenance {
        DiscoveredLocation => "discovered_location",
        IdentifiedProvider => "identified_provider",
        DeclaredOrigin => "declared_origin",
        VerifiedOrigin => "verified_origin",
        Unknown => "unknown",
    }
);

str_enum!(
    Verification {
        Unverified => "unverified",
        Verified => "verified",
        Failed => "failed",
        WriteOnly => "write_only",
    }
);

str_enum!(
    /// How a project consumes a configuration entry.
    Access {
        Value => "value",
        Runtime => "runtime",
        Brokered => "brokered",
    }
);

str_enum!(
    PrincipalKind {
        Human => "human",
        App => "app",
        Ci => "ci",
        Agent => "agent",
        Unknown => "unknown",
    }
);

str_enum!(
    FileKind {
        Dotenv => "dotenv",
        DotenvExample => "dotenv_example",
        Manifest => "aegis_manifest",
        Compose => "compose",
        Dockerfile => "dockerfile",
        McpConfig => "mcp_config",
        Terraform => "terraform",
        Cdk => "cdk",
        Source => "source",
        Workflow => "ci_workflow",
        Wrangler => "wrangler",
        Sops => "sops",
        Config => "config",
        CredentialFile => "credential_file",
    }
);

/// Normalize environment names: dev→development, prod→production, stg→staging...
pub fn normalize_env(s: &str) -> String {
    let l = s.trim().to_ascii_lowercase();
    match l.as_str() {
        "dev" | "develop" | "development" => "development".into(),
        "prod" | "prd" | "production" | "live" => "production".into(),
        "stg" | "stage" | "staging" | "preprod" => "staging".into(),
        "test" | "testing" | "ci" => "test".into(),
        "local" => "local".into(),
        "" | "default" => "default".into(),
        "any" | "*" => "any".into(),
        other => other.into(),
    }
}

pub fn is_production(env: &str) -> bool {
    normalize_env(env) == "production"
}

/// Compact serializable views returned by queries (CLI JSON, MCP, Studio).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProjectSummary {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub repository: String,
    pub rel_path: String,
    pub worktrees: Vec<WorktreeInfo>,
    pub has_manifest: bool,
    pub variables: i64,
    pub credentials: i64,
    pub missing: i64,
    pub environments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorktreeInfo {
    pub path: String,
    pub branch: Option<String>,
    pub is_main: bool,
    pub missing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OccurrenceView {
    pub id: i64,
    pub name: String,
    pub project: Option<String>,
    pub file: String,
    pub file_kind: String,
    pub line: Option<i64>,
    pub role: String,
    pub value_kind: Option<String>,
    pub classification: String,
    pub detector: Option<String>,
    pub environment: Option<String>,
    pub worktree: Option<String>,
    /// Short, non-reversible label identifying equal values within this registry
    /// (first 8 hex chars of the keyed fingerprint), or null.
    pub value_group: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecretView {
    pub id: i64,
    #[serde(rename = "ref")]
    pub reference: String,
    pub name: String,
    pub namespace: String,
    pub environment: String,
    pub classification: String,
    pub kind: Option<String>,
    pub provider: String,
    pub service: Option<String>,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub aliases: Vec<String>,
    pub provenance: String,
    pub verification: String,
    pub current_version: Option<i64>,
    pub value_readable: bool,
    pub created_at: String,
    pub updated_at: String,
    /// Provider item id (remote items and linked refs); never a value
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// Value type (ADR 0020): `generic`, `api_key`, `password`, `certificate`, `file`, …
    #[serde(default = "default_secret_type")]
    pub secret_type: String,
}

fn default_secret_type() -> String {
    "generic".into()
}
