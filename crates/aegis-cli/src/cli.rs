use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "aegis",
    version,
    about = "AEGIS — agent-native secrets & configuration manager (local-first)",
    propagate_version = true
)]
pub struct Cli {
    /// Machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,
    /// AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
    #[arg(long, global = true, env = "AEGIS_HOME")]
    pub home: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create the local vault, identity and registry
    Init {
        /// Identity storage: keychain (OS keychain) or file
        #[arg(long)]
        backend: Option<String>,
        /// Use the file backend even if a keychain is available
        #[arg(long)]
        force_file: bool,
    },
    /// Manage authorized discovery roots
    #[command(subcommand)]
    Roots(RootsCmd),
    /// Scan authorized roots (incremental)
    Scan {
        /// Also run gitleaks (if installed) and record its findings (redacted)
        #[arg(long)]
        gitleaks: bool,
        /// Scan only this root
        #[arg(long)]
        root: Option<PathBuf>,
        /// Report progress on stderr (a status line; JSON lines with --json)
        #[arg(long)]
        progress: bool,
    },
    /// Inventory overview
    Status,
    /// Full-text search over names, refs, projects, providers and services
    Search {
        #[arg(required = true)]
        query: Vec<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        classification: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// List projects, or show one project's requirements
    Projects {
        project: Option<String>,
        #[arg(long)]
        env: Option<String>,
    },
    /// This project's aegis.yaml: create it, and check it names every credential
    #[command(subcommand)]
    Project(ProjectCmd),
    /// Describe a secret reference or a variable name (metadata only)
    Describe {
        target: String,
        #[arg(long)]
        project: Option<String>,
    },
    /// Dependency graph queries
    #[command(subcommand)]
    Graph(GraphCmd),
    /// Security findings
    Findings {
        #[arg(long)]
        severity: Option<String>,
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// Record a review decision for this finding id (with --status)
        #[arg(long, value_name = "ID")]
        triage: Option<i64>,
        /// open | accepted | false_positive
        #[arg(long, requires = "triage")]
        status: Option<String>,
    },
    /// Full security report (findings, duplicates, conflicts, broken refs, …)
    Security,
    /// Vault secrets
    #[command(subcommand)]
    Secret(SecretCmd),
    /// Import secrets into the vault
    #[command(subcommand)]
    Import(ImportCmd),
    /// Bind a variable of the current project to a secret reference (edits aegis.yaml)
    Bind {
        key: String,
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long, default_value = "runtime")]
        access: String,
        /// Bind only for this environment
        #[arg(long)]
        env: Option<String>,
        /// For brokered access: the gateway service
        #[arg(long)]
        service: Option<String>,
        /// Project directory (default: current directory)
        #[arg(long, conflicts_with = "project")]
        dir: Option<PathBuf>,
        /// An indexed project (name or id) instead of a directory: its main worktree
        #[arg(long)]
        project: Option<String>,
    },
    /// Validate the project's aegis.yaml against the registry
    Validate {
        #[arg(long)]
        env: Option<String>,
        #[arg(long, conflicts_with = "project")]
        manifest: Option<PathBuf>,
        /// An indexed project (name or id): its aegis.yaml
        #[arg(long)]
        project: Option<String>,
    },
    /// Generate a .env.example (names and non-secret defaults only)
    Example {
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Run a command with the resolved environment injected
    ///
    /// An agent session runs any command with the development values of a project the owner
    /// allowed (`aegis owner allow`), or an approved profile (--profile).
    Run {
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        /// Project of an approved profile (agent sessions; default: the manifest's project)
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Show what would be injected (names only) without running
        #[arg(long)]
        dry_run: bool,
        /// Ask the gateway at this socket (env AEGIS_GATEWAY_SOCKET). Default for agents:
        /// this machine's gateway in separate-user mode
        #[arg(long, env = "AEGIS_GATEWAY_SOCKET")]
        connect: Option<PathBuf>,
        /// Agent session token (default: AEGIS_SESSION_TOKEN, else the file `aegis client
        /// add` wrote for this agent)
        #[arg(long, value_name = "PATH")]
        token_file: Option<PathBuf>,
        #[arg(last = true)]
        argv: Vec<String>,
    },
    /// Provider adapters
    #[command(subcommand)]
    Providers(ProvidersCmd),
    /// Controlled .env files for tools that only read a file (prefer `aegis run`)
    #[command(subcommand)]
    Env(EnvCmd),
    /// Machine identities for CI pipelines and applications (long-lived, policy-scoped)
    #[command(subcommand)]
    Identity(IdentityCmd),
    /// Where a ref's value is deployed (SSM, Secrets Manager, GitHub, Cloudflare)
    #[command(subcommand)]
    Dest(DestCmd),
    /// Compare destinations with their sources, and push values to them
    #[command(subcommand)]
    Sync(SyncCmd),
    /// Check installation, permissions and isolation
    Doctor {
        /// Check an agent's view of a gateway instead (separate-user mode)
        #[arg(long)]
        connect: Option<PathBuf>,
    },
    /// Vault identity management
    #[command(subcommand)]
    Key(KeyCmd),
    /// Create an encrypted backup (the identity is never included)
    Backup {
        /// Write a new encrypted backup here
        #[arg(long, conflicts_with = "verify")]
        out: Option<PathBuf>,
        /// Check an existing backup with this vault's identities; restores nothing
        #[arg(long, value_name = "FILE")]
        verify: Option<PathBuf>,
        /// Additional age recipients (e.g. an offline recovery key)
        #[arg(long)]
        recipient: Vec<String>,
    },
    /// Restore a backup into an empty AEGIS home
    Restore {
        #[arg(long)]
        from: PathBuf,
        /// Passphrase-encrypted export from `aegis key export`
        #[arg(long)]
        identity_export: Option<PathBuf>,
        /// Plain identity file (AGE-SECRET-KEY-PQ-…)
        #[arg(long)]
        identity_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long, default_value = "file")]
        backend: String,
    },
    /// Explicit encrypted transfer of chosen secrets to your other devices (ADR 0018)
    #[command(subcommand)]
    Device(DeviceCmd),
    /// Agent / CI sessions
    #[command(subcommand)]
    Session(SessionCmd),
    /// Access requests from agents
    #[command(subcommand)]
    Access(AccessCmd),
    /// Run profiles approved for agents (ADR 0012)
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// Access policy
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Brokered service manifests
    #[command(subcommand)]
    Service(ServiceCmd),
    /// Agent gateway (credential broker)
    #[command(subcommand)]
    Gateway(GatewayCmd),
    /// Serve MCP over stdio (session token from AEGIS_SESSION_TOKEN)
    Mcp {
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Forward every tool call to the gateway at this socket; never open AEGIS_HOME
        /// (agent on another OS user, ADR 0014). Env: AEGIS_GATEWAY_SOCKET
        #[arg(long, env = "AEGIS_GATEWAY_SOCKET")]
        connect: Option<PathBuf>,
    },
    /// Audit log
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Separate-user mode: the custodian user and its gateway service (docs/isolation.md)
    #[command(subcommand)]
    Isolation(IsolationCmd),
    /// Run an aegis command as the custodian of separate-user mode (uses sudo)
    Admin {
        /// The command and its arguments, e.g. `aegis admin access list`
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        args: Vec<std::ffi::OsString>,
    },
    /// Agent clients on this machine: session, token file and MCP registration
    #[command(subcommand)]
    Client(ClientCmd),
    /// The owner plane: presence key, and values through the custodian (ADR 0019)
    #[command(subcommand)]
    Owner(OwnerCmd),
    /// Print version information (with --json: also the registry schema it supports)
    Version,
    /// This binary's life cycle: check for a release, update, roll back (docs/install.md)
    #[command(name = "self", subcommand)]
    SelfCmd(SelfCmd),
    /// Shell completions
    Completions { shell: clap_complete::Shell },
}

#[derive(Subcommand)]
pub enum RootsCmd {
    Add {
        path: PathBuf,
        /// Extra exclude globs
        #[arg(long)]
        exclude: Vec<String>,
        /// Allow / or $HOME (not recommended)
        #[arg(long)]
        force: bool,
    },
    List,
    Remove {
        path: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum GraphCmd {
    /// Who consumes a secret
    Impact {
        #[arg(value_name = "REF")]
        reference: String,
    },
    /// Export nodes and edges (JSON)
    Export {
        #[arg(long)]
        focus: Option<String>,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
    },
    /// Same value under different names/projects
    Duplicates,
    /// Same name, different values within a project/environment
    Conflicts,
    /// Same name used across projects with different values
    Collisions,
}

#[derive(Subcommand)]
pub enum SecretCmd {
    /// Store a value (read from a TTY without echo, from stdin, or from a file)
    Put {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long)]
        description: Option<String>,
        /// Value type: generic, api_key, token, password, connection_string,
        /// service_account_json, certificate, private_key, file (default: keep, or generic)
        #[arg(long = "type", value_name = "TYPE")]
        secret_type: Option<String>,
        /// Read the value from this file, byte for byte (the file is not modified)
        #[arg(long, value_name = "PATH")]
        from_file: Option<PathBuf>,
    },
    /// List the versions of a ref (fingerprint group, source, time; never values)
    History {
        #[arg(value_name = "REF")]
        reference: String,
    },
    /// Make an earlier version current again (stored as a new version)
    Rollback {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long, value_name = "VERSION")]
        to: u32,
        #[arg(long)]
        yes: bool,
    },
    /// Delete a ref and destroy its stored versions (provider items are never touched)
    Delete {
        #[arg(value_name = "REF")]
        reference: String,
        /// Delete even if bindings, destinations or services still use it
        #[arg(long)]
        force: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Print a value on this terminal (owner only; refused when stdout is not a terminal)
    Reveal {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long = "at-version", value_name = "N")]
        at_version: Option<u32>,
    },
    /// Copy a value to the clipboard, hidden from clipboard history, and clear it afterwards
    Copy {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long = "at-version", value_name = "N")]
        at_version: Option<u32>,
        /// Seconds before the clipboard is cleared (1-300)
        #[arg(long, default_value_t = 30)]
        clear_after: u64,
    },
    List {
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long, default_value_t = 500)]
        limit: usize,
    },
    /// Link a ref to a value held by a provider (never copies the value). `--id` is the
    /// provider's item id (SOPS key, OpenBao `path#key`, SSM parameter name, …) or, for
    /// OpenBao dynamic credentials, `lease:<engine path>#<field>`
    Link {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        id: String,
    },
    /// Let a project's manifests use refs of another namespace (ADR 0016)
    Share {
        namespace: String,
        #[arg(long = "with")]
        project: String,
    },
    /// Withdraw a share
    Unshare {
        namespace: String,
        #[arg(long = "with")]
        project: String,
    },
    /// List namespace shares
    Shares,
    /// Update metadata (never the value)
    Meta {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        tag: Vec<String>,
        #[arg(long)]
        alias: Vec<String>,
        #[arg(long)]
        classification: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum ImportCmd {
    /// Import keys from a dotenv file (the file is never modified)
    Dotenv {
        file: PathBuf,
        /// KEY=aegis://ns/env/path (repeatable)
        #[arg(long)]
        map: Vec<String>,
        /// Map every key to aegis://<namespace>/<env>/<key in lowercase, `_` as `-`>
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        env: Option<String>,
        /// With --namespace: only these keys
        #[arg(long = "key")]
        keys: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, short)]
        yes: bool,
    },
    /// Import credentials from an MCP client configuration (JSON, JSONC or TOML; the file is
    /// never modified). By default, every field a credential detector recognizes.
    Mcp {
        file: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        env: String,
        /// Exactly these fields instead: server:env.KEY or server:headers.Name (repeatable)
        #[arg(long = "field")]
        fields: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, short)]
        yes: bool,
    },
    /// Import a credential file byte for byte (service account JSON, private key,
    /// certificate, any file); the type is detected from the content unless given
    File {
        file: PathBuf,
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long = "type")]
        secret_type: Option<String>,
        #[arg(long, short)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum ProvidersCmd {
    Add {
        name: String,
        /// YAML provider config (`kind: aws-ssm`, …) or - for stdin
        #[arg(long)]
        config: Option<PathBuf>,
        /// Shorthand for local providers: dotenv | sops
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        path: Option<PathBuf>,
    },
    List,
    /// List remote metadata (no values)
    Sync {
        name: Option<String>,
    },
    Check {
        name: String,
    },
    /// OpenBao leases issued to `aegis run` (ids only); --revoke revokes outstanding ones
    Leases {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        revoke: bool,
    },
    /// Capability matrix
    Caps {
        kind: Option<String>,
    },
    Remove {
        name: String,
    },
}

#[derive(Subcommand)]
pub enum EnvCmd {
    /// Write the manifest's values to a 0600 file git would not track, and register it
    Export {
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        /// Production-tier environments are refused without it
        #[arg(long)]
        allow_production: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Generated files: current, drift (a source changed), edited, or missing
    Status,
    /// Overwrite and remove generated files (all, or --path)
    Clean {
        #[arg(long)]
        path: Option<PathBuf>,
        /// Also remove files that changed since AEGIS wrote them
        #[arg(long)]
        force: bool,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum IdentityCmd {
    /// Create an identity; its token goes to --token-file (0600) or, on a terminal, is shown once
    Add {
        name: String,
        /// ci or app
        #[arg(long)]
        kind: String,
        /// Up to 90d
        #[arg(long, default_value = "30d")]
        ttl: String,
        #[arg(long)]
        project: Vec<String>,
        #[arg(long)]
        env: Vec<String>,
        #[arg(long)]
        service: Vec<String>,
        /// No project, environment or service scope: the policy alone limits it
        #[arg(long)]
        unscoped: bool,
        /// A new private file (0600) for the token; refused where git would track it
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// New token, same kind, scope and lifetime; the old token stops working at once
    Rotate {
        name: String,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Revoke an identity
    Remove {
        name: String,
        #[arg(long)]
        yes: bool,
    },
    List {
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
pub enum DestCmd {
    /// Deploy a ref's value to a provider item (nothing is pushed until `sync apply`)
    Add {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long)]
        provider: String,
        /// SSM parameter name, Secrets Manager secret name, `actions/secrets/NAME`,
        /// `environments/ENV/secrets/NAME` (GitHub) or `SCRIPT/secrets/NAME` (Cloudflare)
        #[arg(long)]
        item: String,
    },
    /// Destinations and the result of their last push
    List {
        #[arg(long = "ref", value_name = "REF")]
        reference: Option<String>,
        #[arg(long)]
        provider: Option<String>,
    },
    /// Stop tracking a destination (its value stays where it is)
    Remove {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        item: String,
    },
}

#[derive(Subcommand)]
pub enum SyncCmd {
    /// Read-only: in_sync | drift | missing | unknown (write-only) | conflict, per destination
    Plan {
        #[arg(long = "ref", value_name = "REF")]
        reference: Option<String>,
        #[arg(long)]
        provider: Option<String>,
    },
    /// Push the source value to destinations in drift or missing
    Apply {
        #[arg(long = "ref", value_name = "REF")]
        reference: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        /// Also replace values changed at the destination after AEGIS pushed, or there before
        #[arg(long)]
        overwrite_conflicts: bool,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum KeyCmd {
    /// New identity; re-encrypt all values
    Rotate {
        #[arg(long, short)]
        yes: bool,
    },
    /// Delete identities retired by rotation
    Retire {
        #[arg(long, short)]
        yes: bool,
    },
    /// Export the identity encrypted with a passphrase
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Print the public recipient
    Recipient,
}

#[derive(Subcommand)]
pub enum DeviceCmd {
    /// Show this device's card (creating its identity on first use)
    Card {
        /// Name this device (first use only)
        #[arg(long)]
        name: Option<String>,
    },
    /// Register another device from its card (compare the fingerprint on both screens)
    Add {
        name: String,
        /// The card line, or a file holding it, or - for stdin
        #[arg(long)]
        card: String,
        #[arg(long, short)]
        yes: bool,
    },
    /// Devices this vault knows, their grants and package counters
    List,
    /// Allow refs matching a pattern to flow to and from a device
    Grant {
        name: String,
        /// aegis://namespace/environment/* or an exact ref
        pattern: String,
    },
    /// Remove a grant
    Ungrant { name: String, pattern: String },
    /// Stop all future transfers with a device and list what it already knows
    Revoke {
        name: String,
        #[arg(long, short)]
        yes: bool,
    },
    /// Write an encrypted, signed package of the refs granted to a device
    Export {
        name: String,
        #[arg(long)]
        out: PathBuf,
        /// Narrow the package to refs matching this pattern
        #[arg(long)]
        only: Option<String>,
    },
    /// Verify and apply a package made for this device
    Import {
        file: PathBuf,
        /// On conflict: keep the local value, or store the incoming one as a new version
        #[arg(long)]
        prefer: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum SessionCmd {
    Create {
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        ci: Option<String>,
        #[arg(long, default_value = "8h")]
        ttl: String,
        #[arg(long)]
        project: Vec<String>,
        #[arg(long)]
        env: Vec<String>,
        #[arg(long)]
        service: Vec<String>,
        #[arg(long)]
        note: Option<String>,
    },
    /// Create or renew the session of agent clients (what `aegis client` runs). A renewed
    /// session keeps its id and approvals; its old token stops working
    Renew {
        #[arg(long = "agent", required = true)]
        agents: Vec<String>,
        #[arg(long, default_value = "7d")]
        ttl: String,
    },
    List {
        #[arg(long)]
        all: bool,
    },
    Revoke {
        id: String,
    },
}

#[derive(Subcommand)]
pub enum ProjectCmd {
    /// Write the first aegis.yaml: one reference per credential the project's files name.
    /// Needs no vault and never writes a value; agents may run it
    Init {
        /// Project directory (default: the root of this worktree)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Project name, which is also its namespace (default: from its files or repository)
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "development")]
        env: String,
        /// Reference to use for a variable, e.g. one already in the vault (repeatable)
        #[arg(long = "ref", value_name = "VARIABLE=REF")]
        refs: Vec<String>,
        /// Print the file; write nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Exit 1 if the project uses a credential its aegis.yaml does not declare (for CI)
    Check {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum ProfileCmd {
    /// Snapshot a manifest profile so agent sessions may run it (human only)
    Approve {
        /// Profile name in aegis.yaml
        name: String,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, conflicts_with = "project")]
        manifest: Option<PathBuf>,
        /// An indexed project (name or id): its aegis.yaml
        #[arg(long)]
        project: Option<String>,
        /// Show the snapshot that would be approved; store nothing
        #[arg(long)]
        dry_run: bool,
        /// Approve only if the snapshot still has this SHA-256 (what you reviewed)
        #[arg(long, value_name = "SHA256")]
        expect_sha256: Option<String>,
        #[arg(long, short)]
        yes: bool,
    },
    /// Approved profiles
    List,
    /// Withdraw an approval
    Revoke { id: String },
}

#[derive(Subcommand)]
pub enum AccessCmd {
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        session: Option<String>,
    },
    Approve {
        id: String,
        /// How long the approval lasts (default 1h, at most 7d)
        #[arg(long, default_value = "1h")]
        ttl: String,
        #[arg(long, short)]
        yes: bool,
    },
    Deny {
        id: String,
        #[arg(long, short)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum PolicyCmd {
    Apply {
        file: PathBuf,
    },
    Show,
    /// Run a policy test suite (YAML cases)
    Test {
        suite: PathBuf,
        /// Test this policy file instead of the active one
        #[arg(long)]
        policy: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum ServiceCmd {
    Apply { file: PathBuf },
    List,
    Describe { name: String },
    Remove { name: String },
}

#[derive(Subcommand)]
pub enum GatewayCmd {
    /// Run the gateway in the foreground
    Serve {
        #[arg(long)]
        allow_weak_isolation: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Let these local users connect (separate-user mode). Needs --socket outside
        /// AEGIS_HOME, in a directory only the gateway user can write.
        #[arg(long)]
        allow_user: Vec<String>,
        #[arg(long)]
        allow_uid: Vec<u32>,
        /// Also serve the owner plane on this socket (ADR 0019)
        #[arg(long, value_name = "PATH", requires = "owner_user")]
        owner_socket: Option<PathBuf>,
        /// Users allowed on the owner socket (their requests still need presence)
        #[arg(long, requires = "owner_socket")]
        owner_user: Vec<String>,
    },
    /// Invoke a service operation (session token from AEGIS_SESSION_TOKEN)
    Invoke {
        service: String,
        operation: String,
        #[arg(long)]
        param: Vec<String>,
        #[arg(long)]
        query: Vec<String>,
        #[arg(long)]
        header: Vec<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum AuditCmd {
    List {
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        outcome: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    Verify,
}

#[derive(Subcommand)]
pub enum IsolationCmd {
    /// Create the custodian user and the gateway service. Prints the plan; changes the
    /// system only with --apply, under sudo. Safe to repeat
    Setup {
        /// The account your agents run as (repeatable). Default: the invoking user
        #[arg(long)]
        agent_user: Vec<String>,
        /// The account Studio and `aegis owner` run as (repeatable). Default: the invoking
        /// user. Its requests still need a presence signature (ADR 0019)
        #[arg(long)]
        owner_user: Vec<String>,
        /// Do not serve the owner plane
        #[arg(long, conflicts_with = "owner_user")]
        no_owner_plane: bool,
        #[arg(long)]
        apply: bool,
    },
    /// After an upgrade: copy this aegis to the gateway's root-owned path and restart the
    /// service. Prints the plan; changes the system only with --apply, under sudo
    Refresh {
        #[arg(long)]
        apply: bool,
    },
    /// Stop the service and delete the custodian user. Keeps the vault unless --purge
    Remove {
        #[arg(long)]
        purge: bool,
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand)]
pub enum OwnerCmd {
    /// Create your presence key (Touch ID) and enroll it with the custodian (uses sudo)
    Init {
        #[arg(long)]
        label: Option<String>,
    },
    /// [custodian] Enroll a presence public key (base64 P-256)
    Register {
        #[arg(long)]
        public_key: String,
        /// secure_enclave, or software (no presence guarantee; tests only)
        #[arg(long, default_value = "secure_enclave")]
        kind: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// [custodian] List enrolled presence keys
    Keys,
    /// [custodian] Revoke a presence key and the owner sessions it opened
    Revoke { id: String },
    /// What the owner plane offers on this machine
    Status,
    /// Show a value on this terminal (Touch ID)
    Reveal {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long = "at-version", value_name = "N")]
        at_version: Option<u32>,
    },
    /// Copy a value to the clipboard, hidden from history, cleared afterwards (Touch ID)
    Copy {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long = "at-version", value_name = "N")]
        at_version: Option<u32>,
        #[arg(long, default_value_t = 30)]
        clear_after: u64,
    },
    /// Store a value through the custodian (Touch ID)
    Put {
        #[arg(value_name = "REF")]
        reference: String,
        #[arg(long = "type", value_name = "TYPE")]
        secret_type: Option<String>,
        #[arg(long, value_name = "PATH")]
        from_file: Option<PathBuf>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Type the values that are missing, all with one confirmation (Touch ID): what agents
    /// asked for, and what the aegis.yaml found from here names and AEGIS does not have
    Fill {
        /// Only these: references, or variables of the aegis.yaml found from here
        #[arg(value_name = "REF|VARIABLE")]
        references: Vec<String>,
        /// Take the missing values from this dotenv file instead of typing them (the file is
        /// not modified)
        #[arg(long, value_name = "PATH")]
        from: Option<PathBuf>,
        #[arg(long, short, requires = "from")]
        yes: bool,
    },
    /// Set up every project under a directory with one confirmation (Touch ID)
    ///
    /// Finds the repositories, writes the aegis.yaml of those that have none, stores the
    /// development values their local .env files hold and AEGIS does not, and lets agents use
    /// the development values of every project. It shows the plan first, by name. Env files are
    /// not modified, stored values are not replaced, and nothing is committed. Running it again
    /// only adds what is new.
    Setup {
        /// Where your projects are (default: the current directory)
        dir: Option<PathBuf>,
        /// Show the plan; change nothing
        #[arg(long)]
        dry_run: bool,
        /// Leave this project out: its directory, as the plan names it (repeatable). For those
        /// whose local .env holds production credentials
        #[arg(long = "skip", value_name = "PROJECT")]
        skip: Vec<String>,
        /// Do not let agents use the values: allow the projects yourself
        #[arg(long)]
        no_allow: bool,
        #[arg(long, short)]
        yes: bool,
    },
    /// Let agents run commands with a project's development values, in any worktree (Touch ID)
    ///
    /// Without a name, the project is the one of the aegis.yaml found from here, and the other
    /// namespaces it refers to are shared with it after you confirm them.
    Allow {
        project: Option<String>,
        /// Every project, those you create later included
        #[arg(long, conflicts_with_all = ["project", "share"])]
        all: bool,
        #[arg(long, default_value = "development")]
        env: String,
        /// Also share this namespace with the project (repeatable)
        #[arg(long = "share", value_name = "NAMESPACE")]
        share: Vec<String>,
        #[arg(long, short)]
        yes: bool,
    },
    /// Agents may no longer use a project's values
    Disallow {
        #[arg(required_unless_present = "all")]
        project: Option<String>,
        /// Withdraw every grant
        #[arg(long, conflicts_with = "project")]
        all: bool,
        #[arg(long)]
        env: Option<String>,
    },
    /// Projects whose development values agents may use
    Allowed,
    /// What agents are waiting for
    Requests {
        /// Decided requests too
        #[arg(long)]
        all: bool,
    },
    /// Approve an access request (Touch ID)
    Approve {
        id: String,
        #[arg(long, default_value = "1h")]
        ttl: String,
    },
    /// Refuse an access request
    Deny { id: String },
    /// Run an approved profile's command with its values (Touch ID)
    ///
    /// The project and environment come from the aegis.yaml found from here unless given.
    /// Only an approved snapshot runs, in the directory of the manifest it was approved from.
    Run {
        #[arg(long)]
        profile: String,
        /// The project (default: the `project` of the aegis.yaml found from here)
        #[arg(long)]
        project: Option<String>,
        /// The environment (default: the profile's, else the manifest's)
        #[arg(long)]
        env: Option<String>,
        #[arg(long, value_name = "PATH")]
        manifest: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum ClientCmd {
    /// New session for a client; its token goes to ~/.config/aegis/<name>.token (0600) and
    /// the MCP server is registered in the client (claude-code, codex)
    Add {
        name: String,
        #[arg(long, default_value = "7d")]
        ttl: String,
        /// Only create the session and the token file
        #[arg(long)]
        no_register: bool,
    },
    /// Renew the session of every client that has a token file: new tokens, same approvals.
    /// Running agents pick them up; in separate-user mode it asks for Touch ID, not sudo
    Renew {
        #[arg(long, default_value = "7d")]
        ttl: String,
    },
    /// Revoke a client's sessions, delete its token file and its MCP registration
    Remove { name: String },
}

#[cfg(test)]
mod tests {
    /// clap checks argument definitions only when a command is parsed in a debug build; a
    /// clash in a rarely used subcommand would otherwise surface as a panic at run time.
    #[test]
    fn command_definitions_are_consistent() {
        use clap::CommandFactory;
        super::Cli::command().debug_assert();
    }
}

#[derive(Subcommand)]
pub enum SelfCmd {
    /// Is a newer release available, and how is this aegis installed? (cached for an hour)
    Check {
        /// Ask the release source again instead of using the cached answer
        #[arg(long)]
        refresh: bool,
    },
    /// Install a release: standalone installs are swapped in place after verification;
    /// Homebrew and cargo get their own command (run with --yes). Never touches AEGIS_HOME
    #[command(disable_version_flag = true)]
    Update {
        /// The version to install (default: the latest release)
        #[arg(long, value_name = "X.Y.Z")]
        version: Option<String>,
        /// Show what would happen; change nothing
        #[arg(long)]
        dry_run: bool,
        /// Do not ask for confirmation (and, for Homebrew/cargo, run their command)
        #[arg(long)]
        yes: bool,
    },
    /// Go back to the version before the last `self update` (standalone installs)
    Rollback {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        yes: bool,
    },
}
