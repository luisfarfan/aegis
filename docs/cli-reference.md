# CLI reference

Generated from `aegis --help` by `scripts/gen_cli_docs.py`. Do not edit by hand.
For task-oriented usage see [cli.md](cli.md).

# `aegis`

```text
AEGIS — agent-native secrets & configuration manager (local-first)

Usage: aegis [OPTIONS] <COMMAND>

Commands:
  init         Create the local vault, identity and registry
  roots        Manage authorized discovery roots
  scan         Scan authorized roots (incremental)
  status       Inventory overview
  search       Full-text search over names, refs, projects, providers and services
  projects     List projects, or show one project's requirements
  project      This project's aegis.yaml: create it, and check it names every credential
  describe     Describe a secret reference or a variable name (metadata only)
  graph        Dependency graph queries
  findings     Security findings
  security     Full security report (findings, duplicates, conflicts, broken refs, …)
  secret       Vault secrets
  import       Import secrets into the vault
  bind         Bind a variable of the current project to a secret reference (edits aegis.yaml)
  validate     Validate the project's aegis.yaml against the registry
  example      Generate a .env.example (names and non-secret defaults only)
  run          Run a command with the resolved environment injected
  providers    Provider adapters
  env          Controlled .env files for tools that only read a file (prefer `aegis run`)
  identity     Machine identities for CI pipelines and applications (long-lived, policy-scoped)
  dest         Where a ref's value is deployed (SSM, Secrets Manager, GitHub, Cloudflare)
  sync         Compare destinations with their sources, and push values to them
  doctor       Check installation, permissions and isolation
  key          Vault identity management
  backup       Create an encrypted backup (the identity is never included)
  restore      Restore a backup into an empty AEGIS home
  device       Explicit encrypted transfer of chosen secrets to your other devices (ADR 0018)
  session      Agent / CI sessions
  access       Access requests from agents
  profile      Run profiles approved for agents (ADR 0012)
  policy       Access policy
  service      Brokered service manifests
  gateway      Agent gateway (credential broker)
  mcp          Serve MCP over stdio (session token from AEGIS_SESSION_TOKEN)
  audit        Audit log
  isolation    Separate-user mode: the custodian user and its gateway service (docs/isolation.md)
  admin        Run an aegis command as the custodian of separate-user mode (uses sudo)
  client       Agent clients on this machine: session, token file and MCP registration
  owner        The owner plane: presence key, and values through the custodian (ADR 0019)
  version      Print version information (with --json: also the registry schema it supports)
  self         This binary's life cycle: check for a release, update, roll back (docs/install.md)
  completions  Shell completions
  help         Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis init`

```text
Create the local vault, identity and registry

Usage: aegis init [OPTIONS]

Options:
      --backend <BACKEND>  Identity storage: keychain (OS keychain) or file
      --json               Machine-readable JSON output
      --force-file         Use the file backend even if a keychain is available
      --home <HOME>        AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                           ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help               Print help
  -V, --version            Print version
```

## `aegis roots`

```text
Manage authorized discovery roots

Usage: aegis roots [OPTIONS] <COMMAND>

Commands:
  add     
  list    
  remove  
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis roots add`

```text
Usage: aegis roots add [OPTIONS] <PATH>

Arguments:
  <PATH>  

Options:
      --exclude <EXCLUDE>  Extra exclude globs
      --json               Machine-readable JSON output
      --force              Allow / or $HOME (not recommended)
      --home <HOME>        AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                           ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help               Print help
  -V, --version            Print version
```

### `aegis roots list`

```text
Usage: aegis roots list [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis roots remove`

```text
Usage: aegis roots remove [OPTIONS] <PATH>

Arguments:
  <PATH>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis scan`

```text
Scan authorized roots (incremental)

Usage: aegis scan [OPTIONS]

Options:
      --gitleaks     Also run gitleaks (if installed) and record its findings (redacted)
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
      --root <ROOT>  Scan only this root
      --progress     Report progress on stderr (a status line; JSON lines with --json)
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis status`

```text
Inventory overview

Usage: aegis status [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis search`

```text
Full-text search over names, refs, projects, providers and services

Usage: aegis search [OPTIONS] <QUERY>...

Arguments:
  <QUERY>...  

Options:
      --json
          Machine-readable JSON output
      --kind <KIND>
          
      --home <HOME>
          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
          [env: AEGIS_HOME=]
      --project <PROJECT>
          
      --env <ENV>
          
      --provider <PROVIDER>
          
      --classification <CLASSIFICATION>
          
      --limit <LIMIT>
          [default: 50]
  -h, --help
          Print help
  -V, --version
          Print version
```

## `aegis projects`

```text
List projects, or show one project's requirements

Usage: aegis projects [OPTIONS] [PROJECT]

Arguments:
  [PROJECT]  

Options:
      --env <ENV>    
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis project`

```text
This project's aegis.yaml: create it, and check it names every credential

Usage: aegis project [OPTIONS] <COMMAND>

Commands:
  init   Write the first aegis.yaml: one reference per credential the project's files name. Needs no
         vault and never writes a value; agents may run it
  check  Exit 1 if the project uses a credential its aegis.yaml does not declare (for CI)
  help   Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis project init`

```text
Write the first aegis.yaml: one reference per credential the project's files name. Needs no vault
and never writes a value; agents may run it

Usage: aegis project init [OPTIONS]

Options:
      --dir <DIR>           Project directory (default: the root of this worktree)
      --json                Machine-readable JSON output
      --home <HOME>         AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                            ~/.local/share/aegis) [env: AEGIS_HOME=]
      --name <NAME>         Project name, which is also its namespace (default: from its files or
                            repository)
      --env <ENV>           [default: development]
      --ref <VARIABLE=REF>  Reference to use for a variable, e.g. one already in the vault
                            (repeatable)
      --dry-run             Print the file; write nothing
  -h, --help                Print help
  -V, --version             Print version
```

### `aegis project check`

```text
Exit 1 if the project uses a credential its aegis.yaml does not declare (for CI)

Usage: aegis project check [OPTIONS]

Options:
      --dir <DIR>    
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis describe`

```text
Describe a secret reference or a variable name (metadata only)

Usage: aegis describe [OPTIONS] <TARGET>

Arguments:
  <TARGET>  

Options:
      --json               Machine-readable JSON output
      --project <PROJECT>  
      --home <HOME>        AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                           ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help               Print help
  -V, --version            Print version
```

## `aegis graph`

```text
Dependency graph queries

Usage: aegis graph [OPTIONS] <COMMAND>

Commands:
  impact      Who consumes a secret
  export      Export nodes and edges (JSON)
  duplicates  Same value under different names/projects
  conflicts   Same name, different values within a project/environment
  collisions  Same name used across projects with different values
  help        Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis graph impact`

```text
Who consumes a secret

Usage: aegis graph impact [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis graph export`

```text
Export nodes and edges (JSON)

Usage: aegis graph export [OPTIONS]

Options:
      --focus <FOCUS>  
      --json           Machine-readable JSON output
      --home <HOME>    AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                       ~/.local/share/aegis) [env: AEGIS_HOME=]
      --limit <LIMIT>  [default: 2000]
  -h, --help           Print help
  -V, --version        Print version
```

### `aegis graph duplicates`

```text
Same value under different names/projects

Usage: aegis graph duplicates [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis graph conflicts`

```text
Same name, different values within a project/environment

Usage: aegis graph conflicts [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis graph collisions`

```text
Same name used across projects with different values

Usage: aegis graph collisions [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis findings`

```text
Security findings

Usage: aegis findings [OPTIONS]

Options:
      --json                 Machine-readable JSON output
      --severity <SEVERITY>  
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --limit <LIMIT>        [default: 200]
      --triage <ID>          Record a review decision for this finding id (with --status)
      --status <STATUS>      open | accepted | false_positive
  -h, --help                 Print help
  -V, --version              Print version
```

## `aegis security`

```text
Full security report (findings, duplicates, conflicts, broken refs, …)

Usage: aegis security [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis secret`

```text
Vault secrets

Usage: aegis secret [OPTIONS] <COMMAND>

Commands:
  put       Store a value (read from a TTY without echo, from stdin, or from a file)
  history   List the versions of a ref (fingerprint group, source, time; never values)
  rollback  Make an earlier version current again (stored as a new version)
  delete    Delete a ref and destroy its stored versions (provider items are never touched)
  reveal    Print a value on this terminal (owner only; refused when stdout is not a terminal)
  copy      Copy a value to the clipboard, hidden from clipboard history, and clear it afterwards
  list      
  link      Link a ref to a value held by a provider (never copies the value). `--id` is the
            provider's item id (SOPS key, OpenBao `path#key`, SSM parameter name, …) or, for OpenBao
            dynamic credentials, `lease:<engine path>#<field>`
  share     Let a project's manifests use refs of another namespace (ADR 0016)
  unshare   Withdraw a share
  shares    List namespace shares
  meta      Update metadata (never the value)
  help      Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis secret put`

```text
Store a value (read from a TTY without echo, from stdin, or from a file)

Usage: aegis secret put [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --description <DESCRIPTION>  
      --json                       Machine-readable JSON output
      --home <HOME>                AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                   ~/.local/share/aegis) [env: AEGIS_HOME=]
      --type <TYPE>                Value type: generic, api_key, token, password, connection_string,
                                   service_account_json, certificate, private_key, file (default:
                                   keep, or generic)
      --from-file <PATH>           Read the value from this file, byte for byte (the file is not
                                   modified)
  -h, --help                       Print help
  -V, --version                    Print version
```

### `aegis secret history`

```text
List the versions of a ref (fingerprint group, source, time; never values)

Usage: aegis secret history [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis secret rollback`

```text
Make an earlier version current again (stored as a new version)

Usage: aegis secret rollback [OPTIONS] --to <VERSION> <REF>

Arguments:
  <REF>  

Options:
      --json          Machine-readable JSON output
      --to <VERSION>  
      --home <HOME>   AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                      ~/.local/share/aegis) [env: AEGIS_HOME=]
      --yes           
  -h, --help          Print help
  -V, --version       Print version
```

### `aegis secret delete`

```text
Delete a ref and destroy its stored versions (provider items are never touched)

Usage: aegis secret delete [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --force        Delete even if bindings, destinations or services still use it
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
      --yes          
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis secret reveal`

```text
Print a value on this terminal (owner only; refused when stdout is not a terminal)

Usage: aegis secret reveal [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --at-version <N>  
      --json            Machine-readable JSON output
      --home <HOME>     AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                        ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help            Print help
  -V, --version         Print version
```

### `aegis secret copy`

```text
Copy a value to the clipboard, hidden from clipboard history, and clear it afterwards

Usage: aegis secret copy [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --at-version <N>             
      --json                       Machine-readable JSON output
      --clear-after <CLEAR_AFTER>  Seconds before the clipboard is cleared (1-300) [default: 30]
      --home <HOME>                AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                   ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help                       Print help
  -V, --version                    Print version
```

### `aegis secret list`

```text
Usage: aegis secret list [OPTIONS]

Options:
      --json                   Machine-readable JSON output
      --namespace <NAMESPACE>  
      --env <ENV>              
      --home <HOME>            AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                               ~/.local/share/aegis) [env: AEGIS_HOME=]
      --provider <PROVIDER>    
      --limit <LIMIT>          [default: 500]
  -h, --help                   Print help
  -V, --version                Print version
```

### `aegis secret link`

```text
Link a ref to a value held by a provider (never copies the value). `--id` is the provider's item id
(SOPS key, OpenBao `path#key`, SSM parameter name, …) or, for OpenBao dynamic credentials,
`lease:<engine path>#<field>`

Usage: aegis secret link [OPTIONS] --provider <PROVIDER> --id <ID> <REF>

Arguments:
  <REF>  

Options:
      --json                 Machine-readable JSON output
      --provider <PROVIDER>  
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --id <ID>              
  -h, --help                 Print help
  -V, --version              Print version
```

### `aegis secret share`

```text
Let a project's manifests use refs of another namespace (ADR 0016)

Usage: aegis secret share [OPTIONS] --with <PROJECT> <NAMESPACE>

Arguments:
  <NAMESPACE>  

Options:
      --json            Machine-readable JSON output
      --with <PROJECT>  
      --home <HOME>     AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                        ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help            Print help
  -V, --version         Print version
```

### `aegis secret unshare`

```text
Withdraw a share

Usage: aegis secret unshare [OPTIONS] --with <PROJECT> <NAMESPACE>

Arguments:
  <NAMESPACE>  

Options:
      --json            Machine-readable JSON output
      --with <PROJECT>  
      --home <HOME>     AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                        ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help            Print help
  -V, --version         Print version
```

### `aegis secret shares`

```text
List namespace shares

Usage: aegis secret shares [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis secret meta`

```text
Update metadata (never the value)

Usage: aegis secret meta [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --description <DESCRIPTION>
          
      --json
          Machine-readable JSON output
      --home <HOME>
          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
          [env: AEGIS_HOME=]
      --tag <TAG>
          
      --alias <ALIAS>
          
      --classification <CLASSIFICATION>
          
  -h, --help
          Print help
  -V, --version
          Print version
```

## `aegis import`

```text
Import secrets into the vault

Usage: aegis import [OPTIONS] <COMMAND>

Commands:
  dotenv  Import keys from a dotenv file (the file is never modified)
  mcp     Import credentials from an MCP client configuration (JSON, JSONC or TOML; the file is
          never modified). By default, every field a credential detector recognizes
  file    Import a credential file byte for byte (service account JSON, private key, certificate,
          any file); the type is detected from the content unless given
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis import dotenv`

```text
Import keys from a dotenv file (the file is never modified)

Usage: aegis import dotenv [OPTIONS] <FILE>

Arguments:
  <FILE>  

Options:
      --json                   Machine-readable JSON output
      --map <MAP>              KEY=aegis://ns/env/path (repeatable)
      --home <HOME>            AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                               ~/.local/share/aegis) [env: AEGIS_HOME=]
      --namespace <NAMESPACE>  Map every key to aegis://<namespace>/<env>/<key in lowercase, `_` as
                               `-`>
      --env <ENV>              
      --key <KEYS>             With --namespace: only these keys
      --dry-run                
  -y, --yes                    
  -h, --help                   Print help
  -V, --version                Print version
```

### `aegis import mcp`

```text
Import credentials from an MCP client configuration (JSON, JSONC or TOML; the file is never
modified). By default, every field a credential detector recognizes

Usage: aegis import mcp [OPTIONS] --namespace <NAMESPACE> --env <ENV> <FILE>

Arguments:
  <FILE>  

Options:
      --json                   Machine-readable JSON output
      --namespace <NAMESPACE>  
      --env <ENV>              
      --home <HOME>            AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                               ~/.local/share/aegis) [env: AEGIS_HOME=]
      --field <FIELDS>         Exactly these fields instead: server:env.KEY or server:headers.Name
                               (repeatable)
      --dry-run                
  -y, --yes                    
  -h, --help                   Print help
  -V, --version                Print version
```

### `aegis import file`

```text
Import a credential file byte for byte (service account JSON, private key, certificate, any file);
the type is detected from the content unless given

Usage: aegis import file [OPTIONS] <FILE> <REF>

Arguments:
  <FILE>  
  <REF>   

Options:
      --json                Machine-readable JSON output
      --type <SECRET_TYPE>  
      --home <HOME>         AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                            ~/.local/share/aegis) [env: AEGIS_HOME=]
  -y, --yes                 
  -h, --help                Print help
  -V, --version             Print version
```

## `aegis bind`

```text
Bind a variable of the current project to a secret reference (edits aegis.yaml)

Usage: aegis bind [OPTIONS] <KEY> <REF>

Arguments:
  <KEY>  
  <REF>  

Options:
      --access <ACCESS>    [default: runtime]
      --json               Machine-readable JSON output
      --env <ENV>          Bind only for this environment
      --home <HOME>        AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                           ~/.local/share/aegis) [env: AEGIS_HOME=]
      --service <SERVICE>  For brokered access: the gateway service
      --dir <DIR>          Project directory (default: current directory)
      --project <PROJECT>  An indexed project (name or id) instead of a directory: its main worktree
  -h, --help               Print help
  -V, --version            Print version
```

## `aegis validate`

```text
Validate the project's aegis.yaml against the registry

Usage: aegis validate [OPTIONS]

Options:
      --env <ENV>            
      --json                 Machine-readable JSON output
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --manifest <MANIFEST>  
      --project <PROJECT>    An indexed project (name or id): its aegis.yaml
  -h, --help                 Print help
  -V, --version              Print version
```

## `aegis example`

```text
Generate a .env.example (names and non-secret defaults only)

Usage: aegis example [OPTIONS]

Options:
      --json                 Machine-readable JSON output
      --manifest <MANIFEST>  
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
  -o, --output <OUTPUT>      
  -h, --help                 Print help
  -V, --version              Print version
```

## `aegis run`

```text
Run a command with the resolved environment injected

An agent session runs any command with the development values of a project the owner allowed (`aegis
owner allow`), or an approved profile (--profile).

Usage: aegis run [OPTIONS] [-- <ARGV>...]

Arguments:
  [ARGV]...
          

Options:
      --env <ENV>
          

      --json
          Machine-readable JSON output

      --home <HOME>
          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
          
          [env: AEGIS_HOME=]

      --profile <PROFILE>
          

      --project <PROJECT>
          Project of an approved profile (agent sessions; default: the manifest's project)

      --manifest <MANIFEST>
          

      --dry-run
          Show what would be injected (names only) without running

      --connect <CONNECT>
          Ask the gateway at this socket (env AEGIS_GATEWAY_SOCKET). Default for agents: this
          machine's gateway in separate-user mode
          
          [env: AEGIS_GATEWAY_SOCKET=]

      --token-file <PATH>
          Agent session token (default: AEGIS_SESSION_TOKEN, else the file `aegis client add` wrote
          for this agent)

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

## `aegis providers`

```text
Provider adapters

Usage: aegis providers [OPTIONS] <COMMAND>

Commands:
  add     
  list    
  sync    List remote metadata (no values)
  check   
  leases  OpenBao leases issued to `aegis run` (ids only); --revoke revokes outstanding ones
  caps    Capability matrix
  remove  
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis providers add`

```text
Usage: aegis providers add [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --config <CONFIG>  YAML provider config (`kind: aws-ssm`, …) or - for stdin
      --json             Machine-readable JSON output
      --home <HOME>      AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                         ~/.local/share/aegis) [env: AEGIS_HOME=]
      --kind <KIND>      Shorthand for local providers: dotenv | sops
      --path <PATH>      
  -h, --help             Print help
  -V, --version          Print version
```

### `aegis providers list`

```text
Usage: aegis providers list [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis providers sync`

```text
List remote metadata (no values)

Usage: aegis providers sync [OPTIONS] [NAME]

Arguments:
  [NAME]  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis providers check`

```text
Usage: aegis providers check [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis providers leases`

```text
OpenBao leases issued to `aegis run` (ids only); --revoke revokes outstanding ones

Usage: aegis providers leases [OPTIONS]

Options:
      --all          
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
      --revoke       
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis providers caps`

```text
Capability matrix

Usage: aegis providers caps [OPTIONS] [KIND]

Arguments:
  [KIND]  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis providers remove`

```text
Usage: aegis providers remove [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis env`

```text
Controlled .env files for tools that only read a file (prefer `aegis run`)

Usage: aegis env [OPTIONS] <COMMAND>

Commands:
  export  Write the manifest's values to a 0600 file git would not track, and register it
  status  Generated files: current, drift (a source changed), edited, or missing
  clean   Overwrite and remove generated files (all, or --path)
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis env export`

```text
Write the manifest's values to a 0600 file git would not track, and register it

Usage: aegis env export [OPTIONS] --out <OUT>

Options:
      --env <ENV>            
      --json                 Machine-readable JSON output
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --manifest <MANIFEST>  
      --out <OUT>            
      --allow-production     Production-tier environments are refused without it
      --yes                  
  -h, --help                 Print help
  -V, --version              Print version
```

### `aegis env status`

```text
Generated files: current, drift (a source changed), edited, or missing

Usage: aegis env status [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis env clean`

```text
Overwrite and remove generated files (all, or --path)

Usage: aegis env clean [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --path <PATH>  
      --force        Also remove files that changed since AEGIS wrote them
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
      --yes          
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis identity`

```text
Machine identities for CI pipelines and applications (long-lived, policy-scoped)

Usage: aegis identity [OPTIONS] <COMMAND>

Commands:
  add     Create an identity; its token goes to --token-file (0600) or, on a terminal, is shown once
  rotate  New token, same kind, scope and lifetime; the old token stops working at once
  remove  Revoke an identity
  list    
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis identity add`

```text
Create an identity; its token goes to --token-file (0600) or, on a terminal, is shown once

Usage: aegis identity add [OPTIONS] --kind <KIND> <NAME>

Arguments:
  <NAME>  

Options:
      --json                     Machine-readable JSON output
      --kind <KIND>              ci or app
      --home <HOME>              AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                 ~/.local/share/aegis) [env: AEGIS_HOME=]
      --ttl <TTL>                Up to 90d [default: 30d]
      --project <PROJECT>        
      --env <ENV>                
      --service <SERVICE>        
      --unscoped                 No project, environment or service scope: the policy alone limits
                                 it
      --token-file <TOKEN_FILE>  A new private file (0600) for the token; refused where git would
                                 track it
  -h, --help                     Print help
  -V, --version                  Print version
```

### `aegis identity rotate`

```text
New token, same kind, scope and lifetime; the old token stops working at once

Usage: aegis identity rotate [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json                     Machine-readable JSON output
      --token-file <TOKEN_FILE>  
      --home <HOME>              AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                 ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help                     Print help
  -V, --version                  Print version
```

### `aegis identity remove`

```text
Revoke an identity

Usage: aegis identity remove [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
      --yes          
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis identity list`

```text
Usage: aegis identity list [OPTIONS]

Options:
      --all          
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis dest`

```text
Where a ref's value is deployed (SSM, Secrets Manager, GitHub, Cloudflare)

Usage: aegis dest [OPTIONS] <COMMAND>

Commands:
  add     Deploy a ref's value to a provider item (nothing is pushed until `sync apply`)
  list    Destinations and the result of their last push
  remove  Stop tracking a destination (its value stays where it is)
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis dest add`

```text
Deploy a ref's value to a provider item (nothing is pushed until `sync apply`)

Usage: aegis dest add [OPTIONS] --provider <PROVIDER> --item <ITEM> <REF>

Arguments:
  <REF>  

Options:
      --json                 Machine-readable JSON output
      --provider <PROVIDER>  
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --item <ITEM>          SSM parameter name, Secrets Manager secret name,
                             `actions/secrets/NAME`, `environments/ENV/secrets/NAME` (GitHub) or
                             `SCRIPT/secrets/NAME` (Cloudflare)
  -h, --help                 Print help
  -V, --version              Print version
```

### `aegis dest list`

```text
Destinations and the result of their last push

Usage: aegis dest list [OPTIONS]

Options:
      --json                 Machine-readable JSON output
      --ref <REF>            
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --provider <PROVIDER>  
  -h, --help                 Print help
  -V, --version              Print version
```

### `aegis dest remove`

```text
Stop tracking a destination (its value stays where it is)

Usage: aegis dest remove [OPTIONS] --provider <PROVIDER> --item <ITEM>

Options:
      --json                 Machine-readable JSON output
      --provider <PROVIDER>  
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --item <ITEM>          
  -h, --help                 Print help
  -V, --version              Print version
```

## `aegis sync`

```text
Compare destinations with their sources, and push values to them

Usage: aegis sync [OPTIONS] <COMMAND>

Commands:
  plan   Read-only: in_sync | drift | missing | unknown (write-only) | conflict, per destination
  apply  Push the source value to destinations in drift or missing
  help   Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis sync plan`

```text
Read-only: in_sync | drift | missing | unknown (write-only) | conflict, per destination

Usage: aegis sync plan [OPTIONS]

Options:
      --json                 Machine-readable JSON output
      --ref <REF>            
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --provider <PROVIDER>  
  -h, --help                 Print help
  -V, --version              Print version
```

### `aegis sync apply`

```text
Push the source value to destinations in drift or missing

Usage: aegis sync apply [OPTIONS]

Options:
      --json                 Machine-readable JSON output
      --ref <REF>            
      --home <HOME>          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                             ~/.local/share/aegis) [env: AEGIS_HOME=]
      --provider <PROVIDER>  
      --overwrite-conflicts  Also replace values changed at the destination after AEGIS pushed, or
                             there before
      --yes                  
  -h, --help                 Print help
  -V, --version              Print version
```

## `aegis doctor`

```text
Check installation, permissions and isolation

Usage: aegis doctor [OPTIONS]

Options:
      --connect <CONNECT>  Check an agent's view of a gateway instead (separate-user mode)
      --json               Machine-readable JSON output
      --home <HOME>        AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                           ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help               Print help
  -V, --version            Print version
```

## `aegis key`

```text
Vault identity management

Usage: aegis key [OPTIONS] <COMMAND>

Commands:
  rotate     New identity; re-encrypt all values
  retire     Delete identities retired by rotation
  export     Export the identity encrypted with a passphrase
  recipient  Print the public recipient
  help       Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis key rotate`

```text
New identity; re-encrypt all values

Usage: aegis key rotate [OPTIONS]

Options:
      --json         Machine-readable JSON output
  -y, --yes          
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis key retire`

```text
Delete identities retired by rotation

Usage: aegis key retire [OPTIONS]

Options:
      --json         Machine-readable JSON output
  -y, --yes          
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis key export`

```text
Export the identity encrypted with a passphrase

Usage: aegis key export [OPTIONS] --out <OUT>

Options:
      --json
          Machine-readable JSON output
      --out <OUT>
          
      --home <HOME>
          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
          [env: AEGIS_HOME=]
      --passphrase-file <PASSPHRASE_FILE>
          
  -h, --help
          Print help
  -V, --version
          Print version
```

### `aegis key recipient`

```text
Print the public recipient

Usage: aegis key recipient [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis backup`

```text
Create an encrypted backup (the identity is never included)

Usage: aegis backup [OPTIONS]

Options:
      --json                   Machine-readable JSON output
      --out <OUT>              Write a new encrypted backup here
      --home <HOME>            AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                               ~/.local/share/aegis) [env: AEGIS_HOME=]
      --verify <FILE>          Check an existing backup with this vault's identities; restores
                               nothing
      --recipient <RECIPIENT>  Additional age recipients (e.g. an offline recovery key)
  -h, --help                   Print help
  -V, --version                Print version
```

## `aegis restore`

```text
Restore a backup into an empty AEGIS home

Usage: aegis restore [OPTIONS] --from <FROM>

Options:
      --from <FROM>
          
      --json
          Machine-readable JSON output
      --home <HOME>
          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
          [env: AEGIS_HOME=]
      --identity-export <IDENTITY_EXPORT>
          Passphrase-encrypted export from `aegis key export`
      --identity-file <IDENTITY_FILE>
          Plain identity file (AGE-SECRET-KEY-PQ-…)
      --passphrase-file <PASSPHRASE_FILE>
          
      --backend <BACKEND>
          [default: file]
  -h, --help
          Print help
  -V, --version
          Print version
```

## `aegis device`

```text
Explicit encrypted transfer of chosen secrets to your other devices (ADR 0018)

Usage: aegis device [OPTIONS] <COMMAND>

Commands:
  card     Show this device's card (creating its identity on first use)
  add      Register another device from its card (compare the fingerprint on both screens)
  list     Devices this vault knows, their grants and package counters
  grant    Allow refs matching a pattern to flow to and from a device
  ungrant  Remove a grant
  revoke   Stop all future transfers with a device and list what it already knows
  export   Write an encrypted, signed package of the refs granted to a device
  import   Verify and apply a package made for this device
  help     Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis device card`

```text
Show this device's card (creating its identity on first use)

Usage: aegis device card [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --name <NAME>  Name this device (first use only)
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis device add`

```text
Register another device from its card (compare the fingerprint on both screens)

Usage: aegis device add [OPTIONS] --card <CARD> <NAME>

Arguments:
  <NAME>  

Options:
      --card <CARD>  The card line, or a file holding it, or - for stdin
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -y, --yes          
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis device list`

```text
Devices this vault knows, their grants and package counters

Usage: aegis device list [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis device grant`

```text
Allow refs matching a pattern to flow to and from a device

Usage: aegis device grant [OPTIONS] <NAME> <PATTERN>

Arguments:
  <NAME>     
  <PATTERN>  aegis://namespace/environment/* or an exact ref

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis device ungrant`

```text
Remove a grant

Usage: aegis device ungrant [OPTIONS] <NAME> <PATTERN>

Arguments:
  <NAME>     
  <PATTERN>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis device revoke`

```text
Stop all future transfers with a device and list what it already knows

Usage: aegis device revoke [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
  -y, --yes          
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis device export`

```text
Write an encrypted, signed package of the refs granted to a device

Usage: aegis device export [OPTIONS] --out <OUT> <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
      --out <OUT>    
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
      --only <ONLY>  Narrow the package to refs matching this pattern
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis device import`

```text
Verify and apply a package made for this device

Usage: aegis device import [OPTIONS] <FILE>

Arguments:
  <FILE>  

Options:
      --json             Machine-readable JSON output
      --prefer <PREFER>  On conflict: keep the local value, or store the incoming one as a new
                         version
      --dry-run          
      --home <HOME>      AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                         ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help             Print help
  -V, --version          Print version
```

## `aegis session`

```text
Agent / CI sessions

Usage: aegis session [OPTIONS] <COMMAND>

Commands:
  create  
  renew   Create or renew the session of agent clients (what `aegis client` runs). A renewed session
          keeps its id and approvals; its old token stops working
  list    
  revoke  
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis session create`

```text
Usage: aegis session create [OPTIONS]

Options:
      --agent <AGENT>      
      --json               Machine-readable JSON output
      --ci <CI>            
      --home <HOME>        AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                           ~/.local/share/aegis) [env: AEGIS_HOME=]
      --ttl <TTL>          [default: 8h]
      --project <PROJECT>  
      --env <ENV>          
      --service <SERVICE>  
      --note <NOTE>        
  -h, --help               Print help
  -V, --version            Print version
```

### `aegis session renew`

```text
Create or renew the session of agent clients (what `aegis client` runs). A renewed session keeps its
id and approvals; its old token stops working

Usage: aegis session renew [OPTIONS] --agent <AGENTS>

Options:
      --agent <AGENTS>  
      --json            Machine-readable JSON output
      --home <HOME>     AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                        ~/.local/share/aegis) [env: AEGIS_HOME=]
      --ttl <TTL>       [default: 7d]
  -h, --help            Print help
  -V, --version         Print version
```

### `aegis session list`

```text
Usage: aegis session list [OPTIONS]

Options:
      --all          
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis session revoke`

```text
Usage: aegis session revoke [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis access`

```text
Access requests from agents

Usage: aegis access [OPTIONS] <COMMAND>

Commands:
  list     
  approve  
  deny     
  help     Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis access list`

```text
Usage: aegis access list [OPTIONS]

Options:
      --json               Machine-readable JSON output
      --status <STATUS>    
      --home <HOME>        AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                           ~/.local/share/aegis) [env: AEGIS_HOME=]
      --session <SESSION>  
  -h, --help               Print help
  -V, --version            Print version
```

### `aegis access approve`

```text
Usage: aegis access approve [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --json         Machine-readable JSON output
      --ttl <TTL>    How long the approval lasts (default 1h, at most 7d) [default: 1h]
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -y, --yes          
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis access deny`

```text
Usage: aegis access deny [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --json         Machine-readable JSON output
  -y, --yes          
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis profile`

```text
Run profiles approved for agents (ADR 0012)

Usage: aegis profile [OPTIONS] <COMMAND>

Commands:
  approve  Snapshot a manifest profile so agent sessions may run it (human only)
  list     Approved profiles
  revoke   Withdraw an approval
  help     Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis profile approve`

```text
Snapshot a manifest profile so agent sessions may run it (human only)

Usage: aegis profile approve [OPTIONS] <NAME>

Arguments:
  <NAME>  Profile name in aegis.yaml

Options:
      --env <ENV>               
      --json                    Machine-readable JSON output
      --home <HOME>             AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                ~/.local/share/aegis) [env: AEGIS_HOME=]
      --manifest <MANIFEST>     
      --project <PROJECT>       An indexed project (name or id): its aegis.yaml
      --dry-run                 Show the snapshot that would be approved; store nothing
      --expect-sha256 <SHA256>  Approve only if the snapshot still has this SHA-256 (what you
                                reviewed)
  -y, --yes                     
  -h, --help                    Print help
  -V, --version                 Print version
```

### `aegis profile list`

```text
Approved profiles

Usage: aegis profile list [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis profile revoke`

```text
Withdraw an approval

Usage: aegis profile revoke [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis policy`

```text
Access policy

Usage: aegis policy [OPTIONS] <COMMAND>

Commands:
  apply  
  show   
  test   Run a policy test suite (YAML cases)
  help   Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis policy apply`

```text
Usage: aegis policy apply [OPTIONS] <FILE>

Arguments:
  <FILE>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis policy show`

```text
Usage: aegis policy show [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis policy test`

```text
Run a policy test suite (YAML cases)

Usage: aegis policy test [OPTIONS] <SUITE>

Arguments:
  <SUITE>  

Options:
      --json             Machine-readable JSON output
      --policy <POLICY>  Test this policy file instead of the active one
      --home <HOME>      AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                         ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help             Print help
  -V, --version          Print version
```

## `aegis service`

```text
Brokered service manifests

Usage: aegis service [OPTIONS] <COMMAND>

Commands:
  apply     
  list      
  describe  
  remove    
  help      Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis service apply`

```text
Usage: aegis service apply [OPTIONS] <FILE>

Arguments:
  <FILE>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis service list`

```text
Usage: aegis service list [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis service describe`

```text
Usage: aegis service describe [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis service remove`

```text
Usage: aegis service remove [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis gateway`

```text
Agent gateway (credential broker)

Usage: aegis gateway [OPTIONS] <COMMAND>

Commands:
  serve   Run the gateway in the foreground
  invoke  Invoke a service operation (session token from AEGIS_SESSION_TOKEN)
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis gateway serve`

```text
Run the gateway in the foreground

Usage: aegis gateway serve [OPTIONS]

Options:
      --allow-weak-isolation     
      --json                     Machine-readable JSON output
      --home <HOME>              AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                 ~/.local/share/aegis) [env: AEGIS_HOME=]
      --socket <SOCKET>          
      --allow-user <ALLOW_USER>  Let these local users connect (separate-user mode). Needs --socket
                                 outside AEGIS_HOME, in a directory only the gateway user can write
      --allow-uid <ALLOW_UID>    
      --owner-socket <PATH>      Also serve the owner plane on this socket (ADR 0019)
      --owner-user <OWNER_USER>  Users allowed on the owner socket (their requests still need
                                 presence)
  -h, --help                     Print help
  -V, --version                  Print version
```

### `aegis gateway invoke`

```text
Invoke a service operation (session token from AEGIS_SESSION_TOKEN)

Usage: aegis gateway invoke [OPTIONS] <SERVICE> <OPERATION>

Arguments:
  <SERVICE>    
  <OPERATION>  

Options:
      --json             Machine-readable JSON output
      --param <PARAM>    
      --home <HOME>      AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                         ~/.local/share/aegis) [env: AEGIS_HOME=]
      --query <QUERY>    
      --header <HEADER>  
      --body <BODY>      
      --socket <SOCKET>  
  -h, --help             Print help
  -V, --version          Print version
```

## `aegis mcp`

```text
Serve MCP over stdio (session token from AEGIS_SESSION_TOKEN)

Usage: aegis mcp [OPTIONS]

Options:
      --json                     Machine-readable JSON output
      --token-file <TOKEN_FILE>  
      --connect <CONNECT>        Forward every tool call to the gateway at this socket; never open
                                 AEGIS_HOME (agent on another OS user, ADR 0014). Env:
                                 AEGIS_GATEWAY_SOCKET [env: AEGIS_GATEWAY_SOCKET=]
      --home <HOME>              AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                 ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help                     Print help
  -V, --version                  Print version
```

## `aegis audit`

```text
Audit log

Usage: aegis audit [OPTIONS] <COMMAND>

Commands:
  list    
  verify  
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis audit list`

```text
Usage: aegis audit list [OPTIONS]

Options:
      --action <ACTION>    
      --json               Machine-readable JSON output
      --home <HOME>        AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                           ~/.local/share/aegis) [env: AEGIS_HOME=]
      --session <SESSION>  
      --outcome <OUTCOME>  
      --limit <LIMIT>      [default: 100]
  -h, --help               Print help
  -V, --version            Print version
```

### `aegis audit verify`

```text
Usage: aegis audit verify [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis isolation`

```text
Separate-user mode: the custodian user and its gateway service (docs/isolation.md)

Usage: aegis isolation [OPTIONS] <COMMAND>

Commands:
  setup    Create the custodian user and the gateway service. Prints the plan; changes the system
           only with --apply, under sudo. Safe to repeat
  refresh  After an upgrade: copy this aegis to the gateway's root-owned path and restart the
           service. Prints the plan; changes the system only with --apply, under sudo
  remove   Stop the service and delete the custodian user. Keeps the vault unless --purge
  help     Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis isolation setup`

```text
Create the custodian user and the gateway service. Prints the plan; changes the system only with
--apply, under sudo. Safe to repeat

Usage: aegis isolation setup [OPTIONS]

Options:
      --agent-user <AGENT_USER>  The account your agents run as (repeatable). Default: the invoking
                                 user
      --json                     Machine-readable JSON output
      --home <HOME>              AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                 ~/.local/share/aegis) [env: AEGIS_HOME=]
      --owner-user <OWNER_USER>  The account Studio and `aegis owner` run as (repeatable). Default:
                                 the invoking user. Its requests still need a presence signature
                                 (ADR 0019)
      --no-owner-plane           Do not serve the owner plane
      --apply                    
  -h, --help                     Print help
  -V, --version                  Print version
```

### `aegis isolation refresh`

```text
After an upgrade: copy this aegis to the gateway's root-owned path and restart the service. Prints
the plan; changes the system only with --apply, under sudo

Usage: aegis isolation refresh [OPTIONS]

Options:
      --apply        
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis isolation remove`

```text
Stop the service and delete the custodian user. Keeps the vault unless --purge

Usage: aegis isolation remove [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --purge        
      --apply        
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis admin`

```text
Run an aegis command as the custodian of separate-user mode (uses sudo)

Usage: aegis admin [OPTIONS] [COMMAND]...

Arguments:
  [COMMAND]...  The command and its arguments, e.g. `aegis admin access list`

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis client`

```text
Agent clients on this machine: session, token file and MCP registration

Usage: aegis client [OPTIONS] <COMMAND>

Commands:
  add     New session for a client; its token goes to ~/.config/aegis/<name>.token (0600) and the
          MCP server is registered in the client (claude-code, codex)
  renew   Renew the session of every client that has a token file: new tokens, same approvals.
          Running agents pick them up; in separate-user mode it asks for Touch ID, not sudo
  remove  Revoke a client's sessions, delete its token file and its MCP registration
  help    Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis client add`

```text
New session for a client; its token goes to ~/.config/aegis/<name>.token (0600) and the MCP server
is registered in the client (claude-code, codex)

Usage: aegis client add [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
      --ttl <TTL>    [default: 7d]
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
      --no-register  Only create the session and the token file
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis client renew`

```text
Renew the session of every client that has a token file: new tokens, same approvals. Running agents
pick them up; in separate-user mode it asks for Touch ID, not sudo

Usage: aegis client renew [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --ttl <TTL>    [default: 7d]
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis client remove`

```text
Revoke a client's sessions, delete its token file and its MCP registration

Usage: aegis client remove [OPTIONS] <NAME>

Arguments:
  <NAME>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis owner`

```text
The owner plane: presence key, and values through the custodian (ADR 0019)

Usage: aegis owner [OPTIONS] <COMMAND>

Commands:
  init      Create your presence key (Touch ID) and enroll it with the custodian (uses sudo)
  register  [custodian] Enroll a presence public key (base64 P-256)
  keys      [custodian] List enrolled presence keys
  revoke    [custodian] Revoke a presence key and the owner sessions it opened
  status    What the owner plane offers on this machine
  reveal    Show a value on this terminal (Touch ID)
  copy      Copy a value to the clipboard, hidden from history, cleared afterwards (Touch ID)
  put       Store a value through the custodian (Touch ID)
  fill      Type the values that are missing, all with one confirmation (Touch ID): what agents
            asked for, and what the aegis.yaml found from here names and AEGIS does not have
  setup     Set up every project under a directory with one confirmation (Touch ID)
  allow     Let agents run commands with a project's development values, in any worktree (Touch ID)
  disallow  Agents may no longer use a project's values
  allowed   Projects whose development values agents may use
  requests  What agents are waiting for
  approve   Approve an access request (Touch ID)
  deny      Refuse an access request
  run       Run an approved profile's command with its values (Touch ID)
  help      Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner init`

```text
Create your presence key (Touch ID) and enroll it with the custodian (uses sudo)

Usage: aegis owner init [OPTIONS]

Options:
      --json           Machine-readable JSON output
      --label <LABEL>  
      --home <HOME>    AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                       ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help           Print help
  -V, --version        Print version
```

### `aegis owner register`

```text
[custodian] Enroll a presence public key (base64 P-256)

Usage: aegis owner register [OPTIONS] --public-key <PUBLIC_KEY>

Options:
      --json                     Machine-readable JSON output
      --public-key <PUBLIC_KEY>  
      --home <HOME>              AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                 ~/.local/share/aegis) [env: AEGIS_HOME=]
      --kind <KIND>              secure_enclave, or software (no presence guarantee; tests only)
                                 [default: secure_enclave]
      --label <LABEL>            
  -h, --help                     Print help
  -V, --version                  Print version
```

### `aegis owner keys`

```text
[custodian] List enrolled presence keys

Usage: aegis owner keys [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner revoke`

```text
[custodian] Revoke a presence key and the owner sessions it opened

Usage: aegis owner revoke [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner status`

```text
What the owner plane offers on this machine

Usage: aegis owner status [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner reveal`

```text
Show a value on this terminal (Touch ID)

Usage: aegis owner reveal [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --at-version <N>  
      --json            Machine-readable JSON output
      --home <HOME>     AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                        ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help            Print help
  -V, --version         Print version
```

### `aegis owner copy`

```text
Copy a value to the clipboard, hidden from history, cleared afterwards (Touch ID)

Usage: aegis owner copy [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --at-version <N>             
      --json                       Machine-readable JSON output
      --clear-after <CLEAR_AFTER>  [default: 30]
      --home <HOME>                AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                   ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help                       Print help
  -V, --version                    Print version
```

### `aegis owner put`

```text
Store a value through the custodian (Touch ID)

Usage: aegis owner put [OPTIONS] <REF>

Arguments:
  <REF>  

Options:
      --json                       Machine-readable JSON output
      --type <TYPE>                
      --from-file <PATH>           
      --home <HOME>                AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                                   ~/.local/share/aegis) [env: AEGIS_HOME=]
      --description <DESCRIPTION>  
  -h, --help                       Print help
  -V, --version                    Print version
```

### `aegis owner fill`

```text
Type the values that are missing, all with one confirmation (Touch ID): what agents asked for, and
what the aegis.yaml found from here names and AEGIS does not have

Usage: aegis owner fill [OPTIONS] [REF|VARIABLE]...

Arguments:
  [REF|VARIABLE]...  Only these: references, or variables of the aegis.yaml found from here

Options:
      --from <PATH>  Take the missing values from this dotenv file instead of typing them (the file
                     is not modified)
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -y, --yes          
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner setup`

```text
Set up every project under a directory with one confirmation (Touch ID)

Finds the repositories, writes the aegis.yaml of those that have none, stores the development values
their local .env files hold and AEGIS does not, and lets agents use the development values of every
project. It shows the plan first, by name. Env files are not modified, stored values are not
replaced, and nothing is committed. Running it again only adds what is new.

Usage: aegis owner setup [OPTIONS] [DIR]

Arguments:
  [DIR]
          Where your projects are (default: the current directory)

Options:
      --dry-run
          Show the plan; change nothing

      --json
          Machine-readable JSON output

      --home <HOME>
          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
          
          [env: AEGIS_HOME=]

      --no-allow
          Do not let agents use the values: allow the projects yourself

  -y, --yes
          

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

### `aegis owner allow`

```text
Let agents run commands with a project's development values, in any worktree (Touch ID)

Without a name, the project is the one of the aegis.yaml found from here, and the other namespaces
it refers to are shared with it after you confirm them.

Usage: aegis owner allow [OPTIONS] [PROJECT]

Arguments:
  [PROJECT]
          

Options:
      --all
          Every project, those you create later included

      --json
          Machine-readable JSON output

      --env <ENV>
          [default: development]

      --home <HOME>
          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
          
          [env: AEGIS_HOME=]

      --share <NAMESPACE>
          Also share this namespace with the project (repeatable)

  -y, --yes
          

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

### `aegis owner disallow`

```text
Agents may no longer use a project's values

Usage: aegis owner disallow [OPTIONS] [PROJECT]

Arguments:
  [PROJECT]  

Options:
      --all          Withdraw every grant
      --json         Machine-readable JSON output
      --env <ENV>    
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner allowed`

```text
Projects whose development values agents may use

Usage: aegis owner allowed [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner requests`

```text
What agents are waiting for

Usage: aegis owner requests [OPTIONS]

Options:
      --all          Decided requests too
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner approve`

```text
Approve an access request (Touch ID)

Usage: aegis owner approve [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --json         Machine-readable JSON output
      --ttl <TTL>    [default: 1h]
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner deny`

```text
Refuse an access request

Usage: aegis owner deny [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis owner run`

```text
Run an approved profile's command with its values (Touch ID)

The project and environment come from the aegis.yaml found from here unless given. Only an approved
snapshot runs, in the directory of the manifest it was approved from.

Usage: aegis owner run [OPTIONS] --profile <PROFILE>

Options:
      --json
          Machine-readable JSON output

      --profile <PROFILE>
          

      --home <HOME>
          AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis, ~/.local/share/aegis)
          
          [env: AEGIS_HOME=]

      --project <PROJECT>
          The project (default: the `project` of the aegis.yaml found from here)

      --env <ENV>
          The environment (default: the profile's, else the manifest's)

      --manifest <PATH>
          

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

## `aegis version`

```text
Print version information (with --json: also the registry schema it supports)

Usage: aegis version [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis self`

```text
This binary's life cycle: check for a release, update, roll back (docs/install.md)

Usage: aegis self [OPTIONS] <COMMAND>

Commands:
  check     Is a newer release available, and how is this aegis installed? (cached for an hour)
  update    Install a release: standalone installs are swapped in place after verification; Homebrew
            and cargo get their own command (run with --yes). Never touches AEGIS_HOME
  rollback  Go back to the version before the last `self update` (standalone installs)
  help      Print this message or the help of the given subcommand(s)

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis self check`

```text
Is a newer release available, and how is this aegis installed? (cached for an hour)

Usage: aegis self check [OPTIONS]

Options:
      --json         Machine-readable JSON output
      --refresh      Ask the release source again instead of using the cached answer
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```

### `aegis self update`

```text
Install a release: standalone installs are swapped in place after verification; Homebrew and cargo
get their own command (run with --yes). Never touches AEGIS_HOME

Usage: aegis self update [OPTIONS]

Options:
      --json             Machine-readable JSON output
      --version <X.Y.Z>  The version to install (default: the latest release)
      --dry-run          Show what would happen; change nothing
      --home <HOME>      AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                         ~/.local/share/aegis) [env: AEGIS_HOME=]
      --yes              Do not ask for confirmation (and, for Homebrew/cargo, run their command)
  -h, --help             Print help
```

### `aegis self rollback`

```text
Go back to the version before the last `self update` (standalone installs)

Usage: aegis self rollback [OPTIONS]

Options:
      --dry-run      
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
      --yes          
  -h, --help         Print help
  -V, --version      Print version
```

## `aegis completions`

```text
Shell completions

Usage: aegis completions [OPTIONS] <SHELL>

Arguments:
  <SHELL>  [possible values: bash, elvish, fish, powershell, zsh]

Options:
      --json         Machine-readable JSON output
      --home <HOME>  AEGIS home directory (default: $AEGIS_HOME, $XDG_DATA_HOME/aegis,
                     ~/.local/share/aegis) [env: AEGIS_HOME=]
  -h, --help         Print help
  -V, --version      Print version
```
