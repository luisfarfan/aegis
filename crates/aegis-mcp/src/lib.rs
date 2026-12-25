//! AEGIS MCP server over STDIO (ADR 0004, docs/mcp.md).
//!
//! Supports the stateless 2026-07-28 protocol (per-request `_meta` version, `server/discover`)
//! and the legacy `initialize` handshake (2025-11-25, 2025-06-18, 2025-03-26).
//!
//! Security properties (THREAT_MODEL T13–T18):
//! * there is no tool that returns a secret value and no tool that runs commands;
//! * the process never unlocks the vault: brokered calls go to the gateway socket;
//! * in connect mode (`aegis mcp --connect`, ADR 0014) the process does not touch
//!   `AEGIS_HOME` at all: every tool call is executed by the gateway, which runs as another
//!   OS user;
//! * every call is authenticated with a human-issued session token and authorized
//!   against the session scope and the active policy;
//! * every result passes an output guard that withholds anything matching a credential
//!   detector, and is size-capped;
//! * every call is audited (arguments are not stored verbatim).

mod tools;

use aegis_core::paths::AegisHome;
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub const LATEST: &str = "2026-07-28";
pub const LEGACY: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const MAX_LINE: usize = 1024 * 1024;
pub const MAX_OUTPUT: usize = 256 * 1024;

const INSTRUCTIONS: &str = "AEGIS exposes metadata about secrets and configuration (names, references, locations, dependencies, validation) and brokered calls to declared services. It never returns secret values. \
To run a program with a project's development secrets, run it yourself in your shell: `aegis run -- <command>` in the project (any worktree). It reads the project's aegis.yaml; if there is none, create it with `aegis project init` and commit it. If the project is not allowed yet, ask the owner to run `aegis owner allow` in it once. \
If a secret is missing, call secrets_request_access with operation secret.write and the reference to create (never a value); the owner types the value with `aegis owner fill` or in AEGIS Studio. \
To use a service, call services_describe, then services_invoke; if access needs approval, call secrets_request_access and ask the owner to approve it in AEGIS Studio or with `aegis owner approve <id>`. \
If a call says the session expired or was revoked, ask the owner to run `aegis client renew`; the next call uses the new session, with no restart.";

pub const ERR_PARSE: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD: i64 = -32601;
pub const ERR_PARAMS: i64 = -32602;
pub const ERR_UNSUPPORTED_VERSION: i64 = -32022;

pub struct Server {
    pub(crate) home: AegisHome,
    token: Token,
    pub(crate) socket: PathBuf,
    legacy_version: Option<String>,
    /// Forward every tool call to the gateway instead of opening `AEGIS_HOME`.
    remote: bool,
    /// The caller was verified to run as another OS user (set by the gateway).
    pub(crate) isolated: bool,
}

/// Where the session token comes from.
enum Token {
    None,
    Fixed(Zeroizing<String>),
    /// Read again on every call: `aegis client renew` replaces the file while this server,
    /// and the agent session it belongs to, keep running.
    File(PathBuf),
}

impl From<Option<Zeroizing<String>>> for Token {
    fn from(t: Option<Zeroizing<String>>) -> Self {
        t.map(Token::Fixed).unwrap_or(Token::None)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Era {
    Modern,
    Legacy,
}

fn rpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = json!({"code": code, "message": message});
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": e})
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn server_info() -> Value {
    json!({"name": "aegis", "title": "AEGIS secrets & configuration", "version": aegis_core::VERSION})
}

pub fn supported_versions() -> Vec<&'static str> {
    supported()
}

fn supported() -> Vec<&'static str> {
    let mut v = vec![LATEST];
    v.extend_from_slice(LEGACY);
    v
}

impl Server {
    pub fn new(home: AegisHome, token: Option<Zeroizing<String>>) -> Self {
        let socket = home.socket_path();
        Self {
            home,
            token: token.into(),
            socket,
            legacy_version: None,
            remote: false,
            isolated: false,
        }
    }

    /// Connect mode: tool calls are executed by the gateway at `socket`; this process never
    /// opens `AEGIS_HOME` (ADR 0014).
    pub fn connect(socket: PathBuf, token: Option<Zeroizing<String>>) -> Self {
        Self {
            home: AegisHome::at(PathBuf::from("/nonexistent/aegis-connect-mode")),
            token: token.into(),
            socket,
            legacy_version: None,
            remote: true,
            isolated: false,
        }
    }

    pub fn with_socket(mut self, socket: PathBuf) -> Self {
        self.socket = socket;
        self
    }

    /// Take the session token from this file, on every call.
    pub fn with_token_file(mut self, path: PathBuf) -> Self {
        self.token = Token::File(path);
        self
    }

    /// The session token to use now.
    pub(crate) fn token(&self) -> Result<Zeroizing<String>, String> {
        match &self.token {
            Token::Fixed(t) => Ok(t.clone()),
            Token::File(p) => aegis_core::session::read_token_file(p).map_err(|e| match e.hint {
                Some(h) => format!("{} ({h})", e.message),
                None => e.message,
            }),
            Token::None => Err("no AEGIS session: the owner of this machine creates one with `aegis client add <client>`, which also registers this MCP server with its token file".into()),
        }
    }

    /// Handle one JSON-RPC message; returns the response (None for notifications).
    pub fn handle_line(&mut self, line: &str) -> Option<Value> {
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return Some(rpc_error(Value::Null, ERR_PARSE, "Parse error", None)),
        };
        let Some(obj) = msg.as_object() else {
            return Some(rpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request: batches are not supported",
                None,
            ));
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(rpc_error(
                obj.get("id").cloned().unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "Invalid Request",
                None,
            ));
        }
        let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
        let params = obj.get("params").cloned().unwrap_or(json!({}));
        let Some(id) = obj.get("id").cloned() else {
            // notifications: initialized, cancelled, … — nothing to answer
            return None;
        };
        if method.is_empty() {
            return Some(rpc_error(id, ERR_INVALID_REQUEST, "Invalid Request", None));
        }
        Some(self.dispatch(id, method, &params))
    }

    fn dispatch(&mut self, id: Value, method: &str, params: &Value) -> Value {
        if method == "initialize" {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let v = if LEGACY.contains(&requested) {
                requested
            } else {
                LEGACY[0]
            };
            self.legacy_version = Some(v.to_string());
            return rpc_result(
                id,
                json!({"protocolVersion": v, "capabilities": {"tools": {"listChanged": false}}, "serverInfo": server_info(), "instructions": INSTRUCTIONS}),
            );
        }
        if method == "server/discover" {
            return rpc_result(
                id,
                json!({"resultType": "complete", "supportedVersions": supported(), "capabilities": {"tools": {}},
                       "_meta": {"io.modelcontextprotocol/serverInfo": server_info()}, "instructions": INSTRUCTIONS,
                       "ttlMs": 3_600_000, "cacheScope": "public"}),
            );
        }
        let era = match params.get("_meta").and_then(|m| m.get(META_VERSION)) {
            Some(Value::String(v)) if v == LATEST => Era::Modern,
            Some(Value::String(v)) if LEGACY.contains(&v.as_str()) => Era::Legacy,
            Some(other) => {
                return rpc_error(
                    id,
                    ERR_UNSUPPORTED_VERSION,
                    "Unsupported protocol version",
                    Some(json!({"supported": supported(), "requested": other})),
                );
            }
            None if self.legacy_version.is_some() => Era::Legacy,
            None if method == "ping" => Era::Legacy,
            None => {
                return rpc_error(
                    id,
                    ERR_INVALID_REQUEST,
                    "Server not initialized: send initialize, or use the 2026-07-28 per-request _meta protocol version",
                    None,
                );
            }
        };
        let finish = |mut r: Value| {
            if era == Era::Modern {
                r["resultType"] = json!("complete");
            }
            r
        };
        match method {
            "ping" => rpc_result(id, finish(json!({}))),
            "tools/list" => {
                let mut r = json!({"tools": tools::definitions()});
                if era == Era::Modern {
                    r["ttlMs"] = json!(300_000);
                    r["cacheScope"] = json!("public");
                }
                rpc_result(id, finish(r))
            }
            "tools/call" => {
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return rpc_error(id, ERR_PARAMS, "Invalid params: missing tool name", None);
                };
                if !tools::exists(name) {
                    return rpc_error(id, ERR_PARAMS, &format!("Unknown tool: {name}"), None);
                }
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                rpc_result(id, finish(self.call(name, args)))
            }
            _ => rpc_error(id, ERR_METHOD, "Method not found", None),
        }
    }

    fn call(&self, name: &str, args: Value) -> Value {
        let result = if self.remote {
            self.forward(name, args)
        } else {
            tools::call(self, name, args)
        };
        let (payload, is_error) = match result {
            Ok(v) => (v, false),
            Err(m) => (json!({"error": m}), true),
        };
        let (payload, is_error) = guard_output(payload, is_error);
        let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
        json!({"content": [{"type": "text", "text": text}], "structuredContent": payload, "isError": is_error})
    }

    fn forward(&self, name: &str, args: Value) -> Result<Value, String> {
        if !tools::exists(name) {
            return Err(format!("unknown tool: {name}"));
        }
        let token = self.token()?;
        let resp = aegis_gateway::client::plane(
            &self.socket,
            &aegis_gateway::PlaneRequest::Tool {
                session_token: token.to_string(),
                tool: name.to_string(),
                arguments: args,
            },
            std::time::Duration::from_secs(90),
        )?;
        match (resp.result, resp.error) {
            (Some(v), None) if resp.ok => Ok(v),
            (_, Some(e)) => Err(e.message),
            _ => Err("invalid response from the gateway".into()),
        }
    }

    /// Serve newline-delimited JSON-RPC over stdin/stdout. Diagnostics go to stderr only.
    pub fn run_stdio(&mut self) -> std::io::Result<()> {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        let mut out = std::io::stdout().lock();
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n =
                std::io::Read::take(&mut input, MAX_LINE as u64 + 1).read_until(b'\n', &mut buf)?;
            if n == 0 {
                return Ok(());
            }
            if n > MAX_LINE && buf.last() != Some(&b'\n') {
                // discard the rest of the oversized line
                let mut sink = Vec::new();
                input.read_until(b'\n', &mut sink)?;
                let e = rpc_error(Value::Null, ERR_INVALID_REQUEST, "Request too large", None);
                writeln!(out, "{e}")?;
                out.flush()?;
                continue;
            }
            let line = String::from_utf8_lossy(&buf);
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_line(line) {
                writeln!(out, "{resp}")?;
                out.flush()?;
            }
        }
    }
}

/// Last line of defence (THREAT_MODEL T16): never emit anything that looks like a credential,
/// and never emit more than MAX_OUTPUT bytes.
pub fn guard_output(payload: Value, is_error: bool) -> (Value, bool) {
    let s = serde_json::to_string(&payload).unwrap_or_default();
    // Scan every string (decoded, so JSON escapes cannot hide a match) and the serialized
    // form, with no per-line length limit.
    let mut kinds: Vec<&str> = aegis_core::discovery::classify::detect_all(&s);
    fn walk(v: &Value, kinds: &mut Vec<&'static str>) {
        match v {
            Value::String(t) => {
                for k in aegis_core::discovery::classify::detect_all(t) {
                    if !kinds.contains(&k) {
                        kinds.push(k);
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, kinds)),
            Value::Object(o) => o.iter().for_each(|(k, x)| {
                walk(&Value::String(k.clone()), kinds);
                walk(x, kinds)
            }),
            _ => {}
        }
    }
    walk(&payload, &mut kinds);
    if !kinds.is_empty() {
        return (
            json!({"error": "output withheld: it matched a credential pattern", "detectors": kinds}),
            true,
        );
    }
    if s.len() > MAX_OUTPUT {
        return (
            json!({"error": "output too large; narrow the query (use limit or filters)"}),
            true,
        );
    }
    (payload, is_error)
}

/// Execute one tool for an agent connected to the gateway from another OS user (ADR 0014).
/// The gateway installs this as its tool handler; the output guard runs here, on the
/// custodian side, before anything crosses the socket.
pub fn execute_tool(
    home: AegisHome,
    socket: PathBuf,
    token: &str,
    name: &str,
    args: Value,
) -> Result<Value, String> {
    let server = Server {
        home,
        token: Token::Fixed(Zeroizing::new(token.to_string())),
        socket,
        legacy_version: None,
        remote: false,
        isolated: true,
    };
    let (payload, is_error) = match tools::call(&server, name, args) {
        Ok(v) => guard_output(v, false),
        Err(m) => guard_output(json!({"error": m}), true),
    };
    if is_error {
        Err(payload
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("error")
            .to_string())
    } else {
        Ok(payload)
    }
}
