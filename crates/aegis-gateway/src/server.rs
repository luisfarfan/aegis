//! Gateway server.

use crate::net::{GuardedResolver, is_public};
use crate::protocol::{
    InvokeRequest, InvokeResponse, MAX_REQUEST_LINE, PlaneRequest, PlaneResponse,
};
use aegis_core::audit::{self, Actor};
use aegis_core::error::Error;
use aegis_core::paths::AegisHome;
use aegis_core::policy::Request;
use aegis_core::registry::Registry;
use aegis_core::secret::SecretValue;
use aegis_core::services::{BodyKind, Scheme, Sensitivity, ServiceManifest};
use aegis_core::vault::{Isolation, Vault};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

static SAFE_PARAM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._~-]{1,128}$").unwrap());
static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9_-]{1,64}$").unwrap());

const RESPONSE_HEADER_ALLOWLIST: &[&str] = &[
    "content-type",
    "content-language",
    "retry-after",
    "x-request-id",
    "etag",
    "last-modified",
    "cache-control",
];

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub home: AegisHome,
    /// Permit `sensitivity: high` services without keychain/separate-user isolation.
    pub allow_weak_isolation: bool,
    /// Additional UIDs allowed to connect (default: only the gateway's own UID).
    pub allowed_uids: Vec<u32>,
    pub max_connections: usize,
    /// The socket lives outside `AEGIS_HOME` and is reachable by other local users
    /// (separate-user mode, ADR 0014). Who may use it is still decided by `allowed_uids`.
    pub shared_socket: bool,
}

/// Executes an MCP tool for an agent that connected over the socket (installed by the CLI,
/// which links `aegis-mcp`): `(session token, tool name, arguments)`.
pub type ToolHandler =
    Arc<dyn Fn(&str, &str, serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync>;

struct State {
    cfg: GatewayConfig,
    /// Reloaded when another process rotates or retires keys (`keys/generation`).
    vault: Mutex<Arc<Vault>>,
    own_uid: u32,
    conn_limit: Arc<Semaphore>,
    service_limits: Mutex<HashMap<String, (u32, Arc<Semaphore>)>>,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
    clients: Mutex<HashMap<(bool, bool), reqwest::Client>>,
    tool_handler: Option<ToolHandler>,
    /// The owner plane (ADR 0019): its socket and the UIDs allowed to reach it.
    owner: Option<(std::path::PathBuf, Vec<u32>)>,
    /// Idle registry connections, tagged with the database file they were opened on.
    registries: Mutex<Vec<(Registry, (u64, u64))>>,
}

/// At most this many idle registry connections are kept.
const IDLE_REGISTRIES: usize = 16;

/// A registry connection borrowed from the gateway; it goes back to the pool when dropped.
struct PooledRegistry<'a> {
    st: &'a State,
    reg: Option<(Registry, (u64, u64))>,
}

impl std::ops::Deref for PooledRegistry<'_> {
    type Target = Registry;
    fn deref(&self) -> &Registry {
        &self.reg.as_ref().expect("present until dropped").0
    }
}

impl Drop for PooledRegistry<'_> {
    fn drop(&mut self) {
        if let Some(r) = self.reg.take() {
            let mut idle = self.st.registries.lock().unwrap();
            if idle.len() < IDLE_REGISTRIES {
                idle.push(r);
            }
        }
    }
}

pub struct Gateway {
    state: Arc<State>,
}

fn own_uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }
}

impl Gateway {
    pub fn new(cfg: GatewayConfig) -> aegis_core::Result<Self> {
        let vault = Vault::unlock(&cfg.home)?;
        aegis_core::paths::set_no_core_dumps();
        Ok(Self {
            state: Arc::new(State {
                conn_limit: Arc::new(Semaphore::new(cfg.max_connections.max(1))),
                cfg,
                vault: Mutex::new(Arc::new(vault)),
                own_uid: own_uid(),
                service_limits: Mutex::new(HashMap::new()),
                buckets: Mutex::new(HashMap::new()),
                clients: Mutex::new(HashMap::new()),
                tool_handler: None,
                owner: None,
                registries: Mutex::new(Vec::new()),
            }),
        })
    }

    /// Serve MCP tool calls from agents that connect over the socket (`aegis mcp --connect`).
    pub fn with_tool_handler(mut self, h: ToolHandler) -> Self {
        if let Some(st) = Arc::get_mut(&mut self.state) {
            st.tool_handler = Some(h);
        }
        self
    }

    /// Also serve the owner plane (ADR 0019) on `socket`, for these UIDs only. Every request
    /// there needs an owner session opened with a presence signature, and value-returning
    /// or widening requests need a signature of their own.
    pub fn with_owner_plane(mut self, socket: std::path::PathBuf, uids: Vec<u32>) -> Self {
        if let Some(st) = Arc::get_mut(&mut self.state) {
            st.owner = Some((socket, uids));
        }
        self
    }

    /// Where the identity is kept. This is **not** agent isolation: a keychain item is
    /// readable by any process of the same user that the keychain lets in (ADR 0014). Only a
    /// caller with a different UID than the gateway is isolated.
    pub fn isolation(&self) -> Isolation {
        self.state.vault.lock().unwrap().isolation()
    }

    /// Bind the socket (0600 inside the 0700 run dir) and serve until `shutdown` resolves.
    pub async fn serve(
        &self,
        socket: &std::path::Path,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> aegis_core::Result<()> {
        if let Some(dir) = socket.parent() {
            if self.state.cfg.shared_socket {
                check_shared_dir(dir)?;
            } else {
                aegis_core::paths::ensure_private_dir(dir)?;
            }
        }
        if socket.exists() {
            if UnixStream::connect(socket).await.is_ok() {
                return Err(Error::conflict(
                    "another gateway is already listening on this socket",
                ));
            }
            std::fs::remove_file(socket)?;
        }
        let listener = UnixListener::bind(socket)
            .map_err(|e| aegis_core::error::io_ctx(e, "cannot bind", socket))?;
        if self.state.cfg.shared_socket {
            // reachable by other users; the peer UID allowlist and the session token decide
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666))?;
        } else {
            aegis_core::paths::set_private_file(socket)?;
        }
        let owner_task = match &self.state.owner {
            Some((path, uids)) => {
                let l = crate::owner::bind(path, self.state.cfg.shared_socket).await?;
                let st = self.state.clone();
                let uids = uids.clone();
                Some(tokio::spawn(async move {
                    crate::owner::serve(st.cfg.home.clone(), uids, l, st.conn_limit.clone()).await
                }))
            }
            None => None,
        };
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { continue };
                    let st = self.state.clone();
                    let Ok(permit) = st.conn_limit.clone().try_acquire_owned() else {
                        let mut s = stream;
                        let _ = s.write_all(&line(&InvokeResponse::err("-", "busy", "gateway is at its connection limit"))).await;
                        continue;
                    };
                    tokio::spawn(async move {
                        let _p = permit;
                        handle(st, stream).await;
                    });
                }
            }
        }
        let _ = std::fs::remove_file(socket);
        if let Some(t) = owner_task {
            t.abort();
            if let Some((p, _)) = &self.state.owner {
                let _ = std::fs::remove_file(p);
            }
        }
        Ok(())
    }
}

/// A shared socket's directory must belong to the gateway user and must not be writable by
/// anyone else, or another user could replace the socket with their own.
pub(crate) fn check_shared_dir(dir: &std::path::Path) -> aegis_core::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(dir)
        .map_err(|e| aegis_core::error::io_ctx(e, "cannot use socket directory", dir))?;
    if !md.is_dir() || md.uid() != own_uid() || md.mode() & 0o022 != 0 {
        return Err(Error::denied(format!(
            "socket directory {} must be a directory owned by the gateway user and writable only by it (e.g. 0755)",
            dir.display()
        )));
    }
    Ok(())
}

impl State {
    /// The unlocked vault, reloaded if the keys changed since it was opened.
    fn current_vault(&self) -> aegis_core::Result<Arc<Vault>> {
        let mut g = self.vault.lock().unwrap();
        if g.is_stale() {
            *g = Arc::new(Vault::unlock(&self.cfg.home)?);
        }
        Ok(g.clone())
    }

    /// A registry connection. Opening one parses the whole schema (about 0.6 ms) and a
    /// brokered call needs three, so connections are reused. Nothing is cached above SQLite:
    /// every query still reads the current sessions, approvals and policy. A connection is
    /// reused only while the database file is the same one (device and inode), so a home
    /// that was replaced is never served from a stale connection.
    fn registry(&self) -> aegis_core::Result<PooledRegistry<'_>> {
        use std::os::unix::fs::MetadataExt;
        let path = self.cfg.home.db_path();
        let id = std::fs::metadata(&path).map(|m| (m.dev(), m.ino())).ok();
        if let Some(id) = id {
            let mut idle = self.registries.lock().unwrap();
            idle.retain(|(_, f)| *f == id);
            if let Some(r) = idle.pop() {
                return Ok(PooledRegistry {
                    st: self,
                    reg: Some(r),
                });
            }
        }
        let reg = Registry::open(&self.cfg.home)?;
        // A file that cannot be identified gets a tag no later checkout matches.
        let id = std::fs::metadata(&path)
            .map(|m| (m.dev(), m.ino()))
            .unwrap_or((u64::MAX, u64::MAX));
        Ok(PooledRegistry {
            st: self,
            reg: Some((reg, id)),
        })
    }
}

fn line(r: &InvokeResponse) -> Vec<u8> {
    let mut v = serde_json::to_vec(r).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    v.push(b'\n');
    v
}

async fn handle(st: Arc<State>, mut stream: UnixStream) {
    let rid = format!("gw_{}", uuid_like());
    let peer = stream.peer_cred().map(|c| c.uid()).unwrap_or(u32::MAX);
    if peer != st.own_uid && !st.cfg.allowed_uids.contains(&peer) {
        let _ = stream
            .write_all(&line(&InvokeResponse::err(
                &rid,
                "forbidden_peer",
                "connection from an unauthorized local user",
            )))
            .await;
        return;
    }
    let (rd, mut wr) = stream.split();
    let mut reader = BufReader::new(rd).take(MAX_REQUEST_LINE as u64 + 1);
    let mut buf = String::new();
    let read = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut buf)).await;
    let resp = match read {
        Err(_) => InvokeResponse::err(&rid, "timeout", "request not received in time"),
        Ok(Err(_)) => InvokeResponse::err(&rid, "invalid_request", "could not read request"),
        Ok(Ok(n)) if n > MAX_REQUEST_LINE => {
            InvokeResponse::err(&rid, "too_large", "request exceeds the gateway limit")
        }
        Ok(Ok(_)) if is_plane(&buf) => {
            let r = match serde_json::from_str::<PlaneRequest>(buf.trim_end()) {
                Err(_) => PlaneResponse::err(
                    &rid,
                    "invalid_request",
                    "request is not a valid gateway request",
                ),
                Ok(req) => {
                    buf.clear();
                    process_plane(&st, req, peer, &rid).await
                }
            };
            let mut v = serde_json::to_vec(&r).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
            v.push(b'\n');
            let _ = wr.write_all(&v).await;
            let _ = wr.shutdown().await;
            return;
        }
        Ok(Ok(_)) => match serde_json::from_str::<InvokeRequest>(buf.trim_end()) {
            Err(_) => InvokeResponse::err(
                &rid,
                "invalid_request",
                "request is not a valid gateway request",
            ),
            Ok(req) => {
                buf.clear();
                process(&st, req, peer, &rid).await
            }
        },
    };
    let _ = wr.write_all(&line(&resp)).await;
    let _ = wr.shutdown().await;
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}{:04x}", n & 0xffff_ffff_ffff, rand_u16())
}

fn rand_u16() -> u16 {
    let mut b = [0u8; 2];
    let _ = getrandom(&mut b);
    u16::from_le_bytes(b)
}

fn getrandom(b: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(b)
}

enum PrepErr {
    Auth(Actor, Error),
    Invalid(Actor, Box<InvokeResponse>),
    Unavailable(Actor, String),
}

struct Prepared {
    manifest: ServiceManifest,
    /// The authorized request, checked again (policy, approval, session) after the call.
    request: Request,
    secret: SecretValue,
    session_id: String,
    principal: String,
    principal_kind: aegis_core::registry::model::PrincipalKind,
}

fn denied(rid: &str, e: &Error) -> InvokeResponse {
    let code = match e.code {
        aegis_core::Code::Denied => "denied",
        aegis_core::Code::NotFound => "not_found",
        aegis_core::Code::InvalidInput => "invalid_request",
        aegis_core::Code::Unsupported => "unsupported",
        aegis_core::Code::Provider => "provider_error",
        _ => "internal",
    };
    InvokeResponse::err(rid, code, e.message.clone())
}

fn audit_event(st: &State, actor: &Actor, target: &str, outcome: &str, details: serde_json::Value) {
    if let Ok(reg) = st.registry() {
        let _ = audit::record(
            &reg,
            actor,
            "service.invoke",
            Some(target),
            outcome,
            details,
        );
    }
}

async fn process(st: &Arc<State>, req: InvokeRequest, peer_uid: u32, rid: &str) -> InvokeResponse {
    let started = Instant::now();
    if !NAME.is_match(&req.service) || !NAME.is_match(&req.operation) {
        return InvokeResponse::err(rid, "invalid_request", "invalid service or operation name");
    }
    let target = format!("{}.{}", req.service, req.operation);
    // ---- authentication, policy, credential (blocking registry work)
    let token = req.session_token.clone();
    let service = req.service.clone();
    let isolation = peer_isolation(st, peer_uid);
    let allow_weak = st.cfg.allow_weak_isolation;
    let st2 = st.clone();
    let (req2, rid2) = (req.clone(), rid.to_string());
    let prep = tokio::task::spawn_blocking(move || -> Result<(Prepared, Built, Option<(aegis_core::providers::ProviderConfig, String)>), PrepErr> {
        let reg = st2.registry().map_err(|e| PrepErr::Auth(Actor::unknown(), e))?;
        let session = aegis_core::session::authenticate(&reg, &token).map_err(|e| PrepErr::Auth(Actor::unknown(), e))?;
        let actor = Actor { kind: session.kind, name: session.principal.clone(), session_id: Some(session.id.clone()) };
        let a = |e: Error| PrepErr::Auth(actor.clone(), e);
        require_isolation(&reg, isolation).map_err(a)?;
        // Services outside the session's reach get one answer, whether they exist or not:
        // scope first, then the registry, then policy.
        let unavailable = |why: String| PrepErr::Unavailable(actor.clone(), why);
        if !aegis_core::session::in_scope(&session.scope.services, Some(&service), false) {
            return Err(unavailable("outside the session scope".into()));
        }
        let manifest = match aegis_core::services::get(&reg, &service) {
            Ok(m) => m,
            Err(e) if e.code == aegis_core::Code::NotFound => return Err(unavailable(e.message)),
            Err(e) => return Err(a(e)),
        };
        let method = manifest.operations.get(&req2.operation).map(|o| o.method.as_str().to_ascii_uppercase());
        let request = Request {
            operation: "service.invoke".into(),
            service: Some(service.clone()),
            environment: Some(manifest.environment.clone()),
            secret: Some(manifest.credential.reference.clone()),
            service_operation: Some(req2.operation.clone()),
            method,
            ..Default::default()
        };
        let decision = aegis_core::session::authorize(&reg, &session, request.clone()).map_err(a)?;
        if !decision.allowed {
            if decision.requires_approval {
                return Err(PrepErr::Auth(actor, Error::denied(decision.reason)));
            }
            return Err(unavailable(decision.reason));
        }
        // the request must fit the service contract before the credential is read
        let built = build(&manifest, &req2, &rid2).map_err(|r| PrepErr::Invalid(actor.clone(), Box::new(r)))?;
        if manifest.sensitivity == Sensitivity::High && isolation == Isolation::None && !allow_weak {
            return Err(PrepErr::Auth(actor, Error::denied("service is marked sensitivity: high but the caller runs as the gateway's own user (no separate-user isolation)")));
        }
        let remote = aegis_core::secrets::remote_target(&reg, &manifest.credential.reference).map_err(|e| PrepErr::Auth(actor.clone(), e))?;
        let (secret, remote_cfg) = match remote {
            None => {
                let vault = st2.current_vault().map_err(|e| PrepErr::Auth(actor.clone(), e))?;
                (aegis_core::secrets::read_vault_value(&reg, &vault, &manifest.credential.reference).map_err(|e| PrepErr::Auth(actor.clone(), e))?, None)
            }
            Some((provider, ext)) => {
                let cfg = aegis_core::providers::get(&reg, &provider).map_err(|e| PrepErr::Auth(actor.clone(), e))?;
                (SecretValue::new(vec![]), Some((cfg, ext)))
            }
        };
        Ok((Prepared { manifest, request, secret, session_id: session.id, principal: session.principal, principal_kind: session.kind }, built, remote_cfg))
    })
    .await;
    let (mut prep, built, remote) = match prep {
        Err(_) => return InvokeResponse::err(rid, "internal", "internal error"),
        Ok(Err(PrepErr::Invalid(actor, r))) => {
            audit_event(
                st,
                &actor,
                &target,
                "denied",
                serde_json::json!({"request_id": rid, "reason": r.error.as_ref().map(|e| e.message.clone())}),
            );
            return *r;
        }
        Ok(Err(PrepErr::Unavailable(actor, why))) => {
            audit_event(
                st,
                &actor,
                &target,
                "denied",
                serde_json::json!({"request_id": rid, "reason": why}),
            );
            return InvokeResponse::err(
                rid,
                "denied",
                format!("service '{}' is not available to this session", req.service),
            );
        }
        Ok(Err(PrepErr::Auth(actor, e))) => {
            audit_event(
                st,
                &actor,
                &target,
                "denied",
                serde_json::json!({"request_id": rid, "reason": e.message}),
            );
            return denied(rid, &e);
        }
        Ok(Ok(p)) => p,
    };
    let actor = Actor {
        kind: prep.principal_kind,
        name: prep.principal.clone(),
        session_id: Some(prep.session_id.clone()),
    };
    if let Some((cfg, ext)) = remote {
        match aegis_core::providers::read(&cfg, &ext).await {
            Ok(v) => prep.secret = v,
            Err(e) => {
                audit_event(
                    st,
                    &actor,
                    &target,
                    "error",
                    serde_json::json!({"request_id": rid, "reason": "credential provider error"}),
                );
                return denied(rid, &e);
            }
        }
    }
    // ---- rate limit (token bucket per session)
    {
        let rpm = prep.manifest.limits.requests_per_minute as f64;
        let mut b = st.buckets.lock().unwrap();
        let e = b
            .entry(format!("{}:{}", prep.session_id, prep.manifest.name))
            .or_insert((rpm, Instant::now()));
        let refill = e.1.elapsed().as_secs_f64() * rpm / 60.0;
        e.0 = (e.0 + refill).min(rpm);
        e.1 = Instant::now();
        if e.0 < 1.0 {
            drop(b);
            audit_event(
                st,
                &actor,
                &target,
                "denied",
                serde_json::json!({"request_id": rid, "reason": "rate limited"}),
            );
            return InvokeResponse::err(
                rid,
                "rate_limited",
                "request rate limit exceeded for this session",
            );
        }
        e.0 -= 1.0;
    }
    let outcome = forward(st, &prep, built, rid).await;
    // Authorization is checked again once the call is done: a session revoked, an approval
    // expired or a policy tightened while the call was in flight gets nothing back.
    let outcome = match outcome {
        Ok(ok) => {
            let (st2, token, request) =
                (st.clone(), req.session_token.clone(), prep.request.clone());
            let still = tokio::task::spawn_blocking(move || {
                let reg = st2.registry()?;
                let s = aegis_core::session::authenticate(&reg, &token)?;
                aegis_core::session::authorize(&reg, &s, request)
            })
            .await;
            match still {
                Ok(Ok(d)) if d.allowed => Ok(ok),
                _ => Err(InvokeResponse::err(
                    rid,
                    "denied",
                    "authorization was withdrawn while the call was in flight (session, approval or policy); the response was discarded",
                )),
            }
        }
        Err(e) => Err(e),
    };
    let (status, req_bytes, resp_bytes, redactions) = match &outcome {
        Ok((r, rb, sb)) => (r.status, *rb, *sb, r.redactions),
        Err(_) => (None, 0, 0, 0),
    };
    let resp = match outcome {
        Ok((r, _, _)) => r,
        Err(r) => r,
    };
    audit_event(
        st,
        &actor,
        &target,
        if resp.ok { "ok" } else { "error" },
        serde_json::json!({"request_id": rid, "status": status, "request_bytes": req_bytes, "response_bytes": resp_bytes, "redactions": redactions,
            "duration_ms": started.elapsed().as_millis() as u64, "error": resp.error.as_ref().map(|e| e.code.clone())}),
    );
    resp
}

/// Isolation the gateway can vouch for: only a caller with another UID is isolated from the
/// vault. The keychain does not separate processes of the same user (ADR 0014).
fn peer_isolation(st: &State, peer_uid: u32) -> Isolation {
    if peer_uid != st.own_uid {
        Isolation::SeparateUser
    } else {
        Isolation::None
    }
}

/// `require_isolation: true` in the policy refuses every agent request that does not come
/// from another OS user.
fn require_isolation(reg: &Registry, iso: Isolation) -> aegis_core::Result<()> {
    if iso != Isolation::SeparateUser && aegis_core::policy::active(reg)?.require_isolation {
        return Err(Error::denied(
            "the policy requires separate-user isolation: agents must connect from another OS user (docs/isolation.md)",
        ));
    }
    Ok(())
}

fn is_plane(line: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(line.trim_end())
        .ok()
        .and_then(|v| v.as_object().map(|o| o.contains_key("kind")))
        .unwrap_or(false)
}

async fn process_plane(
    st: &Arc<State>,
    req: PlaneRequest,
    peer_uid: u32,
    rid: &str,
) -> PlaneResponse {
    let iso = peer_isolation(st, peer_uid);
    let home = st.cfg.home.clone();
    match req {
        PlaneRequest::Hello { session_token } => {
            let own = st.own_uid;
            let st2 = st.clone();
            let res = tokio::task::spawn_blocking(move || {
                let reg = st2.registry().ok();
                let require = reg
                    .as_ref()
                    .and_then(|r| aegis_core::policy::active(r).ok())
                    .map(|p| p.require_isolation)
                    .unwrap_or(false);
                let session = match (session_token, reg.as_ref()) {
                    (Some(t), Some(reg)) => match aegis_core::session::authenticate(reg, &t) {
                        Ok(s) => serde_json::json!({"valid": true, "id": s.id, "principal": s.principal, "kind": s.kind.as_str(), "expires_at": s.expires_at}),
                        Err(e) => serde_json::json!({"valid": false, "error": e.message}),
                    },
                    _ => serde_json::Value::Null,
                };
                serde_json::json!({
                    "version": aegis_core::VERSION,
                    "isolation": match iso { Isolation::SeparateUser => "separate-user", _ => "same-user" },
                    "gateway_uid": own,
                    "peer_uid": peer_uid,
                    "home": home.root().display().to_string(),
                    "require_isolation": require,
                    "session": session,
                })
            })
            .await;
            match res {
                Ok(v) => PlaneResponse::ok(rid, v),
                Err(_) => PlaneResponse::err(rid, "internal", "internal error"),
            }
        }
        PlaneRequest::Tool {
            session_token,
            tool,
            arguments,
        } => {
            // A brokered call is executed here, with the caller's own UID, rather than by the
            // tool handler: the handler would reach the gateway again as the gateway's user and
            // lose the caller's isolation (found by the separate-user certification).
            if tool == "services_invoke" {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Args {
                    service: String,
                    operation: String,
                    #[serde(default)]
                    path_params: BTreeMap<String, String>,
                    #[serde(default)]
                    query: BTreeMap<String, String>,
                    #[serde(default)]
                    headers: BTreeMap<String, String>,
                    #[serde(default)]
                    body: Option<serde_json::Value>,
                }
                let a: Args = match serde_json::from_value(arguments) {
                    Ok(a) => a,
                    Err(e) => {
                        return PlaneResponse::err(
                            rid,
                            "tool_error",
                            format!("invalid arguments: {e}"),
                        );
                    }
                };
                let resp = process(
                    st,
                    InvokeRequest {
                        session_token,
                        service: a.service,
                        operation: a.operation,
                        path_params: a.path_params,
                        query: a.query,
                        headers: a.headers,
                        body: a.body,
                    },
                    peer_uid,
                    rid,
                )
                .await;
                return match &resp.error {
                    Some(e) => PlaneResponse::err(
                        rid,
                        &e.code,
                        if e.code == "denied" || e.code == "forbidden_peer" {
                            format!("denied: {} ({})", e.message, e.code)
                        } else {
                            format!("{} ({})", e.message, e.code)
                        },
                    ),
                    None => PlaneResponse::ok(rid, serde_json::to_value(&resp).unwrap_or_default()),
                };
            }
            let Some(h) = st.tool_handler.clone() else {
                return PlaneResponse::err(
                    rid,
                    "unsupported",
                    "this gateway does not serve MCP tools",
                );
            };
            let st2 = st.clone();
            let res = tokio::task::spawn_blocking(move || {
                let reg = st2.registry().map_err(|e| e.message)?;
                require_isolation(&reg, iso).map_err(|e| format!("denied: {}", e.message))?;
                drop(reg);
                h(&session_token, &tool, arguments)
            })
            .await;
            match res {
                Ok(Ok(v)) => PlaneResponse::ok(rid, v),
                Ok(Err(m)) => PlaneResponse::err(
                    rid,
                    if m.starts_with("denied") {
                        "denied"
                    } else {
                        "tool_error"
                    },
                    m,
                ),
                Err(_) => PlaneResponse::err(rid, "internal", "internal error"),
            }
        }
        PlaneRequest::Run {
            session_token,
            project,
            profile,
            environment,
            argv,
        } => {
            let st2 = st.clone();
            let handle = tokio::runtime::Handle::current();
            let res = tokio::task::spawn_blocking(move || -> aegis_core::Result<serde_json::Value> {
                let reg = st2.registry()?;
                let s = aegis_core::session::authenticate(&reg, &session_token)?;
                let actor = Actor {
                    kind: s.kind,
                    name: s.principal.clone(),
                    session_id: Some(s.id.clone()),
                };
                let authorized = require_isolation(&reg, iso).and_then(|_| {
                    aegis_core::profiles::authorize_agent_run(&reg, &s, &project, &profile, &environment, &argv)
                });
                let p = match authorized {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = audit::record(&reg, &actor, "runtime.inject", Some(&project), "denied",
                            serde_json::json!({"profile": profile, "environment": environment, "via": "gateway", "reason": e.message}));
                        return Err(e);
                    }
                };
                let plan = aegis_core::runtime::plan_snapshot(&p, |r| read_ref(&st2, &reg, &handle, r))?;
                let _ = audit::record(&reg, &actor, "runtime.inject", Some(&p.project), "ok",
                    serde_json::json!({"profile": p.profile, "environment": p.environment, "snapshot": p.sha256, "injected": plan.injected, "via": "gateway", "isolation": match iso { Isolation::SeparateUser => "separate-user", _ => "same-user" }}));
                let injected = plan.injected.clone();
                let mut vars = serde_json::Map::new();
                for (k, v) in plan.into_vars() {
                    vars.insert(k, serde_json::Value::String(v.expose_str().unwrap_or_default().to_string()));
                }
                Ok(serde_json::json!({
                    "project": p.project,
                    "profile": p.profile,
                    "environment": p.environment,
                    "snapshot": p.sha256,
                    "command": p.command,
                    "inherit_env": p.inherit_env,
                    "injected": injected,
                    "vars": vars,
                }))
            })
            .await;
            run_response(rid, res)
        }
        PlaneRequest::RunProject {
            session_token,
            project,
            environment,
            refs,
        } => {
            let st2 = st.clone();
            let handle = tokio::runtime::Handle::current();
            let res = tokio::task::spawn_blocking(move || -> aegis_core::Result<serde_json::Value> {
                use base64::Engine;
                let reg = st2.registry()?;
                let s = aegis_core::session::authenticate(&reg, &session_token)?;
                let actor = Actor {
                    kind: s.kind,
                    name: s.principal.clone(),
                    session_id: Some(s.id.clone()),
                };
                let read = || -> aegis_core::Result<_> {
                    require_isolation(&reg, iso)?;
                    let (env, refs) = aegis_core::grants::authorize_project_run(&reg, &s, &project, &environment, &refs)?;
                    let (refs, missing) = aegis_core::grants::stored(&reg, &refs)?;
                    let mut values = serde_json::Map::new();
                    for r in &refs {
                        let v = read_ref(&st2, &reg, &handle, r)?;
                        values.insert(r.clone(), base64::engine::general_purpose::STANDARD.encode(v.expose()).into());
                    }
                    Ok((env, refs, missing, values))
                };
                let (env, refs, missing, values) = match read() {
                    Ok(x) => x,
                    Err(e) => {
                        let _ = audit::record(&reg, &actor, "runtime.inject", Some(&project), "denied",
                            serde_json::json!({"grant": "project", "environment": environment, "via": "gateway", "reason": e.message}));
                        return Err(e);
                    }
                };
                let _ = audit::record(&reg, &actor, "runtime.inject", Some(&project), "ok",
                    serde_json::json!({"grant": "project", "environment": env, "refs": refs, "missing": missing, "via": "gateway", "isolation": match iso { Isolation::SeparateUser => "separate-user", _ => "same-user" }}));
                Ok(serde_json::json!({"project": project, "environment": env, "values_b64": values, "missing": missing}))
            })
            .await;
            run_response(rid, res)
        }
    }
}

/// The value of a ref already authorized for this run: from the vault or its provider.
fn read_ref(
    st: &State,
    reg: &Registry,
    handle: &tokio::runtime::Handle,
    r: &str,
) -> aegis_core::Result<aegis_core::secret::SecretValue> {
    match aegis_core::secrets::remote_target(reg, r)? {
        None => {
            let vault = st.current_vault()?;
            aegis_core::secrets::read_vault_value(reg, &vault, r)
        }
        Some((provider, ext)) => {
            let cfg = aegis_core::providers::get(reg, &provider)?;
            handle.block_on(aegis_core::providers::read(&cfg, &ext))
        }
    }
}

/// A run's answer. The hint travels with the message: it is what the agent, and through it
/// the owner, can do next.
fn run_response(
    rid: &str,
    res: Result<aegis_core::Result<serde_json::Value>, tokio::task::JoinError>,
) -> PlaneResponse {
    match res {
        Ok(Ok(v)) => PlaneResponse::ok(rid, v),
        Ok(Err(e)) => {
            let code = denied(rid, &e).error.map(|x| x.code);
            let message = match &e.hint {
                Some(h) => format!("{} ({h})", e.message),
                None => e.message.clone(),
            };
            PlaneResponse::err(rid, code.as_deref().unwrap_or("internal"), message)
        }
        Err(_) => PlaneResponse::err(rid, "internal", "internal error"),
    }
}

fn bad(rid: &str, m: impl Into<String>) -> InvokeResponse {
    InvokeResponse::err(rid, "invalid_request", m)
}

fn clean_value(v: &str) -> bool {
    v.len() <= 1024 && !v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn client(st: &State, allow_private: bool, allow_http: bool) -> Result<reqwest::Client, ()> {
    let mut c = st.clients.lock().unwrap();
    if let Some(cl) = c.get(&(allow_private, allow_http)) {
        return Ok(cl.clone());
    }
    let cl = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(!allow_http)
        .dns_resolver(Arc::new(GuardedResolver { allow_private }))
        .connect_timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(2)
        .user_agent(concat!("aegis-gateway/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| ())?;
    c.insert((allow_private, allow_http), cl.clone());
    Ok(cl)
}

/// A request validated against the service contract, without the credential.
struct Built {
    url: url::Url,
    method: reqwest::Method,
    headers: reqwest::header::HeaderMap,
    body: Option<Vec<u8>>,
    req_bytes: usize,
}

/// Validate the agent's request against the applied manifest and build it **without** the
/// credential, so an invalid request never causes a credential or provider read.
#[allow(clippy::result_large_err)]
fn build(m: &ServiceManifest, req: &InvokeRequest, rid: &str) -> Result<Built, InvokeResponse> {
    let op = m.operations.get(&req.operation).ok_or_else(|| {
        InvokeResponse::err(
            rid,
            "not_found",
            format!(
                "operation '{}' is not declared by service '{}'",
                req.operation, m.name
            ),
        )
    })?;
    // path
    let params = aegis_core::services::template_params(&op.path);
    for k in req.path_params.keys() {
        if !params.contains(k) {
            return Err(bad(rid, format!("unknown path parameter '{k}'")));
        }
    }
    let mut path = op.path.clone();
    for name in &params {
        let v = req
            .path_params
            .get(name)
            .ok_or_else(|| bad(rid, format!("missing path parameter '{name}'")))?;
        if !SAFE_PARAM.is_match(v) || v == "." || v == ".." {
            return Err(bad(
                rid,
                format!("path parameter '{name}' contains forbidden characters"),
            ));
        }
        if let Some(re) = op.params.get(name)
            && !Regex::new(re).map(|r| r.is_match(v)).unwrap_or(false)
        {
            return Err(bad(
                rid,
                format!("path parameter '{name}' does not match the service contract"),
            ));
        }
        path = path.replace(&format!("{{{name}}}"), v);
    }
    let base = url::Url::parse(&m.base_url)
        .map_err(|_| InvokeResponse::err(rid, "internal", "invalid service base URL"))?;
    let mut u = base.clone();
    let joined = format!("{}{}", base.path().trim_end_matches('/'), path);
    u.set_path(&joined);
    if u.host_str() != base.host_str()
        || u.port_or_known_default() != base.port_or_known_default()
        || u.scheme() != base.scheme()
    {
        return Err(bad(rid, "destination mismatch"));
    }
    // IP-literal hosts bypass DNS: check them here
    if let Some(url::Host::Ipv4(ip)) = u.host()
        && !m.allow_private_network
        && !is_public(ip.into())
    {
        return Err(InvokeResponse::err(
            rid,
            "denied",
            "destination is not a public address",
        ));
    }
    if let Some(url::Host::Ipv6(ip)) = u.host()
        && !m.allow_private_network
        && !is_public(ip.into())
    {
        return Err(InvokeResponse::err(
            rid,
            "denied",
            "destination is not a public address",
        ));
    }
    // query
    {
        let mut qp = u.query_pairs_mut();
        for (k, v) in &req.query {
            if !op.query.contains(k) {
                return Err(bad(
                    rid,
                    format!("query parameter '{k}' is not allowed by the service contract"),
                ));
            }
            if !clean_value(v) {
                return Err(bad(
                    rid,
                    format!("query parameter '{k}' has an invalid value"),
                ));
            }
            qp.append_pair(k, v);
        }
    }
    if u.query() == Some("") {
        u.set_query(None);
    }
    // headers
    let mut headers = reqwest::header::HeaderMap::new();
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if !op.headers.iter().any(|h| h.eq_ignore_ascii_case(&lk))
            || aegis_core::services::FORBIDDEN_HEADERS.contains(&lk.as_str())
        {
            return Err(bad(
                rid,
                format!("header '{k}' is not allowed by the service contract"),
            ));
        }
        if !clean_value(v) {
            return Err(bad(rid, format!("header '{k}' has an invalid value")));
        }
        let name = reqwest::header::HeaderName::from_bytes(lk.as_bytes())
            .map_err(|_| bad(rid, "invalid header name"))?;
        let val = reqwest::header::HeaderValue::from_str(v)
            .map_err(|_| bad(rid, format!("header '{k}' has an invalid value")))?;
        headers.insert(name, val);
    }
    // body
    let body: Option<Vec<u8>> = match (op.body, &req.body) {
        (BodyKind::None, None) => None,
        (BodyKind::None, Some(_)) => return Err(bad(rid, "this operation does not accept a body")),
        (BodyKind::Json, Some(v)) => {
            headers.insert(
                reqwest::header::CONTENT_TYPE,
                reqwest::header::HeaderValue::from_static("application/json"),
            );
            Some(serde_json::to_vec(v).map_err(|_| bad(rid, "invalid JSON body"))?)
        }
        (BodyKind::Text, Some(serde_json::Value::String(s))) => Some(s.clone().into_bytes()),
        (BodyKind::Text, Some(_)) => return Err(bad(rid, "this operation expects a text body")),
        (_, None) => None,
    };
    let req_bytes = body.as_ref().map(|b| b.len()).unwrap_or(0);
    if req_bytes > m.limits.max_request_bytes {
        return Err(InvokeResponse::err(
            rid,
            "too_large",
            "request body exceeds the service limit",
        ));
    }
    let method = reqwest::Method::from_bytes(op.method.as_bytes())
        .map_err(|_| InvokeResponse::err(rid, "internal", "invalid method"))?;
    Ok(Built {
        url: u,
        method,
        headers,
        body,
        req_bytes,
    })
}

/// Attach the credential, send within the end-to-end deadline, scrub.
/// Returns (response, request bytes, response bytes).
#[allow(clippy::result_large_err)]
async fn forward(
    st: &State,
    p: &Prepared,
    built: Built,
    rid: &str,
) -> Result<(InvokeResponse, usize, usize), InvokeResponse> {
    let m = &p.manifest;
    let Built {
        url: mut u,
        method,
        mut headers,
        body,
        req_bytes,
    } = built;
    let secret_str = p
        .secret
        .expose_str()
        .ok_or_else(|| InvokeResponse::err(rid, "internal", "credential is not valid UTF-8"))?;
    if !clean_value(secret_str) || secret_str.is_empty() {
        return Err(InvokeResponse::err(
            rid,
            "internal",
            "credential has an invalid format for HTTP",
        ));
    }
    if m.credential.scheme == Scheme::Query {
        u.query_pairs_mut().append_pair(
            m.credential.query_param.as_deref().unwrap_or("key"),
            secret_str,
        );
    }
    // what the gateway itself encoded around the credential, scrubbed like the credential
    let mut basic_pair: Option<SecretValue> = None;
    let mut cred = match m.credential.scheme {
        Scheme::Bearer => Some(("authorization".to_string(), format!("Bearer {secret_str}"))),
        Scheme::Header => Some((
            m.credential
                .header
                .clone()
                .unwrap_or_default()
                .to_ascii_lowercase(),
            secret_str.to_string(),
        )),
        Scheme::Basic => {
            use base64::Engine;
            let user = m.credential.username.clone().unwrap_or_default();
            basic_pair = Some(SecretValue::new(
                format!("{user}:{secret_str}").into_bytes(),
            ));
            Some((
                "authorization".to_string(),
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD
                        .encode(format!("{user}:{secret_str}"))
                ),
            ))
        }
        Scheme::Query => None,
    };
    if let Some((name, value)) = cred.take() {
        let hn = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| InvokeResponse::err(rid, "internal", "invalid credential header"))?;
        let mut hv = reqwest::header::HeaderValue::from_str(&value)
            .map_err(|_| InvokeResponse::err(rid, "internal", "invalid credential value"))?;
        hv.set_sensitive(true);
        headers.insert(hn, hv);
        let mut value = value;
        zeroize_string(&mut value);
    }
    let cl = client(st, m.allow_private_network, m.allow_insecure_http)
        .map_err(|_| InvokeResponse::err(rid, "internal", "cannot build HTTP client"))?;
    let mut rb = cl
        .request(method, u)
        .headers(headers)
        .timeout(Duration::from_millis(m.limits.timeout_ms));
    if let Some(b) = body {
        rb = rb.body(b);
    }
    // A re-applied contract with another concurrency limit gets a new semaphore; calls
    // holding a permit of the old one finish under the old limit.
    let sem = {
        let mut sl = st.service_limits.lock().unwrap();
        let limit = m.limits.concurrency;
        match sl.get(&m.name) {
            Some((l, sem)) if *l == limit => sem.clone(),
            _ => {
                let sem = Arc::new(Semaphore::new(limit as usize));
                sl.insert(m.name.clone(), (limit, sem.clone()));
                sem
            }
        }
    };
    // One deadline for the whole call: waiting for a concurrency slot, connecting, sending
    // and reading the response all count against `timeout_ms`.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(m.limits.timeout_ms);
    let late = || {
        InvokeResponse::err(
            rid,
            "timeout",
            "the call did not complete within the service timeout",
        )
    };
    let _permit = tokio::time::timeout_at(deadline, sem.acquire_owned())
        .await
        .map_err(|_| {
            InvokeResponse::err(
                rid,
                "timeout",
                "no concurrency slot for this service became free within its timeout",
            )
        })?
        .map_err(|_| InvokeResponse::err(rid, "internal", "gateway shutting down"))?;
    let mut resp = tokio::time::timeout_at(deadline, rb.send())
        .await
        .map_err(|_| late())?
        .map_err(|e| {
            let (code, msg) = if e.is_timeout() {
                ("timeout", "upstream did not respond in time")
            } else if e.is_connect() {
                (
                    "upstream_unreachable",
                    "could not connect to the service (or destination blocked)",
                )
            } else {
                ("upstream_error", "request to the service failed")
            };
            InvokeResponse::err(rid, code, msg)
        })?;
    let status = resp.status().as_u16();
    let mut out_headers = BTreeMap::new();
    for (k, v) in resp.headers() {
        let lk = k.as_str().to_ascii_lowercase();
        if (RESPONSE_HEADER_ALLOWLIST.contains(&lk.as_str())
            || lk.starts_with("x-ratelimit")
            || lk.starts_with("ratelimit"))
            && let Ok(s) = v.to_str()
        {
            out_headers.insert(lk, s.to_string());
        }
    }
    let mut data = Vec::new();
    while let Some(chunk) = tokio::time::timeout_at(deadline, resp.chunk())
        .await
        .map_err(|_| late())?
        .map_err(|_| {
            InvokeResponse::err(rid, "upstream_error", "failed reading the service response")
        })?
    {
        data.extend_from_slice(&chunk);
        if data.len() > m.limits.max_response_bytes {
            return Err(InvokeResponse::err(
                rid,
                "too_large",
                "service response exceeds the limit",
            ));
        }
    }
    let resp_bytes = data.len();
    let withheld = |why: &str| {
        InvokeResponse::err(
            rid,
            "withheld",
            format!("the service response was withheld: {why}"),
        )
    };
    // A compressed body cannot be scrubbed (requests may not ask for one; refuse it anyway).
    if out_headers
        .get("content-encoding")
        .is_some_and(|e| !e.trim().eq_ignore_ascii_case("identity"))
        || resp
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|e| !e.trim().eq_ignore_ascii_case("identity"))
    {
        return Err(withheld(
            "it is compressed, so it could not be checked for the credential",
        ));
    }
    // scrub every form of the credential from headers and body (THREAT_MODEL T25)
    let secret_bytes = p.secret.expose();
    let mut secrets: Vec<&[u8]> = vec![secret_bytes];
    if let Some(bp) = &basic_pair {
        secrets.push(bp.expose());
    }
    let mut redactions = aegis_core::redact::scrub_bytes(&mut data, &secrets);
    for v in out_headers.values_mut() {
        let (s, n) = aegis_core::redact::scrub_string(v, &secrets);
        *v = s;
        redactions += n;
    }
    if out_headers
        .values()
        .any(|v| aegis_core::redact::contains_encoded(v, &secrets))
    {
        return Err(withheld("it contained an encoded form of the credential"));
    }
    let is_json = out_headers
        .get("content-type")
        .map(|c| c.contains("json"))
        .unwrap_or(false);
    let (body, json) = match String::from_utf8(data) {
        Ok(s) if is_json => match serde_json::from_str::<serde_json::Value>(&s) {
            Ok(mut v) => {
                // JSON escapes (\u0041…) are decoded by the parser: scrub again
                redactions += aegis_core::redact::scrub_json(&mut v, &secrets);
                (None, Some(v))
            }
            Err(_) => (Some(s), None),
        },
        Ok(s) => (Some(s), None),
        Err(e) => {
            use base64::Engine;
            out_headers.insert("x-aegis-body-encoding".into(), "base64".into());
            (
                Some(base64::engine::general_purpose::STANDARD.encode(e.into_bytes())),
                None,
            )
        }
    };
    // Escapes the scrubber cannot rewrite in place (JSON \u in a body that is not parsed
    // as JSON, HTML entities, …): withhold. A parsed JSON document was scrubbed after
    // decoding; it is checked in its re-serialized form (entities inside strings).
    let leftover = match (&body, &json) {
        (_, Some(v)) => aegis_core::redact::contains_encoded(&v.to_string(), &secrets),
        (Some(b), None) => aegis_core::redact::contains_encoded(b, &secrets),
        (None, None) => false,
    };
    if leftover {
        return Err(withheld("it contained an encoded form of the credential"));
    }
    Ok((
        InvokeResponse {
            ok: (200..300).contains(&status),
            request_id: rid.into(),
            status: Some(status),
            headers: out_headers,
            body,
            json,
            redactions,
            error: None,
        },
        req_bytes,
        resp_bytes,
    ))
}

fn zeroize_string(s: &mut str) {
    // SAFETY: overwriting with zeros keeps the buffer valid UTF-8.
    unsafe { s.as_bytes_mut().iter_mut().for_each(|b| *b = 0) };
}
