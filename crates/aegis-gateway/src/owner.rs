//! The owner plane (ADR 0019): a second socket on which the custodian serves the owner's
//! typed operations (`aegis_core::owner_api`) to Studio and the CLI running as the owner.
//!
//! The peer UID must be one of the owner UIDs, but in separate-user installations the
//! owner's agents share that UID, so the UID only narrows who may ask. What authorizes is a
//! presence signature (`aegis_core::owner`): one to open a 10-minute owner session, and one
//! per request for anything that returns a value or widens access.
//!
//! One newline-terminated JSON request and one response per connection, as on the agent
//! plane. The agent plane never accepts these requests and this plane never accepts agent
//! requests: they are different sockets with different request types.

use aegis_core::admin::Via;
use aegis_core::audit::{self, Actor};
use aegis_core::owner::{self, Purpose};
use aegis_core::owner_api::{self, Presence, Req};
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use crate::protocol::{MAX_REQUEST_LINE, PlaneResponse};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub nonce: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerRequest {
    /// What this plane offers (no authentication).
    Hello {},
    /// A challenge to open a session (`req` absent) or to authorize one request.
    Challenge {
        purpose: Purpose,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        req: Option<Req>,
    },
    Login {
        nonce: String,
        signature: String,
    },
    Logout {
        token: String,
    },
    Api {
        token: String,
        req: Req,
        #[serde(default)]
        presence: Option<Signed>,
    },
}

pub(crate) async fn bind(path: &std::path::Path, shared: bool) -> aegis_core::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        if shared {
            crate::server::check_shared_dir(dir)?;
        } else {
            aegis_core::paths::ensure_private_dir(dir)?;
        }
    }
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            return Err(aegis_core::error::Error::conflict(
                "another gateway is already serving the owner plane on this socket",
            ));
        }
        std::fs::remove_file(path)?;
    }
    let l =
        UnixListener::bind(path).map_err(|e| aegis_core::error::io_ctx(e, "cannot bind", path))?;
    if shared {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    } else {
        aegis_core::paths::set_private_file(path)?;
    }
    Ok(l)
}

pub(crate) async fn serve(home: AegisHome, uids: Vec<u32>, l: UnixListener, limit: Arc<Semaphore>) {
    let uids = Arc::new(uids);
    loop {
        let Ok((stream, _)) = l.accept().await else {
            continue;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let home = home.clone();
        let uids = uids.clone();
        tokio::spawn(async move {
            let _p = permit;
            handle(home, &uids, stream).await;
        });
    }
}

fn own_uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }
}

async fn handle(home: AegisHome, uids: &[u32], mut stream: UnixStream) {
    let rid = format!("op_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let peer = stream.peer_cred().map(|c| c.uid()).unwrap_or(u32::MAX);
    let resp = if peer != own_uid() && !uids.contains(&peer) {
        PlaneResponse::err(
            &rid,
            "forbidden_peer",
            "connection from a user that is not the owner",
        )
    } else {
        let (rd, _) = stream.split();
        let mut reader = BufReader::new(rd).take(MAX_REQUEST_LINE as u64 + 1);
        let mut buf = String::new();
        match tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut buf)).await {
            Err(_) => PlaneResponse::err(&rid, "timeout", "request not received in time"),
            Ok(Err(_)) => PlaneResponse::err(&rid, "invalid_request", "could not read request"),
            Ok(Ok(n)) if n > MAX_REQUEST_LINE => {
                PlaneResponse::err(&rid, "too_large", "request exceeds the gateway limit")
            }
            Ok(Ok(_)) => match serde_json::from_str::<OwnerRequest>(buf.trim_end()) {
                // Never echo the input: it may carry a value being stored.
                Err(_) => PlaneResponse::err(
                    &rid,
                    "invalid_request",
                    "request is not a valid owner request",
                ),
                Ok(req) => {
                    zeroize::Zeroize::zeroize(&mut buf);
                    let rid2 = rid.clone();
                    tokio::task::spawn_blocking(move || process(&home, req, peer, &rid2))
                        .await
                        .unwrap_or_else(|_| PlaneResponse::err(&rid, "internal", "internal error"))
                }
            },
        }
    };
    let mut v = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    v.push(b'\n');
    let _ = stream.write_all(&v).await;
    let _ = stream.shutdown().await;
    zeroize::Zeroize::zeroize(&mut v);
}

fn err(rid: &str, e: aegis_core::error::Error) -> PlaneResponse {
    let code = match e.code {
        aegis_core::error::Code::Denied => "denied",
        aegis_core::error::Code::NotFound => "not_found",
        aegis_core::error::Code::InvalidInput => "invalid_request",
        aegis_core::error::Code::Conflict => "conflict",
        _ => "error",
    };
    let msg = match e.hint {
        Some(h) => format!("{} ({h})", e.message),
        None => e.message,
    };
    PlaneResponse::err(rid, code, msg)
}

fn audit_presence(reg: &Registry, outcome: &str, what: &str, peer: u32) {
    let _ = audit::record(
        reg,
        &Actor::human(),
        "owner.presence",
        None,
        outcome,
        json!({"for": what, "peer_uid": peer, "via": "studio"}),
    );
}

pub fn process(home: &AegisHome, req: OwnerRequest, peer: u32, rid: &str) -> PlaneResponse {
    let reg = match Registry::open(home) {
        Ok(r) => r,
        Err(e) => return err(rid, e),
    };
    match req {
        OwnerRequest::Hello {} => {
            let keys = owner::keys(&reg).unwrap_or_default();
            let active: Vec<&str> = keys
                .iter()
                .filter(|k| k.revoked_at.is_none())
                .map(|k| k.kind.as_str())
                .collect();
            PlaneResponse::ok(
                rid,
                json!({"owner_plane": true, "protocol": 1, "presence_keys": active}),
            )
        }
        OwnerRequest::Challenge {
            purpose,
            token,
            req,
        } => {
            let issued = match (purpose, req) {
                (Purpose::Session, None) => owner::issue_challenge(
                    &reg,
                    Purpose::Session,
                    "session",
                    "Open AEGIS as its owner",
                ),
                (Purpose::StepUp, Some(r)) => {
                    // A step-up challenge is only issued inside a live session.
                    match token.as_deref().map(|t| owner::authenticate(&reg, t)) {
                        Some(Ok(_)) => match owner::binding_of(&r) {
                            Ok(b) => {
                                owner::issue_challenge(&reg, Purpose::StepUp, &b, &r.summary())
                            }
                            Err(e) => Err(e),
                        },
                        Some(Err(e)) => Err(e),
                        None => Err(aegis_core::error::Error::denied(
                            "a step-up needs an owner session",
                        )),
                    }
                }
                _ => Err(aegis_core::error::Error::invalid(
                    "a session challenge takes no request; a step-up challenge needs one",
                )),
            };
            match issued {
                Ok(c) => PlaneResponse::ok(rid, serde_json::to_value(c).unwrap_or(Value::Null)),
                Err(e) => err(rid, e),
            }
        }
        OwnerRequest::Login { nonce, signature } => {
            match owner::verify(&reg, &nonce, Purpose::Session, "session", &signature) {
                Ok(key) => match owner::open_session(&reg, &key) {
                    Ok(s) => {
                        audit_presence(&reg, "ok", "session", peer);
                        PlaneResponse::ok(
                            rid,
                            json!({"token": s.token.as_str(), "session": s.id, "expires_at": s.expires_at}),
                        )
                    }
                    Err(e) => err(rid, e),
                },
                Err(e) => {
                    audit_presence(&reg, "denied", "session", peer);
                    err(rid, e)
                }
            }
        }
        OwnerRequest::Logout { token } => match owner::end_session(&reg, &token) {
            Ok(()) => PlaneResponse::ok(rid, json!({"ended": true})),
            Err(e) => err(rid, e),
        },
        OwnerRequest::Api {
            token,
            req,
            presence,
        } => {
            if let Err(e) = owner::authenticate(&reg, &token) {
                return err(rid, e);
            }
            if req.presence() == Presence::StepUp {
                let Some(p) = presence else {
                    return PlaneResponse::err(
                        rid,
                        "presence_required",
                        format!("{}: confirm your presence for this request", req.summary()),
                    );
                };
                let binding = match owner::binding_of(&req) {
                    Ok(b) => b,
                    Err(e) => return err(rid, e),
                };
                if let Err(e) =
                    owner::verify(&reg, &p.nonce, Purpose::StepUp, &binding, &p.signature)
                {
                    audit_presence(&reg, "denied", &req.summary(), peer);
                    return err(rid, e);
                }
                audit_presence(&reg, "ok", &req.summary(), peer);
            }
            drop(reg);
            match owner_api::dispatch(home, req, Via::Studio) {
                Ok(v) => PlaneResponse::ok(rid, v),
                Err(m) => PlaneResponse::err(rid, "error", m),
            }
        }
    }
}
