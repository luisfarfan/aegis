//! The owner plane's wire protocol and a blocking client (ADR 0019). Shared by the gateway
//! (server side), the CLI and Studio, which must not need an async runtime.

use crate::owner::{Challenge, Purpose};
use crate::owner_api::{Presence, Req};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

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

/// The gateway's reply (same shape as the agent plane's `PlaneResponse`).
#[derive(Debug, Clone, Deserialize)]
struct Reply {
    ok: bool,
    #[serde(default)]
    result: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<ReplyError>,
}

#[derive(Debug, Clone, Deserialize)]
struct ReplyError {
    message: String,
}

const MAX_RESPONSE: u64 = 4 * 1024 * 1024;

fn exchange(
    socket: &Path,
    req: &OwnerRequest,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            format!("permission denied on the owner socket {}", socket.display())
        }
        _ => format!("the owner plane is not running at {}", socket.display()),
    })?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let mut line =
        Zeroizing::new(serde_json::to_vec(req).map_err(|_| "cannot encode request".to_string())?);
    line.push(b'\n');
    s.write_all(&line)
        .map_err(|_| "cannot send the request".to_string())?;
    let mut out = Zeroizing::new(String::new());
    BufReader::new(s)
        .take(MAX_RESPONSE)
        .read_line(&mut out)
        .map_err(|_| "no response from the owner plane".to_string())?;
    let r: Reply = serde_json::from_str(out.trim_end())
        .map_err(|_| "invalid response from the owner plane".to_string())?;
    if r.ok {
        Ok(r.result.unwrap_or(serde_json::Value::Null))
    } else {
        Err(r
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "owner plane error".into()))
    }
}

/// Signs a presence challenge: `(message, summary) -> base64 DER signature`. The summary is
/// the custodian's description of what the signature authorizes, for the prompt.
pub type Signer<'a> = dyn Fn(&str, &str) -> Result<String, String> + 'a;

/// A client for the owner plane: opens a session with one presence signature and asks for
/// one more for each request that needs it.
pub struct OwnerClient {
    socket: PathBuf,
    token: Option<Zeroizing<String>>,
}

impl OwnerClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            token: None,
        }
    }

    fn send(&self, req: &OwnerRequest) -> Result<serde_json::Value, String> {
        exchange(&self.socket, req, Duration::from_secs(120))
    }

    pub fn hello(&self) -> Result<serde_json::Value, String> {
        self.send(&OwnerRequest::Hello {})
    }

    pub fn logged_in(&self) -> bool {
        self.token.is_some()
    }

    pub fn login(&mut self, sign: &Signer) -> Result<String, String> {
        use OwnerRequest as O;
        let c: Challenge = serde_json::from_value(self.send(&O::Challenge {
            purpose: Purpose::Session,
            token: None,
            req: None,
        })?)
        .map_err(|_| "invalid challenge".to_string())?;
        let signature = sign(&c.message, &c.summary)?;
        let v = self.send(&O::Login {
            nonce: c.nonce,
            signature,
        })?;
        let token = v["token"]
            .as_str()
            .ok_or("no session token in the response")?
            .to_string();
        self.token = Some(Zeroizing::new(token));
        Ok(v["expires_at"].as_str().unwrap_or_default().to_string())
    }

    pub fn logout(&mut self) {
        if let Some(t) = self.token.take() {
            let _ = self.send(&OwnerRequest::Logout {
                token: t.to_string(),
            });
        }
    }

    /// Run a request; sign a step-up challenge first when the request needs one.
    pub fn call(&self, req: Req, sign: &Signer) -> Result<serde_json::Value, String> {
        use OwnerRequest as O;
        let token = self
            .token
            .as_ref()
            .ok_or("not logged in to the owner plane")?
            .to_string();
        let presence = if req.presence() == Presence::StepUp {
            let c: Challenge = serde_json::from_value(self.send(&O::Challenge {
                purpose: Purpose::StepUp,
                token: Some(token.clone()),
                req: Some(req.clone()),
            })?)
            .map_err(|_| "invalid challenge".to_string())?;
            Some(Signed {
                signature: sign(&c.message, &c.summary)?,
                nonce: c.nonce,
            })
        } else {
            None
        };
        self.send(&O::Api {
            token,
            req,
            presence,
        })
    }
}
