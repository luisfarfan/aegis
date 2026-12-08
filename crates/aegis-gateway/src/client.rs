//! Gateway client used by the MCP server, the CLI and integrations.

use crate::protocol::{InvokeRequest, InvokeResponse, PlaneRequest, PlaneResponse};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Largest response line a client accepts (service responses are capped well below this).
const MAX_RESPONSE_LINE: u64 = 16 * 1024 * 1024;

fn exchange<T: serde::Serialize, R: serde::de::DeserializeOwned>(
    socket: &Path,
    req: &T,
    timeout: Duration,
) -> Result<R, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!(
            "permission denied on the AEGIS gateway socket {} (is this user allowed to connect?)",
            socket.display()
        ),
        _ => "the AEGIS gateway is not running (start it with `aegis gateway serve`)".to_string(),
    })?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let mut line = serde_json::to_vec(req).map_err(|_| "cannot encode request".to_string())?;
    line.push(b'\n');
    s.write_all(&line)
        .map_err(|_| "cannot send request to the gateway".to_string())?;
    let mut r = BufReader::new(s).take(MAX_RESPONSE_LINE);
    let mut out = String::new();
    r.read_line(&mut out)
        .map_err(|_| "no response from the gateway".to_string())?;
    serde_json::from_str(out.trim_end())
        .map_err(|_| "invalid response from the gateway".to_string())
}

pub fn invoke(
    socket: &Path,
    req: &InvokeRequest,
    timeout: Duration,
) -> Result<InvokeResponse, String> {
    exchange(socket, req, timeout)
}

/// Send an agent-plane request (ADR 0014).
pub fn plane(
    socket: &Path,
    req: &PlaneRequest,
    timeout: Duration,
) -> Result<PlaneResponse, String> {
    exchange(socket, req, timeout)
}

/// Send an owner-plane request (ADR 0019).
pub fn owner(
    socket: &Path,
    req: &crate::owner::OwnerRequest,
    timeout: Duration,
) -> Result<PlaneResponse, String> {
    exchange(socket, req, timeout)
}

/// Signs a presence challenge: `(message, summary) -> base64 DER signature`. The summary is
/// the custodian's description of what the signature authorizes, for the prompt.
pub type Signer<'a> = dyn Fn(&str, &str) -> Result<String, String> + 'a;

/// A client for the owner plane: opens a session with one presence signature and asks for
/// one more for each request that needs it.
pub struct OwnerClient {
    socket: std::path::PathBuf,
    token: Option<zeroize::Zeroizing<String>>,
}

fn result(r: PlaneResponse) -> Result<serde_json::Value, String> {
    if r.ok {
        Ok(r.result.unwrap_or(serde_json::Value::Null))
    } else {
        Err(r
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "owner plane error".into()))
    }
}

impl OwnerClient {
    pub fn new(socket: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            token: None,
        }
    }

    fn send(&self, req: &crate::owner::OwnerRequest) -> Result<serde_json::Value, String> {
        result(owner(&self.socket, req, Duration::from_secs(120))?)
    }

    pub fn hello(&self) -> Result<serde_json::Value, String> {
        self.send(&crate::owner::OwnerRequest::Hello {})
    }

    pub fn logged_in(&self) -> bool {
        self.token.is_some()
    }

    pub fn login(&mut self, sign: &Signer) -> Result<String, String> {
        use crate::owner::OwnerRequest as O;
        let c: aegis_core::owner::Challenge = serde_json::from_value(self.send(&O::Challenge {
            purpose: aegis_core::owner::Purpose::Session,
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
        self.token = Some(zeroize::Zeroizing::new(token));
        Ok(v["expires_at"].as_str().unwrap_or_default().to_string())
    }

    pub fn logout(&mut self) {
        if let Some(t) = self.token.take() {
            let _ = self.send(&crate::owner::OwnerRequest::Logout {
                token: t.to_string(),
            });
        }
    }

    /// Run a request; sign a step-up challenge first when the request needs one.
    pub fn call(
        &self,
        req: aegis_core::owner_api::Req,
        sign: &Signer,
    ) -> Result<serde_json::Value, String> {
        use crate::owner::{OwnerRequest as O, Signed};
        let token = self
            .token
            .as_ref()
            .ok_or("not logged in to the owner plane")?
            .to_string();
        let presence = if req.presence() == aegis_core::owner_api::Presence::StepUp {
            let c: aegis_core::owner::Challenge =
                serde_json::from_value(self.send(&O::Challenge {
                    purpose: aegis_core::owner::Purpose::StepUp,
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
