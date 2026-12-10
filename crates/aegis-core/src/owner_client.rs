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

impl OwnerClient {
    /// Log in when needed, run `req`, and log in again once if the session expired or the
    /// custodian forgot it (a restart): the long-running client of Studio.
    pub fn request(&mut self, req: Req, sign: &Signer) -> Result<serde_json::Value, String> {
        if !self.logged_in() {
            self.login(sign)?;
        }
        match self.call(req.clone(), sign) {
            Err(m) if is_session_error(&m) => {
                self.token = None;
                self.login(sign)?;
                self.call(req, sign)
            }
            r => r,
        }
    }
}

/// Errors after which a new session (one more presence confirmation) may succeed.
pub fn is_session_error(message: &str) -> bool {
    message == "not an owner session" || message.starts_with("the owner session expired")
}

// ------------------------------------------------------------------ presence helper

/// Default owner-plane socket of separate-user installations.
#[cfg(target_os = "macos")]
pub const DEFAULT_OWNER_SOCKET: &str = "/var/aegis-run/owner.sock";
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_OWNER_SOCKET: &str = "/run/aegis/owner.sock";

/// `AEGIS_OWNER_SOCKET`, else the default path.
pub fn owner_socket() -> PathBuf {
    std::env::var_os("AEGIS_OWNER_SOCKET")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_OWNER_SOCKET))
}

/// The owner's presence key file: `$XDG_CONFIG_HOME/aegis/owner-presence.key`, else
/// `~/.config/aegis/owner-presence.key`.
pub fn key_file() -> Result<PathBuf, String> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?).join(".config"),
    };
    Ok(base.join("aegis").join("owner-presence.key"))
}

/// Where the presence helper is looked for, in order, after `AEGIS_PRESENCE_HELPER`:
/// - next to `beside` (the running binary: a release archive, a standalone or Homebrew
///   install keep both binaries together);
/// - the root-owned copy `aegis isolation setup|refresh` installs for the gateway, which
///   is what Studio (an app bundle without the helper) finds in separate-user mode;
/// - Homebrew's bin directory, then the legacy `/usr/local/bin`.
pub fn presence_candidates(beside: Option<&Path>) -> Vec<PathBuf> {
    beside
        .map(|b| b.with_file_name("aegis-presence"))
        .into_iter()
        .chain(
            [
                "/usr/local/libexec/aegis/aegis-presence",
                "/opt/homebrew/bin/aegis-presence",
                "/usr/local/bin/aegis-presence",
            ]
            .map(PathBuf::from),
        )
        .collect()
}

/// `AEGIS_PRESENCE_HELPER`, else the first of [`presence_candidates`] that exists. One
/// next to the running binary is that install's own; one elsewhere is used only when only
/// root can replace it ([`crate::paths::root_owned_chain`]): `/opt/homebrew/bin` is
/// skipped on a Mac where Homebrew belongs to a user.
pub fn presence_helper(beside: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("AEGIS_PRESENCE_HELPER").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    pick_helper(presence_candidates(beside), beside.is_some())
}

/// The first usable candidate; the first one is adjacent when `adjacent_first`.
fn pick_helper(candidates: Vec<PathBuf>, adjacent_first: bool) -> Option<PathBuf> {
    candidates.into_iter().enumerate().find_map(|(i, p)| {
        let ok = p.is_file() && ((adjacent_first && i == 0) || crate::paths::root_owned_chain(&p));
        ok.then_some(p)
    })
}

/// Sign a challenge with the helper. The helper builds its Touch ID prompt from the summary
/// line inside the signed message (`AEGIS-OWNER-V2`), never from the caller, so `summary` is
/// only checked against it here; exit code 4 means the human did not confirm.
pub fn helper_sign(
    helper: &Path,
    key: &Path,
    message: &str,
    summary: &str,
) -> Result<String, String> {
    use std::process::{Command, Stdio};
    if message.lines().nth(4) != Some(summary) {
        return Err("the challenge does not describe the request it signs".into());
    }
    let mut child = Command::new(helper)
        .arg("sign")
        .arg(key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run the presence helper: {}", e.kind()))?;
    let input = serde_json::json!({ "message": message });
    child
        .stdin
        .take()
        .ok_or("presence helper has no stdin")?
        .write_all(input.to_string().as_bytes())
        .map_err(|_| "cannot talk to the presence helper".to_string())?;
    let out = child
        .wait_with_output()
        .map_err(|_| "presence helper failed".to_string())?;
    match out.status.code() {
        Some(0) => Ok(String::from_utf8_lossy(&out.stdout).trim().to_string()),
        Some(4) => Err("presence not confirmed".into()),
        _ => Err(format!(
            "presence helper failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_helper_lookup_order() {
        let c = presence_candidates(Some(Path::new(
            "/Applications/AEGIS Studio.app/Contents/MacOS/aegis-studio",
        )));
        let c: Vec<_> = c.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        assert_eq!(
            c,
            [
                "/Applications/AEGIS Studio.app/Contents/MacOS/aegis-presence",
                "/usr/local/libexec/aegis/aegis-presence",
                "/opt/homebrew/bin/aegis-presence",
                "/usr/local/bin/aegis-presence",
            ]
        );
        assert_eq!(presence_candidates(None).len(), 3);
    }

    #[test]
    fn presence_helpers_elsewhere_must_be_root_owned() {
        let d = tempfile::tempdir().unwrap();
        let mine = d.path().join("aegis-presence");
        std::fs::write(&mine, "#!/bin/sh\n").unwrap();
        // a user-owned file is not taken unless it sits next to the running binary
        assert_eq!(pick_helper(vec![mine.clone()], false), None);
        assert_eq!(pick_helper(vec![mine.clone()], true), Some(mine.clone()));
        // a root-owned one is (a system file stands in for it)
        let system = PathBuf::from("/bin/sh");
        if crate::paths::root_owned_chain(&system) {
            assert_eq!(pick_helper(vec![mine, system.clone()], false), Some(system));
        }
    }

    #[test]
    fn presence_helper_beside_the_binary_wins() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("aegis");
        std::fs::write(d.path().join("aegis-presence"), "#!/bin/sh\n").unwrap();
        if std::env::var_os("AEGIS_PRESENCE_HELPER").is_none() {
            assert_eq!(
                presence_helper(Some(&bin)),
                Some(d.path().join("aegis-presence"))
            );
        }
    }
}
