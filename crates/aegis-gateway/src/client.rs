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

pub use aegis_core::owner_client::{OwnerClient, Signer};
