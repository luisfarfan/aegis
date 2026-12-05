//! Gateway client used by the MCP server, the CLI and integrations.

use crate::protocol::{InvokeRequest, InvokeResponse};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub fn invoke(
    socket: &Path,
    req: &InvokeRequest,
    timeout: Duration,
) -> Result<InvokeResponse, String> {
    let mut s = UnixStream::connect(socket).map_err(|_| {
        "the AEGIS gateway is not running (start it with `aegis gateway serve`)".to_string()
    })?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let mut line = serde_json::to_vec(req).map_err(|_| "cannot encode request".to_string())?;
    line.push(b'\n');
    s.write_all(&line)
        .map_err(|_| "cannot send request to the gateway".to_string())?;
    let mut r = BufReader::new(s);
    let mut out = String::new();
    r.read_line(&mut out)
        .map_err(|_| "no response from the gateway".to_string())?;
    serde_json::from_str(out.trim_end())
        .map_err(|_| "invalid response from the gateway".to_string())
}
