//! Minimal in-process HTTP/1.1 mock server for provider and gateway tests.
//! Test-only (feature `testkit`); not used at runtime. One request per connection.
#![allow(clippy::never_loop)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, v: serde_json::Value) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: serde_json::to_vec(&v).unwrap(),
        }
    }
}

pub struct MockServer {
    pub addr: SocketAddr,
    pub requests: Arc<Mutex<Vec<Recorded>>>,
}

impl MockServer {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    pub fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }
}

pub fn start<F>(handler: F) -> MockServer
where
    F: Fn(&Recorded) -> Response + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(vec![]));
    let reqs = requests.clone();
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let reqs = reqs.clone();
            let handler = handler.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut parts = line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut headers = vec![];
                    let mut len = 0usize;
                    let mut chunked = false;
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 {
                            return;
                        }
                        let h = h.trim_end().to_string();
                        if h.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':') {
                            let (k, v) = (k.trim().to_string(), v.trim().to_string());
                            if k.eq_ignore_ascii_case("content-length") {
                                len = v.parse().unwrap_or(0);
                            }
                            if k.eq_ignore_ascii_case("transfer-encoding")
                                && v.eq_ignore_ascii_case("chunked")
                            {
                                chunked = true;
                            }
                            headers.push((k, v));
                        }
                    }
                    let mut body = vec![0u8; len];
                    if len > 0 && reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    if chunked {
                        body.clear();
                        loop {
                            let mut sz = String::new();
                            reader.read_line(&mut sz).ok();
                            let n = usize::from_str_radix(sz.trim(), 16).unwrap_or(0);
                            if n == 0 {
                                let mut crlf = String::new();
                                reader.read_line(&mut crlf).ok();
                                break;
                            }
                            let mut chunk = vec![0u8; n + 2];
                            reader.read_exact(&mut chunk).ok();
                            body.extend_from_slice(&chunk[..n]);
                        }
                    }
                    let rec = Recorded {
                        method,
                        path,
                        headers,
                        body,
                    };
                    reqs.lock().unwrap().push(rec.clone());
                    let resp = handler(&rec);
                    let reason = match resp.status {
                        200 => "OK",
                        302 => "Found",
                        400 => "Bad Request",
                        401 => "Unauthorized",
                        403 => "Forbidden",
                        404 => "Not Found",
                        _ => "Status",
                    };
                    let mut out = format!(
                        "HTTP/1.1 {} {}\r\ncontent-length: {}\r\nconnection: close\r\n",
                        resp.status,
                        reason,
                        resp.body.len()
                    );
                    for (k, v) in &resp.headers {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                    out.push_str("\r\n");
                    let _ = stream.write_all(out.as_bytes());
                    let _ = stream.write_all(&resp.body);
                    let _ = stream.flush();
                    return;
                }
            });
        }
    });
    MockServer { addr, requests }
}
