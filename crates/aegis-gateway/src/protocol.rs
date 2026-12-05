//! Wire protocol: one newline-terminated JSON object per direction, one exchange per
//! connection. No HTTP parsing happens on the inbound side (THREAT_MODEL T23).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_REQUEST_LINE: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct InvokeRequest {
    pub session_token: String,
    pub service: String,
    pub operation: String,
    #[serde(default)]
    pub path_params: BTreeMap<String, String>,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
}

impl std::fmt::Display for InvokeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.service, self.operation)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GatewayError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct InvokeResponse {
    pub ok: bool,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// UTF-8 body (JSON responses are returned parsed in `json`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<serde_json::Value>,
    #[serde(default)]
    pub redactions: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<GatewayError>,
}

impl InvokeResponse {
    pub fn err(request_id: &str, code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            request_id: request_id.into(),
            error: Some(GatewayError {
                code: code.into(),
                message: message.into(),
            }),
            ..Default::default()
        }
    }
}
