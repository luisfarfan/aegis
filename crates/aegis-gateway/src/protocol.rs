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

/// Agent-plane requests other than service calls (ADR 0014), tagged with `kind`. They let an
/// agent that runs as another OS user use AEGIS without any access to `AEGIS_HOME`: the MCP
/// server forwards tool calls, `aegis run` asks for an approved profile's variables or an
/// allowed project's development values, and
/// `aegis doctor --connect` asks what isolation the gateway sees. There is no administrative
/// request: sessions, approvals, policies and keys are only reachable by the custodian user.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlaneRequest {
    Hello {
        #[serde(default)]
        session_token: Option<String>,
    },
    Tool {
        session_token: String,
        tool: String,
        #[serde(default)]
        arguments: serde_json::Value,
    },
    Run {
        session_token: String,
        project: String,
        profile: String,
        environment: String,
        #[serde(default)]
        argv: Vec<String>,
    },
    /// The development values of a project the owner allowed (ADR 0024), for a command the
    /// agent chooses. `refs` are the references its `aegis.yaml` names; each one is
    /// authorized by the gateway. The answer maps each ref to its base64-encoded value and
    /// lists the ones without a value yet (`missing`).
    RunProject {
        session_token: String,
        project: String,
        environment: String,
        refs: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PlaneResponse {
    pub ok: bool,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<GatewayError>,
}

impl PlaneResponse {
    pub fn ok(request_id: &str, result: serde_json::Value) -> Self {
        Self {
            ok: true,
            request_id: request_id.into(),
            result: Some(result),
            error: None,
        }
    }
    pub fn err(request_id: &str, code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            request_id: request_id.into(),
            result: None,
            error: Some(GatewayError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}
