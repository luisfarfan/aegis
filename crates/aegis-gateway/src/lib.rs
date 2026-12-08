//! AEGIS Agent Gateway (ADR 0005, THREAT_MODEL T19–T29).
//!
//! The gateway is a foreground process started by the human administrator. Clients send
//! one JSON request per connection over a unix socket (0600, peer UID checked). The
//! gateway validates the session and policy, builds the outbound request from the applied
//! service manifest, attaches the credential, and returns a scrubbed response. Agents
//! never receive the credential.

pub mod client;
pub mod net;
pub mod owner;
pub mod protocol;
pub mod server;

pub use protocol::{InvokeRequest, InvokeResponse, PlaneRequest, PlaneResponse};
