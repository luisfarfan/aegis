//! AEGIS core library — the single source of business logic shared by the CLI, the MCP
//! server, the gateway and AEGIS Studio.
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod discovery;
pub mod error;
pub mod fingerprint;
pub mod graph;
pub mod paths;
pub mod redact;
pub mod registry;
pub mod secret;
pub mod vault;

pub use error::{Code, Error, Result};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
