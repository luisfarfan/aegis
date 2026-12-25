//! AEGIS core library — the single source of business logic shared by the CLI, the MCP
//! server, the gateway and AEGIS Studio.
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod admin;
pub mod audit;
pub mod backup;
pub mod bootstrap;
#[cfg(feature = "clipboard")]
pub mod clipboard;
pub mod destinations;
pub mod devices;
pub mod discovery;
pub mod envfile;
pub mod error;
pub mod failpoint;
pub mod fingerprint;
pub mod fleet;
pub mod grants;
pub mod graph;
pub mod identities;
pub mod importers;
pub mod manifest;
pub mod ops;
pub mod owner;
pub mod owner_api;
pub mod owner_client;
pub mod paths;
pub mod policy;
pub mod profiles;
pub mod providers;
pub mod redact;
pub mod registry;
pub mod runtime;
pub mod secret;
pub mod secret_type;
pub mod secrets;
pub mod services;
pub mod session;
pub mod vault;

pub use error::{Code, Error, Result};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
