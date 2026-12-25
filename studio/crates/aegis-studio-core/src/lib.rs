//! AEGIS Studio's UI-free core: where requests go ([`backend`]), how values are handled
//! ([`values`]), routes ([`route`]) and form rules ([`forms`]). It has no GPUI dependency, so
//! all of it is tested on plain `cargo test`.
//!
//! Invariants (ADR 0017, ADR 0019, ADR 0022):
//! * Every operation is one `aegis_core::owner_api::Req`; Studio adds no business logic.
//! * A view can never obtain a value through [`backend::send`]: reveal and copy go through
//!   [`values`], whose types implement neither `Debug` nor `Serialize` and zeroize on drop.
//! * `ProfileRun` is refused: profile values are for `aegis owner run`.

pub mod backend;
pub mod forms;
pub mod json;
pub mod route;
pub mod setup;
pub mod values;

pub use aegis_core::owner_api::Req;
pub use backend::{Backend, Live, ModeInfo, R, send};
pub use route::Route;
