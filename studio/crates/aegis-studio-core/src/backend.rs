//! Where Studio's requests go, and what it refuses to send.
//!
//! Two modes (ADR 0019), detected per request exactly as Studio 2.1.0 did:
//! * **local**: the vault belongs to this user; requests run in-process through
//!   `aegis_core::owner_api::dispatch` with `Via::Studio`.
//! * **owner**: separate-user installation; requests go to the custodian's owner plane. A
//!   Touch ID confirmation opens a session, and every request that returns a value or widens
//!   access asks for one more, bound to that request (signed by `aegis-presence`).
//!
//! Studio adds no business logic: every operation is one `Req` variant.

use aegis_core::admin::Via;
use aegis_core::owner_api::{Req, ValuePurpose};
use aegis_core::owner_client::{self, OwnerClient};
use aegis_core::paths::AegisHome;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Mutex;

pub type R = Result<Value, String>;

/// Which plane Studio talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeInfo {
    Local,
    Owner { socket: PathBuf, session: bool },
}

/// The only way Studio reaches AEGIS. Implemented by [`Live`] and, in tests, by fakes.
pub trait Backend: Send + Sync + 'static {
    /// Run one request. Callers go through [`send`], which applies Studio's refusals first.
    fn call(&self, req: Req) -> R;
    fn mode(&self) -> ModeInfo;
    /// End the owner session, if any (the next owner request asks for Touch ID again).
    fn end_session(&self) {}
}

/// Why Studio refuses a request before it reaches any plane.
pub fn refusal(req: &Req) -> Option<&'static str> {
    match req {
        // A copied value goes from the core to the clipboard, never into a view.
        Req::SecretValue {
            purpose: ValuePurpose::Copy,
            ..
        } => Some("a copied value goes only to the clipboard (use Copy)"),
        // A profile's values are for the process that runs its command.
        Req::ProfileRun { .. } => {
            Some("run profiles with `aegis owner run`: their values never reach Studio")
        }
        _ => None,
    }
}

/// Send a request from a view. Values cannot be fetched this way: see `values`.
pub fn send(b: &dyn Backend, req: Req) -> R {
    if let Some(why) = refusal(&req) {
        return Err(why.into());
    }
    if matches!(req, Req::SecretValue { .. }) {
        return Err("values are shown only through Reveal".into());
    }
    b.call(req)
}

/// The real planes.
#[derive(Default)]
pub struct Live {
    owner: Mutex<Option<OwnerClient>>,
}

enum Mode {
    Local(AegisHome),
    Owner(PathBuf),
}

/// `AEGIS_OWNER_SOCKET` set → owner; this user's own initialized home → local; the default
/// owner socket present → owner; otherwise local (onboarding creates the home).
fn detect() -> Result<Mode, String> {
    if std::env::var_os("AEGIS_OWNER_SOCKET").is_some_and(|v| !v.is_empty()) {
        return Ok(Mode::Owner(owner_client::owner_socket()));
    }
    let home = AegisHome::resolve(None).map_err(|e| e.message)?;
    if home.db_path().exists() {
        return Ok(Mode::Local(home));
    }
    let sock = owner_client::owner_socket();
    if sock.exists() {
        return Ok(Mode::Owner(sock));
    }
    Ok(Mode::Local(home))
}

fn sign(message: &str, summary: &str) -> Result<String, String> {
    let helper = owner_client::presence_helper(std::env::current_exe().ok().as_deref())
        .ok_or("the presence helper (aegis-presence) is not installed")?;
    owner_client::helper_sign(&helper, &owner_client::key_file()?, message, summary)
}

impl Backend for Live {
    fn call(&self, req: Req) -> R {
        match detect()? {
            Mode::Local(home) => aegis_core::owner_api::dispatch(&home, req, Via::Studio),
            Mode::Owner(socket) => {
                let mut guard = self
                    .owner
                    .lock()
                    .map_err(|_| "internal error".to_string())?;
                let client = guard.get_or_insert_with(|| OwnerClient::new(socket));
                client.request(req, &sign)
            }
        }
    }

    fn mode(&self) -> ModeInfo {
        match detect() {
            Ok(Mode::Owner(socket)) => {
                let session = self
                    .owner
                    .lock()
                    .map(|g| g.as_ref().is_some_and(|c| c.logged_in()))
                    .unwrap_or(false);
                ModeInfo::Owner { socket, session }
            }
            _ => ModeInfo::Local,
        }
    }

    fn end_session(&self) {
        if let Ok(mut g) = self.owner.lock()
            && let Some(c) = g.as_mut()
        {
            c.logout();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;
    impl Backend for Echo {
        fn call(&self, req: Req) -> R {
            Ok(serde_json::to_value(req).unwrap())
        }
        fn mode(&self) -> ModeInfo {
            ModeInfo::Local
        }
    }

    #[test]
    fn views_cannot_fetch_values_or_run_profiles() {
        for purpose in [ValuePurpose::Copy, ValuePurpose::Reveal] {
            let r = send(
                &Echo,
                Req::SecretValue {
                    reference: "aegis://a/development/b".into(),
                    version: None,
                    purpose,
                },
            );
            assert!(r.is_err(), "{purpose:?} must not pass through send");
        }
        let r = send(
            &Echo,
            Req::ProfileRun {
                project: "p".into(),
                profile: "x".into(),
                environment: "development".into(),
            },
        );
        assert!(r.unwrap_err().contains("aegis owner run"));
    }

    #[test]
    fn other_requests_pass_unchanged() {
        let v = send(&Echo, Req::Overview {}).unwrap();
        assert_eq!(v["cmd"], "overview");
    }
}
