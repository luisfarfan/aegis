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
use std::sync::atomic::{AtomicBool, Ordering};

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
        // Session tokens go from the custodian to the clients' files (`aegis client`).
        Req::ClientIssue { .. } => {
            Some("use `aegis client add` or `aegis client renew`: tokens never reach Studio")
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

/// Bind a variable from this process, as the user who owns the project: the custodian of a
/// separate-user installation can read the project's directory at most, never write to it.
/// `ask` is the owner plane, which knows where the project is and which references exist.
fn bind_here(ask: &mut dyn FnMut(Req) -> R, req: Req) -> R {
    let Req::Bind {
        project,
        worktree,
        key,
        reference,
        environment,
    } = req
    else {
        return Err("internal error".into());
    };
    let reference = aegis_core::manifest::normalize_ref(&reference).map_err(|e| e.message)?;
    ask(Req::Describe {
        target: reference.clone(),
    })?;
    let found = ask(Req::Project {
        project,
        environment: None,
    })?;
    let p = &found["project"];
    let trees = p["worktrees"].as_array().cloned().unwrap_or_default();
    let tree = match &worktree {
        Some(w) => trees.iter().find(|t| t["path"] == w.as_str()),
        None => trees
            .iter()
            .find(|t| t["is_main"] == true)
            .or(trees.first()),
    }
    .and_then(|t| t["path"].as_str())
    .ok_or("the project has no such worktree")?;
    let root = PathBuf::from(tree.strip_prefix("dir:").unwrap_or(tree));
    let dir = match p["rel_path"].as_str() {
        None | Some("" | ".") => root,
        Some(rel) => root.join(rel),
    };
    let name = p["name"].as_str().unwrap_or_default();
    aegis_core::ops::bind(
        &dir,
        name,
        &key,
        &reference,
        aegis_core::registry::model::Access::Runtime,
        environment.as_deref(),
        None,
    )
    .map_err(|e| e.message)
    .and_then(|b| serde_json::to_value(b).map_err(|_| "internal error".into()))
}

/// The real planes.
///
/// The owner client is locked for a whole request, Touch ID included. `mode` and
/// `end_session` run on the UI thread, so they never take that lock: they read and set the
/// atomics below instead.
#[derive(Default)]
pub struct Live {
    owner: Mutex<Option<OwnerClient>>,
    /// Whether the owner session was open after the last request.
    session: AtomicBool,
    /// End the session before the next request (set while a request holds the lock).
    logout: AtomicBool,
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
                if self.logout.swap(false, Ordering::SeqCst) {
                    client.logout();
                }
                let r = match req {
                    Req::Bind { .. } => bind_here(&mut |q| client.request(q, &sign), req),
                    req => client.request(req, &sign),
                };
                self.session.store(client.logged_in(), Ordering::SeqCst);
                // "End session" pressed while this request waited: end it now. Checked after
                // the store above, so a press at any point leaves `session` false: end_session
                // raises `logout` before it clears `session`.
                if self.logout.swap(false, Ordering::SeqCst) {
                    client.logout();
                    self.session.store(false, Ordering::SeqCst);
                }
                r
            }
        }
    }

    fn mode(&self) -> ModeInfo {
        match detect() {
            Ok(Mode::Owner(socket)) => self.owner_info(socket),
            _ => ModeInfo::Local,
        }
    }

    fn end_session(&self) {
        // Raise `logout` first, then clear `session` (see `call`).
        self.logout.store(true, Ordering::SeqCst);
        self.session.store(false, Ordering::SeqCst);
        // Never wait for a request in flight (it may be waiting for Touch ID): it ends the
        // session itself when it returns.
        if let Ok(mut g) = self.owner.try_lock() {
            self.logout.store(false, Ordering::SeqCst);
            if let Some(c) = g.as_mut() {
                c.logout();
            }
        }
    }
}

impl Live {
    /// What the status bar shows in owner mode. Runs on the UI thread, so it reads the
    /// session flag and never the owner client a request may be holding.
    fn owner_info(&self, socket: PathBuf) -> ModeInfo {
        ModeInfo::Owner {
            socket,
            session: self.session.load(Ordering::SeqCst),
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
        let r = send(
            &Echo,
            Req::ClientIssue {
                clients: vec!["claude-code".into()],
                ttl_secs: 60,
            },
        );
        assert!(r.unwrap_err().contains("aegis client"));
    }

    #[test]
    fn in_owner_mode_a_binding_is_written_by_the_user() {
        let d = tempfile::tempdir().unwrap();
        let main = d.path().join("shop");
        std::fs::create_dir_all(main.join("apps/web")).unwrap();
        let mut ask = |q: Req| match q {
            Req::Describe { target } if target.ends_with("/known") => Ok(serde_json::json!({})),
            Req::Describe { .. } => Err("unknown secret reference".into()),
            Req::Project { .. } => Ok(serde_json::json!({"project": {
                "name": "web", "rel_path": "apps/web",
                "worktrees": [{"path": main, "is_main": true}],
            }})),
            q => panic!("{q:?} must not reach the plane"),
        };
        let bind = |reference: &str, worktree: Option<&str>| Req::Bind {
            project: "1".into(),
            worktree: worktree.map(Into::into),
            key: "API_KEY".into(),
            reference: reference.into(),
            environment: None,
        };
        assert!(bind_here(&mut ask, bind("aegis://web/dev/unknown", None)).is_err());
        assert!(bind_here(&mut ask, bind("aegis://web/dev/known", Some("/etc"))).is_err());
        assert!(!main.join("apps/web/aegis.yaml").exists());
        bind_here(&mut ask, bind("aegis://web/dev/known", None)).unwrap();
        let text = std::fs::read_to_string(main.join("apps/web/aegis.yaml")).unwrap();
        assert!(text.contains("aegis://web/development/known"), "{text}");
    }

    #[test]
    fn other_requests_pass_unchanged() {
        let v = send(&Echo, Req::Overview {}).unwrap();
        assert_eq!(v["cmd"], "overview");
    }

    #[test]
    fn ending_the_session_never_waits_for_a_request() {
        // A request in flight holds the owner client, possibly for a Touch ID prompt.
        let live = std::sync::Arc::new(Live::default());
        live.session.store(true, Ordering::SeqCst);
        let (held, release) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        let l2 = live.clone();
        let t = std::thread::spawn(move || {
            let _g = l2.owner.lock().unwrap();
            held.0.send(()).unwrap();
            release.1.recv().unwrap();
        });
        held.1.recv().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let l3 = live.clone();
        std::thread::spawn(move || {
            l3.end_session();
            done_tx.send(()).unwrap();
        });
        let returned = done_rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_ok();
        release.0.send(()).unwrap();
        assert!(returned, "end_session waited for the request in flight");
        assert!(!live.session.load(Ordering::SeqCst));
        assert!(
            live.logout.load(Ordering::SeqCst),
            "the logout is queued for the request"
        );
        t.join().unwrap();
    }

    #[test]
    fn the_status_never_waits_for_a_request() {
        let live = std::sync::Arc::new(Live::default());
        live.session.store(true, Ordering::SeqCst);
        let (held, release) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        let l2 = live.clone();
        let t = std::thread::spawn(move || {
            let _g = l2.owner.lock().unwrap();
            held.0.send(()).unwrap();
            release.1.recv().unwrap();
        });
        held.1.recv().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let l3 = live.clone();
        std::thread::spawn(move || tx.send(l3.owner_info(PathBuf::from("owner.sock"))).unwrap());
        let info = rx.recv_timeout(std::time::Duration::from_millis(500));
        release.0.send(()).unwrap();
        t.join().unwrap();
        match info {
            Ok(ModeInfo::Owner { session, .. }) => assert!(session),
            other => panic!("the status waited for the request in flight: {other:?}"),
        }
    }

    #[test]
    fn ending_the_session_while_idle_leaves_nothing_pending() {
        let live = Live::default();
        live.session.store(true, Ordering::SeqCst);
        live.end_session();
        assert!(!live.session.load(Ordering::SeqCst));
        assert!(!live.logout.load(Ordering::SeqCst));
    }
}
