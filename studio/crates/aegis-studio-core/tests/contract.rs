//! Studio's contract with the core, on a throwaway vault: values reach Studio only through
//! `values`, every metadata answer is free of them, and the refusals hold.

use aegis_core::admin::Via;
use aegis_core::owner_api::{Req, ValuePurpose, dispatch};
use aegis_core::paths::AegisHome;
use aegis_studio_core::backend::{Backend, ModeInfo, R, send};
use aegis_studio_core::values::{self, NewValue};

/// A synthetic canary: if it shows up in any metadata answer, a value leaked.
const CANARY: &str = "aegis-canary-7f3c9e1b-not-a-secret";

struct Local(AegisHome);

impl Backend for Local {
    fn call(&self, req: Req) -> R {
        dispatch(&self.0, req, Via::Studio)
    }
    fn mode(&self) -> ModeInfo {
        ModeInfo::Local
    }
}

fn vault() -> (tempfile::TempDir, Local) {
    let dir = tempfile::tempdir().unwrap();
    let home = AegisHome::resolve(Some(&dir.path().join("home"))).unwrap();
    let b = Local(home);
    send(
        &b,
        Req::Init {
            backend: Some("file".into()),
        },
    )
    .expect("init");
    (dir, b)
}

#[test]
fn values_only_through_the_values_module() {
    let (_d, b) = vault();
    let r = "aegis://lab/development/canary-token";
    let put = NewValue::from_text(CANARY).unwrap().put(
        &b,
        r,
        Some("generic".into()),
        Some("synthetic".into()),
    );
    if !aegis_core::runtime::agent_markers_present().is_empty() {
        // Run by an agent: storing a value must be refused, and nothing else here applies.
        assert!(put.unwrap_err().contains("agent environment"));
        return;
    }
    put.expect("put");

    // The value comes back through Reveal, and only there.
    assert_eq!(values::reveal(&b, r, None).unwrap().expose_secret(), CANARY);
    for purpose in [ValuePurpose::Reveal, ValuePurpose::Copy] {
        let req = Req::SecretValue {
            reference: r.into(),
            version: None,
            purpose,
        };
        assert!(send(&b, req).is_err(), "views cannot fetch values");
    }

    // Metadata answers never carry it.
    let probes = [
        Req::Overview {},
        Req::Secrets { provider: None },
        Req::Search {
            query: "CANARY".into(),
            kind: None,
        },
        Req::Audit { action: None },
        Req::Graph { focus: None },
        Req::Doctor {},
    ];
    for req in probes {
        let name = format!("{req:?}");
        if let Ok(v) = send(&b, req) {
            assert!(!v.to_string().contains(CANARY), "{name} returned the value");
        }
    }
}

#[test]
fn profiles_never_run_in_studio() {
    let (_d, b) = vault();
    let req = Req::ProfileRun {
        project: "lab".into(),
        profile: "smoke".into(),
        environment: "development".into(),
    };
    assert!(send(&b, req).unwrap_err().contains("aegis owner run"));
}
