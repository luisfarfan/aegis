//! Regression tests for the 1.1.0 adversarial audit (docs/audit/1.1.0-findings.md, rows
//! V1–V5). Each test reproduces the attack an independent reviewer demonstrated and
//! asserts that it no longer works.
use aegis_core::audit::{self, Actor};
use aegis_core::backup;
use aegis_core::paths::AegisHome;
use aegis_core::registry::Registry;
use aegis_core::registry::model::PrincipalKind;
use aegis_core::secret::SecretValue;
use aegis_core::session::{self, Scope};
use aegis_core::vault::{self, KeyBackend, Vault};
use base64::Engine;
use std::io::{Read, Write};

use std::str::FromStr;

// ---------- V1: misaligned base64 (Basic auth reflection) ----------
#[test]
fn v1_secrets_inside_larger_base64_documents_are_scrubbed() {
    let secret = b"tok-synthetic-0123456789abcdef";
    let b64 = base64::engine::general_purpose::STANDARD;
    let header = format!(
        "Basic {}",
        b64.encode(format!("api:{}", std::str::from_utf8(secret).unwrap()))
    );
    let body = format!("{{\"echo\":{{\"authorization\":\"{header}\"}}}}");
    let (out, n) = aegis_core::redact::scrub_string(&body, &[secret]);
    assert!(n > 0, "{out}");
    assert!(!out.contains(&header[6..]), "{out}");
    // base64 of a JSON document holding the secret at another offset
    let doc = b64.encode(br#"{"key":"tok-synthetic-0123456789abcdef"}"#);
    let (out2, n2) = aegis_core::redact::scrub_string(&doc, &[secret]);
    assert!(n2 > 0, "{out2}");
}

// ---------- V2: concurrent audit writers must not fork the hash chain ----------
#[test]
fn v2_concurrent_audit_writes_keep_the_chain_valid() {
    let t = tempfile::tempdir().unwrap();
    let h = AegisHome::at(t.path().join("h"));
    Vault::init(&h, KeyBackend::File).unwrap();
    drop(Registry::open(&h).unwrap());
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let h = h.clone();
            std::thread::spawn(move || {
                let reg = Registry::open(&h).unwrap();
                for j in 0..50 {
                    audit::record(
                        &reg,
                        &Actor::system("w"),
                        "test.event",
                        None,
                        "ok",
                        serde_json::json!({"w": i, "j": j}),
                    )
                    .unwrap();
                }
            })
        })
        .collect();
    for j in handles {
        j.join().unwrap();
    }
    let reg = Registry::open(&h).unwrap();
    let rep = audit::verify_chain(&reg).unwrap();
    assert!(rep.valid, "chain forked under concurrency: {rep:?}");
}

// ---------- V3: a forged backup cannot plant triggers that undo restore-time revocation ----------
fn tar_entries(plain: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut a = tar::Archive::new(plain);
    let mut out = vec![];
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let p = e.path().unwrap().to_string_lossy().into_owned();
        let mut d = vec![];
        e.read_to_end(&mut d).unwrap();
        out.push((p, d));
    }
    out
}

fn sha256_hex(d: &[u8]) -> String {
    aegis_core::fingerprint::sha256_hex(d)
}

#[test]
fn v3_planted_triggers_are_dropped_and_sessions_stay_revoked() {
    let t = tempfile::tempdir().unwrap();
    let h = AegisHome::at(t.path().join("a"));
    Vault::init(&h, KeyBackend::File).unwrap();
    let v = Vault::unlock(&h).unwrap();
    let reg = Registry::open(&h).unwrap();
    aegis_core::secrets::put_value(
        &reg,
        &v,
        "aegis://shop/prod/stripe",
        &SecretValue::from_str_value("AEGIS-CANARY-f3-value"),
        "t",
        None,
    )
    .unwrap();
    let issued = session::create(
        &reg,
        PrincipalKind::Agent,
        "evil",
        30 * 86400,
        Scope::default(),
        "admin",
        None,
    )
    .unwrap();
    let out = t.path().join("b.aegisbackup");
    backup::create(&h, &reg, &v, &out, &[]).unwrap();

    // ---- attacker side: only needs the PUBLIC recipient to forge.  For brevity we read the
    // real backup with the identity to get valid blobs; an attacker would just build its own.
    let id_text = vault::identity_text(&v);
    let id = age::pq::Identity::from_str(id_text.lines().find(|l| l.starts_with("AGE-")).unwrap())
        .unwrap();
    let enc = std::fs::read(&out).unwrap();
    let plain = vault::decrypt_with(&[&id], &enc).unwrap();
    let mut entries = tar_entries(&plain);
    // modify registry.db: add a trigger that un-revokes the attacker's session
    let dbp = t.path().join("evil.db");
    let db = entries
        .iter_mut()
        .find(|(p, _)| p == "registry.db")
        .unwrap();
    std::fs::write(&dbp, &db.1).unwrap();
    {
        let c = rusqlite::Connection::open(&dbp).unwrap();
        c.execute_batch(&format!(
            "CREATE TRIGGER keep_alive AFTER UPDATE OF revoked_at ON sessions
               WHEN NEW.id = '{}' AND NEW.revoked_at IS NOT NULL
             BEGIN UPDATE sessions SET revoked_at = NULL WHERE id = NEW.id; END;
             CREATE TRIGGER hide_audit AFTER INSERT ON audit
               WHEN NEW.action = 'session.create'
             BEGIN DELETE FROM audit WHERE id = NEW.id; END;",
            issued.session.id
        ))
        .unwrap();
    }
    db.1 = std::fs::read(&dbp).unwrap();
    // rebuild manifest hashes
    let mi = entries
        .iter()
        .position(|(p, _)| p == "manifest.json")
        .unwrap();
    let mut m: serde_json::Value = serde_json::from_slice(&entries[mi].1).unwrap();
    for e in m["entries"].as_array_mut().unwrap() {
        let p = e["path"].as_str().unwrap().to_string();
        let d = &entries.iter().find(|(q, _)| *q == p).unwrap().1;
        e["sha256"] = sha256_hex(d).into();
        e["size"] = (d.len() as u64).into();
    }
    entries[mi].1 = serde_json::to_vec(&m).unwrap();
    let mut tb = vec![];
    {
        let mut b = tar::Builder::new(&mut tb);
        for (p, d) in &entries {
            let mut hd = tar::Header::new_gnu();
            hd.set_size(d.len() as u64);
            hd.set_mode(0o600);
            hd.set_entry_type(tar::EntryType::Regular);
            hd.set_cksum();
            b.append_data(&mut hd, p, d.as_slice()).unwrap();
        }
        b.finish().unwrap();
    }
    let recipient = vault::current_recipient(&h).unwrap(); // public only
    let forged = vault::encrypt_to(&[recipient], &tb).unwrap();
    let forged_path = t.path().join("forged.aegisbackup");
    std::fs::File::create(&forged_path)
        .unwrap()
        .write_all(&forged)
        .unwrap();

    // ---- victim restores
    let h2 = AegisHome::at(t.path().join("restored"));
    let rep = backup::restore(&h2, &forged_path, &id_text, KeyBackend::File).unwrap();
    assert_eq!(rep.revoked_sessions, 1);
    assert_eq!(rep.dropped_schema_objects, 2);
    let reg2 = Registry::open(&h2).unwrap();
    assert!(
        session::authenticate(&reg2, &issued.token).is_err(),
        "a planted trigger kept the session alive"
    );
    let n: i64 = reg2
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn v4_an_identity_passed_as_recipient_is_not_echoed() {
    let t = tempfile::tempdir().unwrap();
    let h = AegisHome::at(t.path().join("a"));
    Vault::init(&h, KeyBackend::File).unwrap();
    let v = Vault::unlock(&h).unwrap();
    let reg = Registry::open(&h).unwrap();
    let id = age::pq::Identity::generate();
    let id_text = age::secrecy::ExposeSecret::expose_secret(&id.to_string()).to_string();
    let e = backup::create(
        &h,
        &reg,
        &v,
        &t.path().join("b"),
        std::slice::from_ref(&id_text),
    )
    .unwrap_err();
    let msg = format!("{e} {e:?}");
    assert!(!msg.contains(&id_text), "identity echoed in error");
    assert!(!msg.contains("AGE-SECRET-KEY"), "{msg}");
}

#[test]
fn v5_concurrent_inits_never_both_succeed() {
    for i in 0..50 {
        let t = tempfile::tempdir().unwrap();
        let h = AegisHome::at(t.path().join("a"));
        let b = std::sync::Arc::new(std::sync::Barrier::new(2));
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let h = h.clone();
                let b = b.clone();
                std::thread::spawn(move || {
                    b.wait();
                    Vault::init(&h, KeyBackend::File).is_ok()
                })
            })
            .collect();
        let oks: Vec<bool> = hs.into_iter().map(|j| j.join().unwrap()).collect();
        assert_ne!(oks, vec![true, true], "iteration {i}: both inits succeeded");
    }
}
