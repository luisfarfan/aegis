//! Owner presence (ADR 0019).
//!
//! In separate-user mode the owner and their agents usually share one OS user, so the UID of
//! a caller on the owner socket says nothing about who is behind it. The authenticator is a
//! key that needs a human for every signature: on macOS a Secure Enclave P-256 key created
//! with `userPresence` (Touch ID or the login password). The custodian keeps only the public
//! key, issues single-use challenges and verifies the signatures.
//!
//! * A **session** challenge, once signed, gives a short owner session (10 minutes, not
//!   renewable without a new signature) for reads and non-widening writes.
//! * A **step-up** challenge is bound to one request (SHA-256 of its canonical JSON). The
//!   signature authorizes that request once.
//!
//! The signed message is `AEGIS-OWNER-V2\n<purpose>\n<nonce>\n<binding>\n<summary>`. The
//! summary is the custodian's one-line description of what the signature authorizes; the
//! presence helper builds its Touch ID prompt from that line and nothing else, so a caller
//! cannot show one action and have another signed. The signature is
//! ECDSA P-256 with SHA-256, ASN.1 DER, as CryptoKit's `derRepresentation` produces it.

use crate::error::{Code, Error, Result};
use crate::fingerprint::sha256_hex;
use crate::registry::Registry;
use base64::Engine;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const SESSION_TTL_SECS: i64 = 600;
pub const CHALLENGE_TTL_SECS: i64 = 120;
/// Challenges issued per minute, all purposes together.
pub const CHALLENGES_PER_MINUTE: i64 = 12;
const TOKEN_PREFIX: &str = "aegis_ot_";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    /// Secure Enclave key that needs Touch ID or the login password for each signature.
    SecureEnclave,
    /// A software P-256 key. No presence guarantee: for tests and for hosts without a
    /// Secure Enclave, enrolled only with an explicit flag, and reported as such.
    Software,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecureEnclave => "secure_enclave",
            Self::Software => "software",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "secure_enclave" => Some(Self::SecureEnclave),
            "software" => Some(Self::Software),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnerKey {
    pub id: String,
    pub kind: String,
    pub label: Option<String>,
    pub enrolled_at: String,
    pub revoked_at: Option<String>,
}

/// Parse an uncompressed SEC1 P-256 public key (65 bytes, base64) or an SPKI DER one.
fn parse_public_key(b64: &str) -> Result<Vec<u8>> {
    let raw = B64
        .decode(b64.trim())
        .map_err(|_| Error::invalid("the public key is not valid base64"))?;
    let point = match raw.len() {
        65 if raw[0] == 4 => raw,
        // SubjectPublicKeyInfo for id-ecPublicKey/prime256v1 ends with the 65-byte point.
        91 if raw[raw.len() - 65] == 4 => raw[raw.len() - 65..].to_vec(),
        _ => {
            return Err(Error::invalid(
                "expected a P-256 public key (65-byte uncompressed point or SPKI DER)",
            ));
        }
    };
    Ok(point)
}

/// Register a public key. Only the custodian can write the registry, so enrollment is a
/// custodian operation (`aegis admin owner register`).
pub fn enroll(
    reg: &Registry,
    public_key_b64: &str,
    kind: KeyKind,
    label: Option<&str>,
) -> Result<OwnerKey> {
    let point = parse_public_key(public_key_b64)?;
    let id = format!("ok_{}", &sha256_hex(&point)[..16]);
    let now = crate::paths::now_rfc3339();
    let exists: bool = reg
        .conn
        .query_row("SELECT 1 FROM owner_keys WHERE id=?1", [&id], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    if exists {
        return Err(Error::conflict(format!(
            "owner key {id} is already enrolled"
        )));
    }
    reg.conn.execute(
        "INSERT INTO owner_keys(id, kind, public_key, label, enrolled_at) VALUES(?1,?2,?3,?4,?5)",
        params![id, kind.as_str(), B64.encode(&point), label, now],
    )?;
    keys(reg)?
        .into_iter()
        .find(|k| k.id == id)
        .ok_or_else(|| Error::internal("enrolled key not found"))
}

pub fn keys(reg: &Registry) -> Result<Vec<OwnerKey>> {
    let mut st = reg.conn.prepare(
        "SELECT id, kind, label, enrolled_at, revoked_at FROM owner_keys ORDER BY enrolled_at",
    )?;
    let v = st
        .query_map([], |r| {
            Ok(OwnerKey {
                id: r.get(0)?,
                kind: r.get(1)?,
                label: r.get(2)?,
                enrolled_at: r.get(3)?,
                revoked_at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

/// Revoke a key and every owner session it opened.
pub fn revoke_key(reg: &Registry, id: &str) -> Result<()> {
    let now = crate::paths::now_rfc3339();
    let n = reg.conn.execute(
        "UPDATE owner_keys SET revoked_at=?1 WHERE id=?2 AND revoked_at IS NULL",
        params![now, id],
    )?;
    if n == 0 {
        return Err(Error::not_found(format!("no active owner key {id}")));
    }
    reg.conn.execute(
        "UPDATE owner_sessions SET revoked_at=?1 WHERE key_id=?2 AND revoked_at IS NULL",
        params![now, id],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Session,
    StepUp,
}

impl Purpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::StepUp => "step_up",
        }
    }
}

/// A challenge for the owner's presence key. `message` is what the key signs; `summary` is
/// the custodian's own description of what the signature authorizes, for the client to
/// show in the presence prompt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub nonce: String,
    pub purpose: Purpose,
    pub message: String,
    pub summary: String,
    pub expires_at: String,
}

fn message(purpose: Purpose, nonce: &str, binding: &str, summary: &str) -> String {
    format!(
        "AEGIS-OWNER-V2\n{}\n{nonce}\n{binding}\n{summary}",
        purpose.as_str()
    )
}

/// One printable line of at most 200 characters: what the Touch ID prompt shows.
fn one_line(summary: &str) -> String {
    let s: String = summary
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect();
    s.trim().to_string()
}

/// Binding of a step-up challenge: SHA-256 of the request's canonical JSON. serde_json
/// serializes struct fields in declaration order, so equal requests bind equally.
pub fn binding_of<T: Serialize>(req: &T) -> Result<String> {
    let v = serde_json::to_vec(req).map_err(|_| Error::internal("cannot serialize request"))?;
    Ok(sha256_hex(&v))
}

pub fn issue_challenge(
    reg: &Registry,
    purpose: Purpose,
    binding: &str,
    summary: &str,
) -> Result<Challenge> {
    let now = crate::paths::now();
    let recent: i64 = reg.conn.query_row(
        "SELECT count(*) FROM owner_challenges WHERE created_at >= ?1",
        [crate::paths::fmt_ts(now - time::Duration::seconds(60))],
        |r| r.get(0),
    )?;
    if recent >= CHALLENGES_PER_MINUTE {
        return Err(Error::new(
            Code::Denied,
            "too many presence challenges; wait a minute",
        ));
    }
    // Expired challenges are useless; keep the table small.
    reg.conn.execute(
        "DELETE FROM owner_challenges WHERE expires_at < ?1",
        [crate::paths::fmt_ts(now - time::Duration::seconds(3600))],
    )?;
    let mut b = [0u8; 32];
    {
        use rand::RngCore;
        rand::rng().fill_bytes(&mut b);
    }
    let nonce = hex::encode(b);
    let summary = one_line(summary);
    let expires = now + time::Duration::seconds(CHALLENGE_TTL_SECS);
    reg.conn.execute(
        "INSERT INTO owner_challenges(nonce, purpose, binding, summary, created_at, expires_at) VALUES(?1,?2,?3,?4,?5,?6)",
        params![nonce, purpose.as_str(), binding, summary, crate::paths::fmt_ts(now), crate::paths::fmt_ts(expires)],
    )?;
    Ok(Challenge {
        message: message(purpose, &nonce, binding, &summary),
        nonce,
        purpose,
        summary,
        expires_at: crate::paths::fmt_ts(expires),
    })
}

/// Verify a signature over a challenge and consume it. Returns the key id that signed.
/// Fails closed: unknown, used, expired or mis-bound challenges and bad signatures are all
/// `denied`, and the challenge is consumed by the first attempt either way.
pub fn verify(
    reg: &Registry,
    nonce: &str,
    purpose: Purpose,
    binding: &str,
    signature_b64: &str,
) -> Result<String> {
    let denied = || Error::denied("presence check failed");
    let row: Option<(String, String, String, Option<String>, String)> = reg
        .conn
        .query_row(
            "SELECT purpose, binding, expires_at, used_at, summary FROM owner_challenges WHERE nonce=?1",
            [nonce],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((p, b, exp, used, summary)) = row else {
        return Err(denied());
    };
    // Consume before checking anything else: one attempt per challenge.
    let n = reg.conn.execute(
        "UPDATE owner_challenges SET used_at=?1 WHERE nonce=?2 AND used_at IS NULL",
        params![crate::paths::now_rfc3339(), nonce],
    )?;
    if n == 0 || used.is_some() || p != purpose.as_str() || b != binding {
        return Err(denied());
    }
    if crate::paths::parse_ts(&exp).is_none_or(|t| t < crate::paths::now()) {
        return Err(Error::denied("the presence challenge expired; try again"));
    }
    let sig = B64.decode(signature_b64.trim()).map_err(|_| denied())?;
    let msg = message(purpose, nonce, binding, &summary);
    let mut st = reg
        .conn
        .prepare("SELECT id, public_key FROM owner_keys WHERE revoked_at IS NULL")?;
    let keys: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, pk) in keys {
        if signature_valid(&pk, &msg, &sig) {
            return Ok(id);
        }
    }
    Err(denied())
}

/// ECDSA P-256 / SHA-256 / DER over `message` with a base64 uncompressed public point.
fn signature_valid(point_b64: &str, message: &str, der: &[u8]) -> bool {
    let Ok(point) = B64.decode(point_b64) else {
        return false;
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, point)
        .verify(message.as_bytes(), der)
        .is_ok()
}

pub struct OwnerSession {
    pub id: String,
    pub key_id: String,
    pub expires_at: String,
    /// Shown once to the client. Never stored.
    pub token: Zeroizing<String>,
}

pub fn open_session(reg: &Registry, key_id: &str) -> Result<OwnerSession> {
    let mut b = [0u8; 32];
    {
        use rand::RngCore;
        rand::rng().fill_bytes(&mut b);
    }
    let token = Zeroizing::new(format!(
        "{TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    ));
    b.iter_mut().for_each(|x| *x = 0);
    let id = format!("os_{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    let now = crate::paths::now();
    let exp = crate::paths::fmt_ts(now + time::Duration::seconds(SESSION_TTL_SECS));
    reg.conn.execute(
        "INSERT INTO owner_sessions(id, token_hash, key_id, created_at, expires_at) VALUES(?1,?2,?3,?4,?5)",
        params![id, sha256_hex(token.as_bytes()), key_id, crate::paths::fmt_ts(now), exp],
    )?;
    Ok(OwnerSession {
        id,
        key_id: key_id.to_string(),
        expires_at: exp,
        token,
    })
}

/// The owner session a token belongs to, if it is live and its key is not revoked.
pub fn authenticate(reg: &Registry, token: &str) -> Result<(String, String)> {
    if !token.starts_with(TOKEN_PREFIX) {
        return Err(Error::denied("not an owner session"));
    }
    let row: Option<(String, String, String, Option<String>, Option<String>)> = reg
        .conn
        .query_row(
            "SELECT s.id, s.key_id, s.expires_at, s.revoked_at, k.revoked_at FROM owner_sessions s
             JOIN owner_keys k ON k.id=s.key_id WHERE s.token_hash=?1",
            [sha256_hex(token.as_bytes())],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    match row {
        Some((id, key, exp, None, None))
            if crate::paths::parse_ts(&exp).is_some_and(|t| t > crate::paths::now()) =>
        {
            Ok((id, key))
        }
        Some(_) => Err(Error::denied(
            "the owner session expired; confirm your presence again",
        )),
        None => Err(Error::denied("not an owner session")),
    }
}

pub fn end_session(reg: &Registry, token: &str) -> Result<()> {
    reg.conn.execute(
        "UPDATE owner_sessions SET revoked_at=?1 WHERE token_hash=?2 AND revoked_at IS NULL",
        params![crate::paths::now_rfc3339(), sha256_hex(token.as_bytes())],
    )?;
    Ok(())
}

#[cfg(any(test, feature = "testkit"))]
pub mod testkey {
    //! A software P-256 key that signs like the presence helper (tests only).
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    pub struct TestKey(EcdsaKeyPair);
    impl Default for TestKey {
        fn default() -> Self {
            Self::new()
        }
    }
    impl TestKey {
        pub fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            Self(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap(),
            )
        }
        pub fn public_b64(&self) -> String {
            B64.encode(self.0.public_key().as_ref())
        }
        pub fn sign(&self, message: &str) -> String {
            B64.encode(
                self.0
                    .sign(&SystemRandom::new(), message.as_bytes())
                    .unwrap()
                    .as_ref(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkey::TestKey;
    use super::*;

    /// A signature made by CryptoKit (`P256.Signing`, `derRepresentation`) with the public
    /// key as `x963Representation`: the formats the macOS presence helper produces.
    #[test]
    fn verifies_cryptokit_signatures() {
        let public = "BBxMyBY0MKf97sNow74R+LwCZRNkFS9+i14b3Nco3PiaA129cEDsX0ap1WITwq1mUL9+oO8g8Mv9ORn7xhtEBQ8=";
        let sig = B64.decode("MEYCIQD+1g5X72BG0WlGqtPS2ucTsyL52LuhMtDaxZK7b55OwAIhAN9907rkzNMMieB01Lhbw06oQ01Xa0PPY7yuVzVLznT+").unwrap();
        let msg = "AEGIS-OWNER-V1\nsession\nabc\nsession";
        assert!(signature_valid(public, msg, &sig));
        assert!(!signature_valid(
            public,
            "AEGIS-OWNER-V1\nsession\nabd\nsession",
            &sig
        ));
        assert_eq!(parse_public_key(public).unwrap().len(), 65);
    }

    #[test]
    fn session_challenge_round_trip() {
        let reg = Registry::in_memory().unwrap();
        let k = TestKey::new();
        let enrolled = enroll(&reg, &k.public_b64(), KeyKind::Software, Some("test")).unwrap();
        assert!(
            enroll(&reg, &k.public_b64(), KeyKind::Software, None).is_err(),
            "no double enrollment"
        );
        let c = issue_challenge(&reg, Purpose::Session, "session", "Open AEGIS").unwrap();
        let id = verify(
            &reg,
            &c.nonce,
            Purpose::Session,
            "session",
            &k.sign(&c.message),
        )
        .unwrap();
        assert_eq!(id, enrolled.id);
        // Single use.
        assert!(
            verify(
                &reg,
                &c.nonce,
                Purpose::Session,
                "session",
                &k.sign(&c.message)
            )
            .is_err()
        );
        let s = open_session(&reg, &id).unwrap();
        assert_eq!(authenticate(&reg, &s.token).unwrap().1, id);
        end_session(&reg, &s.token).unwrap();
        assert!(authenticate(&reg, &s.token).is_err());
    }

    /// The prompt line is signed: a signature over the same challenge with another summary
    /// (what a caller would show to get something else approved) is refused.
    #[test]
    fn summary_is_part_of_the_signed_message() {
        let reg = Registry::in_memory().unwrap();
        let k = TestKey::new();
        enroll(&reg, &k.public_b64(), KeyKind::Software, None).unwrap();
        let c = issue_challenge(
            &reg,
            Purpose::StepUp,
            "b1",
            "Show the value of aegis://app/production/db\nsecond line",
        )
        .unwrap();
        assert_eq!(c.message.lines().count(), 5);
        assert_eq!(
            c.message.lines().nth(4),
            Some("Show the value of aegis://app/production/db second line")
        );
        let forged = c.message.replace("Show the value of", "Open");
        assert!(verify(&reg, &c.nonce, Purpose::StepUp, "b1", &k.sign(&forged)).is_err());
    }

    #[test]
    fn refuses_wrong_key_wrong_binding_and_reuse_after_failure() {
        let reg = Registry::in_memory().unwrap();
        let owner = TestKey::new();
        let other = TestKey::new();
        enroll(&reg, &owner.public_b64(), KeyKind::Software, None).unwrap();
        let c = issue_challenge(&reg, Purpose::StepUp, "aa", "Reveal x").unwrap();
        // A key that is not enrolled.
        assert!(
            verify(
                &reg,
                &c.nonce,
                Purpose::StepUp,
                "aa",
                &other.sign(&c.message)
            )
            .is_err()
        );
        // The failed attempt consumed the challenge.
        assert!(
            verify(
                &reg,
                &c.nonce,
                Purpose::StepUp,
                "aa",
                &owner.sign(&c.message)
            )
            .is_err()
        );
        // A step-up signature does not authorize another request.
        let c = issue_challenge(&reg, Purpose::StepUp, "aa", "Reveal x").unwrap();
        assert!(
            verify(
                &reg,
                &c.nonce,
                Purpose::StepUp,
                "bb",
                &owner.sign(&c.message)
            )
            .is_err()
        );
        // Nor can it open a session.
        let c = issue_challenge(&reg, Purpose::StepUp, "aa", "Reveal x").unwrap();
        assert!(
            verify(
                &reg,
                &c.nonce,
                Purpose::Session,
                "aa",
                &owner.sign(&c.message)
            )
            .is_err()
        );
        // A signature over a different message fails.
        let c = issue_challenge(&reg, Purpose::Session, "session", "Open").unwrap();
        assert!(
            verify(
                &reg,
                &c.nonce,
                Purpose::Session,
                "session",
                &owner.sign("other")
            )
            .is_err()
        );
    }

    #[test]
    fn revoking_a_key_ends_its_sessions_and_challenges_are_rate_limited() {
        let reg = Registry::in_memory().unwrap();
        let k = TestKey::new();
        let key = enroll(&reg, &k.public_b64(), KeyKind::Software, None).unwrap();
        let c = issue_challenge(&reg, Purpose::Session, "session", "Open").unwrap();
        let id = verify(
            &reg,
            &c.nonce,
            Purpose::Session,
            "session",
            &k.sign(&c.message),
        )
        .unwrap();
        let s = open_session(&reg, &id).unwrap();
        revoke_key(&reg, &key.id).unwrap();
        assert!(authenticate(&reg, &s.token).is_err());
        let c = issue_challenge(&reg, Purpose::Session, "session", "Open").unwrap();
        assert!(
            verify(
                &reg,
                &c.nonce,
                Purpose::Session,
                "session",
                &k.sign(&c.message)
            )
            .is_err()
        );
        for _ in 0..CHALLENGES_PER_MINUTE {
            let _ = issue_challenge(&reg, Purpose::Session, "session", "Open");
        }
        assert!(issue_challenge(&reg, Purpose::Session, "session", "Open").is_err());
    }

    #[test]
    fn expired_sessions_and_challenges_are_refused() {
        let reg = Registry::in_memory().unwrap();
        let k = TestKey::new();
        enroll(&reg, &k.public_b64(), KeyKind::Software, None).unwrap();
        let c = issue_challenge(&reg, Purpose::Session, "session", "Open").unwrap();
        reg.conn
            .execute(
                "UPDATE owner_challenges SET expires_at='2000-01-01T00:00:00Z'",
                [],
            )
            .unwrap();
        assert!(
            verify(
                &reg,
                &c.nonce,
                Purpose::Session,
                "session",
                &k.sign(&c.message)
            )
            .is_err()
        );
        let c = issue_challenge(&reg, Purpose::Session, "session", "Open").unwrap();
        let id = verify(
            &reg,
            &c.nonce,
            Purpose::Session,
            "session",
            &k.sign(&c.message),
        )
        .unwrap();
        let s = open_session(&reg, &id).unwrap();
        reg.conn
            .execute(
                "UPDATE owner_sessions SET expires_at='2000-01-01T00:00:00Z'",
                [],
            )
            .unwrap();
        assert!(authenticate(&reg, &s.token).is_err());
        assert!(
            authenticate(&reg, "aegis_st_whatever").is_err(),
            "agent tokens are not owner tokens"
        );
    }
}
