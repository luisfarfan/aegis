//! Explicit, encrypted transfer of chosen secrets between one developer's devices (ADR 0018).
//!
//! Each vault is its own device. It has an id, a name and two public keys: the vault's age
//! recipient (encryption) and an Ed25519 verifying key (authenticity). The Ed25519 seed is a
//! vault blob, so it rotates and is backed up with the vault and never leaves it in clear.
//! Devices learn about each other only through a *card* (public keys only), added by a human
//! after comparing its fingerprint out of band.
//!
//! Nothing flows by default. A human grants patterns per device (`aegis://ns/env/*`: the
//! namespace and environment are always literal, so no grant covers the whole vault). A
//! package carries only granted vault refs. It is signed by the sender, bound to the
//! receiver's device id and to a sequence number, and encrypted to the receiver. The receiver
//! checks all four before applying anything, refuses entries outside its own grants for that
//! sender, and never overwrites a local change silently: conflicts are reported and need an
//! explicit `--prefer`.
//!
//! Revoking a device stops future packages in both directions. It cannot make the device
//! forget what it already received; `revoke` lists those refs so they can be rotated upstream.
//!
//! The crypto is age (encryption) and ed25519-dalek (signatures); nothing here is a primitive.

use crate::admin::{Via, require_human};
use crate::audit::{self, Actor};
use crate::error::{Code, Error, Result};
use crate::manifest::normalize_ref;
use crate::registry::Registry;
use crate::secret::SecretValue;
use crate::secrets::{self, VAULT_PROVIDER};
use crate::vault::{Vault, encrypt_to};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::str::FromStr;
use zeroize::Zeroizing;

pub const PACKAGE_FORMAT: &str = "aegis-device-package/1";
const CARD_PREFIX: &str = "aegis-device-card/1";
const SIG_CONTEXT: &[u8] = b"aegis-device-package/1\n";
const MAX_PACKAGE: u64 = 16 << 20;
const MAX_ENTRIES: usize = 2000;

/// This device's public description, safe to copy anywhere.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceCard {
    pub id: String,
    pub name: String,
    pub recipient: String,
    pub verify_key: String,
    pub fingerprint: String,
    /// One line to paste into `aegis device add` on the other device.
    pub card: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub added_at: String,
    pub revoked_at: Option<String>,
    pub grants: Vec<String>,
    pub sent_seq: i64,
    pub received_seq: i64,
}

fn fingerprint(recipient: &str, verify_key: &str) -> String {
    let h = Sha256::digest(format!("{recipient}\n{verify_key}").as_bytes());
    hex::encode(&h[..10])
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

fn valid_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(
            "device names use lowercase letters, digits, - and _ (at most 64)",
        ))
    }
}

fn signing_key(reg: &Registry, v: &Vault) -> Result<Option<SigningKey>> {
    let Some(vid) = reg.meta_get("device_key_vault_id")? else {
        return Ok(None);
    };
    let seed = v.get(&vid, None)?;
    let bytes: [u8; 32] = seed
        .expose()
        .try_into()
        .map_err(|_| Error::new(Code::Crypto, "the device signing key is corrupt"))?;
    let bytes = Zeroizing::new(bytes);
    Ok(Some(SigningKey::from_bytes(&bytes)))
}

/// This device's card, creating the device identity on first use (`name` names it then).
pub fn card(reg: &Registry, v: &Vault, name: Option<&str>, via: Via) -> Result<DeviceCard> {
    let key = match signing_key(reg, v)? {
        Some(k) => k,
        None => {
            require_human("aegis device card")?;
            let name = name.unwrap_or("this-device");
            valid_name(name)?;
            let mut seed = Zeroizing::new([0u8; 32]);
            rand::rng().fill_bytes(seed.as_mut());
            let vid = uuid::Uuid::new_v4().to_string();
            v.put(&vid, &SecretValue::new(seed.to_vec()))?;
            reg.meta_set("device_key_vault_id", &vid)?;
            reg.meta_set("device_id", &uuid::Uuid::new_v4().to_string())?;
            reg.meta_set("device_name", name)?;
            let k = SigningKey::from_bytes(&seed);
            let c = describe(reg, v, &k)?;
            record(
                reg,
                via,
                "device.identity",
                &c.name,
                json!({"fingerprint": c.fingerprint}),
            );
            return Ok(c);
        }
    };
    describe(reg, v, &key)
}

fn describe(reg: &Registry, v: &Vault, key: &SigningKey) -> Result<DeviceCard> {
    let id = reg
        .meta_get("device_id")?
        .ok_or_else(|| Error::not_found("this vault has no device identity"))?;
    let name = reg.meta_get("device_name")?.unwrap_or_default();
    let recipient = v.recipient().to_string();
    let verify_key = B64.encode(key.verifying_key().to_bytes());
    Ok(DeviceCard {
        fingerprint: fingerprint(&recipient, &verify_key),
        card: format!("{CARD_PREFIX} {id} {name} {verify_key} {recipient}"),
        id,
        name,
        recipient,
        verify_key,
    })
}

/// The fingerprint a card claims, to compare with the other device's screen before adding it.
pub fn fingerprint_of_card(text: &str) -> Result<String> {
    let c = parse_card(text)?;
    Ok(fingerprint(&c.recipient, &c.verify_key))
}

struct ParsedCard {
    id: String,
    recipient: String,
    verify_key: String,
}

fn parse_card(text: &str) -> Result<ParsedCard> {
    let bad = || Error::invalid(format!("not a device card (expected `{CARD_PREFIX} …`)"));
    let mut it = text.split_whitespace();
    if it.next() != Some(CARD_PREFIX) {
        return Err(bad());
    }
    let (id, _name, vk, rcpt) = (
        it.next().ok_or_else(bad)?,
        it.next().ok_or_else(bad)?,
        it.next().ok_or_else(bad)?,
        it.next().ok_or_else(bad)?,
    );
    if it.next().is_some() || uuid::Uuid::parse_str(id).is_err() {
        return Err(bad());
    }
    let vkb: [u8; 32] = B64
        .decode(vk)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(bad)?;
    VerifyingKey::from_bytes(&vkb).map_err(|_| bad())?;
    // never echo the input: a pasted identity must not end up in an error message
    age::pq::Recipient::from_str(rcpt)
        .map_err(|_| Error::invalid("the card's recipient is not an age1pq public recipient"))?;
    Ok(ParsedCard {
        id: id.to_string(),
        recipient: rcpt.to_string(),
        verify_key: vk.to_string(),
    })
}

fn record(reg: &Registry, via: Via, action: &str, target: &str, mut details: serde_json::Value) {
    if let Some(m) = details.as_object_mut() {
        m.insert("via".into(), via.as_str().into());
    }
    let _ = audit::record(reg, &Actor::human(), action, Some(target), "ok", details);
}

/// Register another device from its card. The caller confirms the fingerprint first.
pub fn add(reg: &Registry, name: &str, card_text: &str, via: Via) -> Result<DeviceView> {
    require_human("aegis device add")?;
    valid_name(name)?;
    let c = parse_card(card_text)?;
    if reg.meta_get("device_id")?.as_deref() == Some(c.id.as_str()) {
        return Err(Error::invalid("that is this device's own card"));
    }
    let exists: Option<String> = reg
        .conn
        .query_row(
            "SELECT name FROM devices WHERE id=?1 OR name=?2",
            params![c.id, name],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(n) = exists {
        return Err(Error::conflict(format!(
            "device '{n}' is already registered (revoke it first to replace its keys)"
        )));
    }
    reg.conn.execute(
        "INSERT INTO devices(id, name, recipient, verify_key, added_at) VALUES(?1,?2,?3,?4,?5)",
        params![
            c.id,
            name,
            c.recipient,
            c.verify_key,
            crate::paths::now_rfc3339()
        ],
    )?;
    let d = get(reg, name)?;
    record(
        reg,
        via,
        "device.add",
        name,
        json!({"device_id": d.id, "fingerprint": d.fingerprint}),
    );
    Ok(d)
}

struct Row {
    id: String,
    recipient: String,
    verify_key: String,
    revoked_at: Option<String>,
    sent_seq: i64,
    last_seq: i64,
}

fn row(reg: &Registry, name: &str) -> Result<Row> {
    reg.conn
        .query_row(
            "SELECT id, recipient, verify_key, revoked_at, sent_seq, last_seq FROM devices WHERE name=?1",
            [name],
            |r| {
                Ok(Row {
                    id: r.get(0)?,
                    recipient: r.get(1)?,
                    verify_key: r.get(2)?,
                    revoked_at: r.get(3)?,
                    sent_seq: r.get(4)?,
                    last_seq: r.get(5)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| Error::not_found(format!("no device named '{name}'")))
}

fn grants_of(reg: &Registry, id: &str) -> Result<Vec<String>> {
    let mut st = reg
        .conn
        .prepare("SELECT pattern FROM device_grants WHERE device_id=?1 ORDER BY pattern")?;
    let v = st
        .query_map([id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(v)
}

pub fn get(reg: &Registry, name: &str) -> Result<DeviceView> {
    list(reg)?
        .into_iter()
        .find(|d| d.name == name)
        .ok_or_else(|| Error::not_found(format!("no device named '{name}'")))
}

pub fn list(reg: &Registry) -> Result<Vec<DeviceView>> {
    let mut st = reg.conn.prepare(
        "SELECT id, name, recipient, verify_key, added_at, revoked_at, sent_seq, last_seq FROM devices ORDER BY name",
    )?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(id, name, rc, vk, added_at, revoked_at, sent, recv)| {
            Ok(DeviceView {
                grants: grants_of(reg, &id)?,
                fingerprint: fingerprint(&rc, &vk),
                id,
                name,
                added_at,
                revoked_at,
                sent_seq: sent,
                received_seq: recv,
            })
        })
        .collect()
}

/// A grant pattern: an exact ref, or `aegis://ns/env/prefix*`. Namespace and environment are
/// always literal, so a grant never spans namespaces or environments.
fn check_pattern(p: &str) -> Result<String> {
    let (base, star) = match p.strip_suffix('*') {
        Some(b) => (b, true),
        None => (p, false),
    };
    if base.contains('*') || base.contains('?') || base.contains('[') {
        return Err(Error::invalid(
            "a grant is an exact ref or ends with a single *",
        ));
    }
    let rest = base
        .strip_prefix("aegis://")
        .ok_or_else(|| Error::invalid("a grant starts with aegis://namespace/environment/"))?;
    let parts: Vec<&str> = rest.splitn(3, '/').collect();
    if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(Error::invalid(
            "a grant names a namespace and an environment: aegis://namespace/environment/…",
        ));
    }
    if star {
        Ok(p.to_string())
    } else {
        normalize_ref(p)
    }
}

fn matches(pattern: &str, reference: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => reference.starts_with(prefix),
        None => pattern == reference,
    }
}

pub fn grant(reg: &Registry, name: &str, pattern: &str, via: Via) -> Result<DeviceView> {
    require_human("aegis device grant")?;
    let r = row(reg, name)?;
    if r.revoked_at.is_some() {
        return Err(Error::denied(format!("device '{name}' is revoked")));
    }
    let p = check_pattern(pattern)?;
    reg.conn.execute(
        "INSERT OR IGNORE INTO device_grants(device_id, pattern) VALUES(?1,?2)",
        params![r.id, p],
    )?;
    record(reg, via, "device.grant", name, json!({"pattern": p}));
    get(reg, name)
}

pub fn ungrant(reg: &Registry, name: &str, pattern: &str, via: Via) -> Result<DeviceView> {
    let r = row(reg, name)?;
    let n = reg.conn.execute(
        "DELETE FROM device_grants WHERE device_id=?1 AND pattern=?2",
        params![r.id, pattern],
    )?;
    if n == 0 {
        return Err(Error::not_found(format!(
            "device '{name}' has no grant {pattern}"
        )));
    }
    record(
        reg,
        via,
        "device.ungrant",
        name,
        json!({"pattern": pattern}),
    );
    get(reg, name)
}

#[derive(Debug, Serialize)]
pub struct Revoked {
    pub device: String,
    /// Refs whose values this device received from here: revoking does not make it forget
    /// them. Rotate them upstream if the device is lost or no longer trusted.
    pub known_refs: Vec<String>,
}

pub fn revoke(reg: &Registry, name: &str, via: Via) -> Result<Revoked> {
    let r = row(reg, name)?;
    if r.revoked_at.is_none() {
        reg.conn.execute(
            "UPDATE devices SET revoked_at=?1 WHERE id=?2",
            params![crate::paths::now_rfc3339(), r.id],
        )?;
    }
    let mut st = reg.conn.prepare(
        "SELECT DISTINCT ref FROM device_transfers WHERE device_id=?1 AND direction='out' ORDER BY ref",
    )?;
    let known_refs = st
        .query_map([&r.id], |x| x.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    record(
        reg,
        via,
        "device.revoke",
        name,
        json!({"known_refs": known_refs.len()}),
    );
    Ok(Revoked {
        device: name.to_string(),
        known_refs,
    })
}

#[derive(Serialize, Deserialize)]
struct Party {
    id: String,
    name: String,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    #[serde(rename = "ref")]
    reference: String,
    name: String,
    /// The sender's vault version of this value.
    version: u32,
    value: String,
}

#[derive(Serialize, Deserialize)]
struct Body {
    from: Party,
    to: Party,
    seq: i64,
    created_at: String,
    entries: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    body: String,
    signature: String,
}

#[derive(Debug, Serialize)]
pub struct Exported {
    pub device: String,
    pub path: String,
    pub seq: i64,
    pub refs: Vec<String>,
}

/// Write a package for `name` with the vault refs it was granted (narrowed by `only`).
pub fn export(
    reg: &Registry,
    v: &Vault,
    name: &str,
    only: Option<&str>,
    out: &Path,
    via: Via,
) -> Result<Exported> {
    require_human("aegis device export")?;
    let key = signing_key(reg, v)?.ok_or_else(|| {
        Error::not_found("this vault has no device identity yet: run `aegis device card --name …`")
    })?;
    let me = describe(reg, v, &key)?;
    let r = row(reg, name)?;
    if r.revoked_at.is_some() {
        return Err(Error::denied(format!(
            "device '{name}' is revoked: nothing is sent to it"
        )));
    }
    let grants = grants_of(reg, &r.id)?;
    if grants.is_empty() {
        return Err(Error::denied(format!(
            "nothing is granted to '{name}': `aegis device grant {name} aegis://namespace/environment/*`"
        )));
    }
    let only = only.map(check_pattern).transpose()?;
    let candidates = secrets::list(
        reg,
        &secrets::SecretFilter {
            provider: Some(VAULT_PROVIDER.into()),
            limit: Some(100_000),
            ..Default::default()
        },
    )?;
    let mut entries = vec![];
    for s in candidates {
        let granted = grants.iter().any(|g| matches(g, &s.reference));
        let wanted = only.as_deref().is_none_or(|o| matches(o, &s.reference));
        if !granted || !wanted || s.current_version.is_none() {
            continue;
        }
        let value = secrets::read_vault_value(reg, v, &s.reference)?;
        entries.push(Entry {
            reference: s.reference.clone(),
            name: s.name.clone(),
            version: s.current_version.unwrap_or(0) as u32,
            value: B64.encode(value.expose()),
        });
    }
    if entries.is_empty() {
        return Err(Error::not_found(format!(
            "no stored value matches the grants of '{name}'"
        )));
    }
    if entries.len() > MAX_ENTRIES {
        return Err(Error::invalid(format!(
            "a package holds at most {MAX_ENTRIES} values; narrow it with --only"
        )));
    }
    let seq = r.sent_seq + 1;
    let body = Body {
        from: Party {
            id: me.id.clone(),
            name: me.name.clone(),
        },
        to: Party {
            id: r.id.clone(),
            name: name.to_string(),
        },
        seq,
        created_at: crate::paths::now_rfc3339(),
        entries,
    };
    let body_bytes =
        Zeroizing::new(serde_json::to_vec(&body).map_err(|e| Error::invalid(e.to_string()))?);
    let mut signed = Zeroizing::new(SIG_CONTEXT.to_vec());
    signed.extend_from_slice(&body_bytes);
    let sig: Signature = key.sign(&signed);
    let env = Zeroizing::new(
        serde_json::to_vec(&Envelope {
            format: PACKAGE_FORMAT.into(),
            body: B64.encode(&*body_bytes),
            signature: B64.encode(sig.to_bytes()),
        })
        .map_err(|e| Error::invalid(e.to_string()))?,
    );
    let rcpt = age::pq::Recipient::from_str(&r.recipient)
        .map_err(|_| Error::invalid("the device's recipient is invalid"))?;
    let ct = encrypt_to(&[rcpt], &env)?;
    crate::paths::write_atomic(out, &ct)?;
    let now = crate::paths::now_rfc3339();
    let tx = reg.conn.unchecked_transaction()?;
    tx.execute(
        "UPDATE devices SET sent_seq=?1 WHERE id=?2",
        params![seq, r.id],
    )?;
    for e in &body.entries {
        tx.execute(
            "INSERT INTO device_transfers(device_id, direction, ref, origin_version, local_version, seq, at) VALUES(?1,'out',?2,?3,?3,?4,?5)",
            params![r.id, e.reference, e.version, seq, now],
        )?;
    }
    tx.commit()?;
    let refs: Vec<String> = body.entries.iter().map(|e| e.reference.clone()).collect();
    record(
        reg,
        via,
        "device.export",
        name,
        json!({"seq": seq, "count": refs.len(), "refs": refs}),
    );
    Ok(Exported {
        device: name.to_string(),
        path: out.display().to_string(),
        seq,
        refs,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prefer {
    /// Apply nothing if any entry conflicts.
    Neither,
    /// On conflict keep this device's value (skip the entry).
    Local,
    /// On conflict store the incoming value as a new version (the old one stays in history).
    Incoming,
}

impl Prefer {
    pub fn parse(s: Option<&str>) -> Result<Self> {
        match s {
            None => Ok(Prefer::Neither),
            Some("local") => Ok(Prefer::Local),
            Some("incoming") => Ok(Prefer::Incoming),
            Some(_) => Err(Error::invalid("--prefer takes local or incoming")),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Planned {
    #[serde(rename = "ref")]
    pub reference: String,
    /// new | update | unchanged | stale | conflict
    pub action: String,
    pub origin_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Imported {
    pub from: String,
    pub seq: i64,
    pub dry_run: bool,
    pub applied: bool,
    pub entries: Vec<Planned>,
}

/// Verify and apply a package made for this device.
pub fn import(
    reg: &Registry,
    v: &Vault,
    file: &Path,
    prefer: Prefer,
    dry_run: bool,
    via: Via,
) -> Result<Imported> {
    require_human("aegis device import")?;
    let my_id = reg.meta_get("device_id")?.ok_or_else(|| {
        Error::not_found("this vault has no device identity yet: run `aegis device card --name …`")
    })?;
    let meta = std::fs::metadata(file).map_err(|e| crate::error::io_ctx(e, "cannot read", file))?;
    if meta.len() > MAX_PACKAGE {
        return Err(Error::invalid("package too large"));
    }
    let ct = std::fs::read(file).map_err(|e| crate::error::io_ctx(e, "cannot read", file))?;
    let rejected = |why: &str| Error::denied(format!("package rejected: {why}"));
    let env = v.decrypt_blob(&ct).map_err(|_| {
        rejected("this device cannot decrypt it (made for another device, or corrupt)")
    })?;
    let env: Envelope =
        serde_json::from_slice(&env).map_err(|_| rejected("not a device package"))?;
    if env.format != PACKAGE_FORMAT {
        return Err(rejected("unsupported package format"));
    }
    let body_bytes = Zeroizing::new(
        B64.decode(&env.body)
            .map_err(|_| rejected("malformed body"))?,
    );
    let body: Body = serde_json::from_slice(&body_bytes).map_err(|_| rejected("malformed body"))?;
    // The sender must be a registered device whose key verifies the signature.
    let (name, sender): (String, Row) = {
        let n: Option<String> = reg
            .conn
            .query_row(
                "SELECT name FROM devices WHERE id=?1",
                [&body.from.id],
                |r| r.get(0),
            )
            .optional()?;
        let n = n.ok_or_else(|| rejected("it comes from a device this vault does not know"))?;
        let r = row(reg, &n)?;
        (n, r)
    };
    let vk: [u8; 32] = B64
        .decode(&sender.verify_key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| rejected("the sender's stored key is invalid"))?;
    let vk = VerifyingKey::from_bytes(&vk)
        .map_err(|_| rejected("the sender's stored key is invalid"))?;
    let sig: [u8; 64] = B64
        .decode(&env.signature)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| rejected("malformed signature"))?;
    let mut signed = Zeroizing::new(SIG_CONTEXT.to_vec());
    signed.extend_from_slice(&body_bytes);
    vk.verify_strict(&signed, &Signature::from_bytes(&sig))
        .map_err(|_| {
            rejected(&format!(
                "the signature does not verify with the key of '{name}'"
            ))
        })?;
    if body.to.id != my_id {
        return Err(rejected("it was made for another device"));
    }
    if sender.revoked_at.is_some() {
        return Err(rejected(&format!("device '{name}' is revoked")));
    }
    if body.seq <= sender.last_seq {
        return Err(rejected(&format!(
            "package #{} from '{name}' is not newer than #{} already applied (replayed or out of order)",
            body.seq, sender.last_seq
        )));
    }
    if body.entries.len() > MAX_ENTRIES {
        return Err(rejected("too many entries"));
    }
    let grants = grants_of(reg, &sender.id)?;
    let outside: Vec<&str> = body
        .entries
        .iter()
        .filter(|e| !grants.iter().any(|g| matches(g, &e.reference)))
        .map(|e| e.reference.as_str())
        .collect();
    if !outside.is_empty() {
        return Err(rejected(&format!(
            "it carries refs this vault does not accept from '{name}': {} (grant them first)",
            outside.join(", ")
        )));
    }

    // Plan every entry before writing anything.
    let mut plan: Vec<(Planned, Option<SecretValue>, String)> = vec![];
    for e in &body.entries {
        let uri =
            normalize_ref(&e.reference).map_err(|_| rejected("an entry has an invalid ref"))?;
        let value = SecretValue::new(
            B64.decode(&e.value)
                .map_err(|_| rejected("an entry has a malformed value"))?,
        );
        let mk = |action: &str, reason: Option<&str>| Planned {
            reference: uri.clone(),
            action: action.into(),
            origin_version: e.version,
            reason: reason.map(str::to_string),
        };
        let local = if secrets::exists(reg, &uri)? {
            Some(secrets::get(reg, &uri)?)
        } else {
            None
        };
        let last_in: Option<(i64, i64)> = reg
            .conn
            .query_row(
                "SELECT origin_version, local_version FROM device_transfers WHERE device_id=?1 AND direction='in' AND ref=?2 ORDER BY id DESC LIMIT 1",
                params![sender.id, uri],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let p = match local {
            None => mk("new", None),
            Some(s) if s.provider != VAULT_PROVIDER => mk(
                "conflict",
                Some(&format!("linked to provider '{}' here", s.provider)),
            ),
            Some(s) => {
                let current = secrets::read_vault_value(reg, v, &uri).ok();
                let same = current
                    .as_ref()
                    .is_some_and(|c| c.expose() == value.expose());
                let local_v = s.current_version.unwrap_or(0);
                match last_in {
                    _ if same => mk("unchanged", None),
                    Some((origin, _)) if i64::from(e.version) <= origin => mk(
                        "stale",
                        Some("this device already has the same or a newer version from the sender"),
                    ),
                    Some((_, lv)) if lv == local_v => mk("update", None),
                    Some(_) => mk("conflict", Some("changed on both devices")),
                    None => mk(
                        "conflict",
                        Some("exists here with a different value and never came from this device"),
                    ),
                }
            }
        };
        let action = p.action.clone();
        plan.push((
            p,
            matches!(action.as_str(), "new" | "update" | "conflict").then_some(value),
            e.name.clone(),
        ));
    }
    let conflicts = plan
        .iter()
        .filter(|(p, _, _)| p.action == "conflict")
        .count();
    let entries_out = |plan: Vec<(Planned, Option<SecretValue>, String)>| -> Vec<Planned> {
        plan.into_iter().map(|(p, _, _)| p).collect()
    };
    if dry_run {
        return Ok(Imported {
            from: name,
            seq: body.seq,
            dry_run: true,
            applied: false,
            entries: entries_out(plan),
        });
    }
    if conflicts > 0 && prefer == Prefer::Neither {
        let list: Vec<String> = plan
            .iter()
            .filter(|(p, _, _)| p.action == "conflict")
            .map(|(p, _, _)| p.reference.clone())
            .collect();
        return Err(Error::conflict(format!(
            "nothing applied: {conflicts} conflicting {} ({}); choose --prefer local or --prefer incoming",
            if conflicts == 1 { "entry" } else { "entries" },
            list.join(", ")
        )));
    }
    let now = crate::paths::now_rfc3339();
    let source = format!("device:{name}");
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for (p, value, entry_name) in plan.iter_mut() {
        let write = match p.action.as_str() {
            "new" | "update" => true,
            "conflict" if prefer == Prefer::Incoming => {
                p.action = "update".into();
                p.reason = Some("conflict resolved with --prefer incoming; the previous value is kept as an older version".into());
                true
            }
            "conflict" => {
                p.action = "kept-local".into();
                false
            }
            _ => false,
        };
        let local_version = if write {
            let val = value.take().expect("planned value");
            let (_, ver) =
                secrets::put_value(reg, v, &p.reference, &val, &source, Some(entry_name))?;
            i64::from(ver)
        } else {
            secrets::get(reg, &p.reference)
                .ok()
                .and_then(|s| s.current_version)
                .unwrap_or(0)
        };
        if p.action != "kept-local" {
            reg.conn.execute(
                "INSERT INTO device_transfers(device_id, direction, ref, origin_version, local_version, seq, at) VALUES(?1,'in',?2,?3,?4,?5,?6)",
                params![sender.id, p.reference, p.origin_version, local_version, body.seq, now],
            )?;
        }
        *counts.entry(p.action.clone()).or_default() += 1;
    }
    reg.conn.execute(
        "UPDATE devices SET last_seq=?1 WHERE id=?2",
        params![body.seq, sender.id],
    )?;
    reg.rebuild_search_index()?;
    record(
        reg,
        via,
        "device.import",
        &name,
        json!({"seq": body.seq, "counts": counts}),
    );
    Ok(Imported {
        from: name,
        seq: body.seq,
        dry_run: false,
        applied: true,
        entries: entries_out(plan),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_patterns_never_span_namespaces_or_environments() {
        assert!(check_pattern("aegis://app/development/*").is_ok());
        assert!(check_pattern("aegis://app/development/stripe/*").is_ok());
        assert!(check_pattern("aegis://app/development/stripe/key").is_ok());
        for bad in [
            "aegis://*",
            "aegis://app/*",
            "aegis://app//x",
            "aegis://*/development/*",
            "aegis://app/*/x",
            "aegis://app/development/*/x",
            "https://app/development/x",
        ] {
            assert!(check_pattern(bad).is_err(), "{bad}");
        }
        assert!(matches(
            "aegis://app/development/*",
            "aegis://app/development/a/b"
        ));
        assert!(!matches(
            "aegis://app/development/*",
            "aegis://app/production/a"
        ));
        assert!(!matches(
            "aegis://app/development/a",
            "aegis://app/development/ab"
        ));
    }

    #[test]
    fn cards_are_validated_and_never_echoed() {
        let e = parse_card("AGE-SECRET-KEY-1QQQ").err().unwrap();
        assert!(!e.message.contains("AGE-SECRET-KEY"));
        assert!(parse_card("aegis-device-card/1 not-a-uuid n a b").is_err());
    }
}
