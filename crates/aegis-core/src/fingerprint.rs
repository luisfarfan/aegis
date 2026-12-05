//! Keyed fingerprints (HMAC-SHA256) for duplicate detection without storing values or
//! plain hashes of values (THREAT_MODEL T35).

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct Fingerprinter {
    key: Zeroizing<[u8; 32]>,
    domain: &'static [u8],
}

impl std::fmt::Debug for Fingerprinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fingerprinter([REDACTED])")
    }
}

impl Fingerprinter {
    /// Fingerprints for secret values (key lives encrypted in the vault).
    pub fn for_values(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
            domain: b"aegis.fp.v1\0",
        }
    }
    /// Digests for change detection of scanned files (key in keys/scan.key).
    pub fn for_files(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
            domain: b"aegis.file.v1\0",
        }
    }

    /// 128-bit hex fingerprint.
    pub fn fingerprint(&self, value: &[u8]) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.key[..])
            .expect("hmac accepts any key length");
        mac.update(self.domain);
        mac.update(value);
        let out = mac.finalize().into_bytes();
        hex::encode(&out[..16])
    }

    pub fn random_key() -> [u8; 32] {
        use rand::RngCore;
        let mut k = [0u8; 32];
        rand::rng().fill_bytes(&mut k);
        k
    }
}

/// SHA-256 hex of non-secret, high-entropy material (session tokens, policy documents).
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fingerprint_is_keyed() {
        let a = Fingerprinter::for_values([1; 32]);
        let b = Fingerprinter::for_values([2; 32]);
        assert_ne!(a.fingerprint(b"hunter2"), b.fingerprint(b"hunter2"));
        assert_eq!(a.fingerprint(b"hunter2"), a.fingerprint(b"hunter2"));
        // not a plain sha256 of the value
        assert!(!sha256_hex(b"hunter2").starts_with(&a.fingerprint(b"hunter2")));
        // domain separation between value fingerprints and file digests
        assert_ne!(
            Fingerprinter::for_files([1; 32]).fingerprint(b"x"),
            a.fingerprint(b"x")
        );
    }
}
