//! In-memory secret values.
//!
//! `SecretValue` never implements `Display`, `Serialize`, or a revealing `Debug`. Its
//! buffer is zeroized on drop. This reduces accidental exposure; it does **not** guarantee
//! the value never exists elsewhere in memory (allocator copies, HTTP buffers, swap).

use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct SecretValue(Vec<u8>);

impl SecretValue {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    pub fn from_str_value(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
    /// Explicit, greppable access to the plaintext.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    /// Plaintext as UTF-8, if valid.
    pub fn expose_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secret_value_debug_redacted() {
        let v = SecretValue::from_str_value("CANARY-aegis-debug-123");
        let s = format!("{v:?}");
        assert!(!s.contains("CANARY"));
        assert_eq!(s, "SecretValue([REDACTED])");
    }
}
