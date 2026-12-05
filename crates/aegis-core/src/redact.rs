//! Redaction helpers: scrub known secret values (and common encodings) from text/bytes.

use base64::Engine;

pub const REDACTED: &str = "[REDACTED:aegis]";

/// Return all byte forms of `secret` that should be scrubbed: raw, standard/URL-safe
/// base64 (padded and unpadded), percent-encoded and hex. Values shorter than 4 bytes are
/// not scrubbed (too many false positives; such values are not credentials).
pub fn forms(secret: &[u8]) -> Vec<Vec<u8>> {
    if secret.len() < 4 {
        return vec![];
    }
    let mut out = vec![secret.to_vec()];
    let e = base64::engine::general_purpose::STANDARD.encode(secret);
    out.push(e.trim_end_matches('=').as_bytes().to_vec());
    out.push(e.into_bytes());
    let u = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
    out.push(u.into_bytes());
    if let Ok(s) = std::str::from_utf8(secret) {
        let pe: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
        if pe.as_bytes() != secret {
            out.push(pe.into_bytes());
        }
    }
    out.push(hex::encode(secret).into_bytes());
    out.sort();
    out.dedup();
    // Longest first so a longer encoding is replaced before a substring of it.
    out.sort_by_key(|f| std::cmp::Reverse(f.len()));
    out
}

/// Replace every occurrence of any form of every secret in `data`. Returns the number of
/// replacements.
pub fn scrub_bytes(data: &mut Vec<u8>, secrets: &[&[u8]]) -> usize {
    let mut count = 0;
    for s in secrets {
        for form in forms(s) {
            count += replace_all(data, &form, REDACTED.as_bytes());
        }
    }
    count
}

pub fn scrub_string(s: &str, secrets: &[&[u8]]) -> (String, usize) {
    let mut b = s.as_bytes().to_vec();
    let n = scrub_bytes(&mut b, secrets);
    (String::from_utf8_lossy(&b).into_owned(), n)
}

fn replace_all(data: &mut Vec<u8>, needle: &[u8], with: &[u8]) -> usize {
    if needle.is_empty() || data.len() < needle.len() {
        return 0;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    let mut n = 0;
    while i < data.len() {
        if data.len() - i >= needle.len() && &data[i..i + needle.len()] == needle {
            out.extend_from_slice(with);
            i += needle.len();
            n += 1;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    if n > 0 {
        *data = out;
    }
    n
}

/// Strip userinfo (credentials) from a URL-ish string before storing it as metadata.
pub fn strip_url_credentials(s: &str) -> String {
    match url::Url::parse(s) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Ok(_) => s.to_string(),
        Err(_) => {
            // scp-like git remotes: git@github.com:org/repo.git have no secret userinfo.
            s.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scrubs_raw_and_encodings() {
        let secret = b"CANARY-sk-live-0123456789";
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret);
        let text = format!(
            "raw={} b64={} hex={}",
            "CANARY-sk-live-0123456789",
            b64,
            hex::encode(secret)
        );
        let (out, n) = scrub_string(&text, &[secret]);
        assert!(n >= 3);
        assert!(!out.contains("CANARY"));
        assert!(!out.contains(&b64));
    }
    #[test]
    fn strips_userinfo() {
        assert_eq!(
            strip_url_credentials("https://user:pw@example.com/x"),
            "https://example.com/x"
        );
        assert_eq!(
            strip_url_credentials("git@github.com:o/r.git"),
            "git@github.com:o/r.git"
        );
    }
}
