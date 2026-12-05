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
    // stricter percent-encoders: every byte, or every non-alphanumeric byte (both cases)
    let pct = |all: bool, upper: bool| -> Vec<u8> {
        secret
            .iter()
            .map(|&b| match (all || !b.is_ascii_alphanumeric(), upper) {
                (false, _) => (b as char).to_string(),
                (true, true) => format!("%{b:02X}"),
                (true, false) => format!("%{b:02x}"),
            })
            .collect::<String>()
            .into_bytes()
    };
    for (all, upper) in [(true, true), (true, false), (false, true), (false, false)] {
        out.push(pct(all, upper));
    }
    out.push(hex::encode(secret).into_bytes());
    out.push(hex::encode_upper(secret).into_bytes());
    out.sort();
    out.dedup();
    // Longest first so a longer encoding is replaced before a substring of it.
    out.sort_by_key(|f| std::cmp::Reverse(f.len()));
    out
}

/// Scrub every string (and object key) inside a parsed JSON value. Escapes such as
/// `\u0041` are decoded by the parser, so a parsed document must be scrubbed again.
pub fn scrub_json(v: &mut serde_json::Value, secrets: &[&[u8]]) -> usize {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            let (out, n) = scrub_string(s, secrets);
            *s = out;
            n
        }
        Value::Array(a) => a.iter_mut().map(|x| scrub_json(x, secrets)).sum(),
        Value::Object(m) => {
            let mut n = 0;
            let old = std::mem::take(m);
            for (k, mut val) in old {
                let (k2, kn) = scrub_string(&k, secrets);
                n += kn + scrub_json(&mut val, secrets);
                m.insert(k2, val);
            }
            n
        }
        _ => 0,
    }
}

/// Replace every occurrence of any form of every secret in `data`. Returns the number of
/// replacements. Afterwards no form of any secret occurs in `data` (fuzzed: `fuzz/redact`).
pub fn scrub_bytes(data: &mut Vec<u8>, secrets: &[&[u8]]) -> usize {
    // Longest forms first across all secrets, so a longer value is replaced before a
    // substring of it.
    let mut all: Vec<Vec<u8>> = secrets.iter().flat_map(|s| forms(s)).collect();
    all.sort();
    all.dedup();
    all.sort_by_key(|f| std::cmp::Reverse(f.len()));
    let mut count = 0;
    match marker_for(&all) {
        Some(m) => {
            for form in &all {
                count += replace_all(data, form, &m);
            }
        }
        // Degenerate: the forms use every byte value. Delete occurrences until none is left
        // (each pass shrinks the data, so this terminates).
        None => loop {
            let k: usize = all.iter().map(|f| replace_all(data, f, b"")).sum();
            if k == 0 {
                break;
            }
            count += k;
        },
    }
    count
}

/// The marker that replaces every form. Normally [`REDACTED`]. If any form
/// overlaps it (is inside it, contains it, or one's edge is the other's edge), a replacement
/// could recreate a form next to the surrounding bytes. Then the marker is made of one byte
/// that no form contains: a remaining occurrence would have to include a marker byte, so
/// one left-to-right pass per form leaves none.
fn marker_for(forms: &[Vec<u8>]) -> Option<Vec<u8>> {
    let m = REDACTED.as_bytes();
    if !forms.iter().any(|f| overlaps(f, m)) {
        return Some(m.to_vec());
    }
    (b"*#~_=+".iter().copied())
        .chain(0u8..=255)
        .find(|b| !forms.iter().any(|f| f.contains(b)))
        .map(|b| vec![b; 8])
}

fn overlaps(form: &[u8], m: &[u8]) -> bool {
    let contains = |hay: &[u8], needle: &[u8]| {
        needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
    };
    if contains(m, form) || contains(form, m) {
        return true;
    }
    (1..m.len().min(form.len()))
        .any(|k| form[..k] == m[m.len() - k..] || form[form.len() - k..] == m[..k])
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

    fn assert_gone(mut data: Vec<u8>, secrets: &[&[u8]]) {
        scrub_bytes(&mut data, secrets);
        for s in secrets {
            for f in forms(s) {
                assert!(
                    !data.windows(f.len()).any(|w| w == f.as_slice()),
                    "form {:?} survived in {:?}",
                    String::from_utf8_lossy(&f),
                    String::from_utf8_lossy(&data)
                );
            }
        }
    }

    #[test]
    fn secret_overlapping_the_marker_does_not_survive() {
        // Found by the CI fuzz run: a secret inside the marker was recreated by it.
        assert_gone(b"[REDACTE".to_vec(), &[b"[REDACTE"]);
        // The marker's last byte followed by the text after the secret.
        assert_gone(b"]tail-tail".to_vec(), &[b"]tail"]);
        // The text before the secret followed by the marker's first bytes.
        assert_gone(b"abc[REabc[RE".to_vec(), &[b"abc[RE"]);
        // A secret that contains the marker.
        assert_gone(b"x[REDACTED:aegis]y".to_vec(), &[b"x[REDACTED:aegis]y"]);
        // Across secrets: the marker used for one must not recreate the other.
        assert_gone(b"]tail zzzz".to_vec(), &[b"]tail", b"zzzz"]);
    }

    #[test]
    fn ordinary_secrets_keep_the_standard_marker() {
        let (out, n) = scrub_string(
            "k=tok-abcdef12345-synthetic",
            &[b"tok-abcdef12345-synthetic"],
        );
        assert_eq!(n, 1);
        assert_eq!(out, format!("k={REDACTED}"));
    }

    #[test]
    fn secret_with_every_byte_value_is_still_removed() {
        let secret: Vec<u8> = (0u8..=255).collect();
        let mut data = b"head".to_vec();
        data.extend_from_slice(&secret);
        data.extend_from_slice(b"tail");
        assert_gone(data, &[&secret]);
    }
}
