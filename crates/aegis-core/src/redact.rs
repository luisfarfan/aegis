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
    // The secret inside a larger base64 document (e.g. `Basic base64(user:secret)`): for each
    // of the three byte alignments, the base64 characters that depend only on the secret.
    for engine in [
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        for k in 0..3usize {
            let mut buf = vec![0u8; k];
            buf.extend_from_slice(secret);
            let enc = engine.encode(&buf);
            // groups of 3 input bytes made only of secret bytes
            let first = k.div_ceil(3);
            let last = (k + secret.len()) / 3;
            if last > first && (last - first) * 4 >= 8 {
                out.push(enc.as_bytes()[first * 4..last * 4].to_vec());
            }
        }
    }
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
/// A parser error message safe to show: quoted input (`"…"`, `'…'`) is replaced, and a
/// backquoted token is kept only if it looks like a field name. serde messages such as
/// `invalid type: string "<file contents>"` would otherwise echo whatever file was parsed.
pub fn parse_error(msg: &str) -> String {
    let mut out = String::new();
    let mut chars = msg.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' | '\'' | '`' => {
                let mut inner = String::new();
                let mut closed = false;
                for d in chars.by_ref() {
                    if d == c {
                        closed = true;
                        break;
                    }
                    inner.push(d);
                }
                let fieldlike = c == '`'
                    && closed
                    && inner.len() <= 48
                    && inner
                        .chars()
                        .all(|x| x.is_ascii_alphanumeric() || matches!(x, '_' | '-' | '.'))
                    && crate::discovery::classify::detect_all(&inner).is_empty();
                if fieldlike {
                    out.push('`');
                    out.push_str(&inner);
                    out.push('`');
                } else {
                    out.push_str("<input>");
                }
            }
            _ => out.push(c),
        }
    }
    out.chars().take(240).collect()
}

/// Does `text` still carry `secret` once common escapes are undone (JSON `\uXXXX`, `\xHH`,
/// `\/`; HTML numeric and basic named entities, decoded repeatedly)? Used after scrubbing to
/// withhold a response that hides the credential behind an encoding the scrubber cannot
/// rewrite in place.
pub fn contains_encoded(text: &str, secrets: &[&[u8]]) -> bool {
    let mut cur = text.to_string();
    for _ in 0..4 {
        let next = unescape_once(&cur);
        for s in secrets {
            if s.len() >= 4 && next.as_bytes().windows(s.len()).any(|w| w == *s) {
                return true;
            }
        }
        if next == cur {
            break;
        }
        cur = next;
    }
    false
}

fn unescape_once(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let hexval = |t: &str, radix| u32::from_str_radix(t, radix).ok().and_then(char::from_u32);
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'u' if i + 6 <= b.len() => {
                    if let Some(c) = s.get(i + 2..i + 6).and_then(|t| hexval(t, 16)) {
                        out.push(c);
                        i += 6;
                        continue;
                    }
                }
                b'x' if i + 4 <= b.len() => {
                    if let Some(c) = s.get(i + 2..i + 4).and_then(|t| hexval(t, 16)) {
                        out.push(c);
                        i += 4;
                        continue;
                    }
                }
                b'/' | b'\\' | b'"' => {
                    out.push(b[i + 1] as char);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if b[i] == b'&'
            && let Some(end) = s[i..].find(';').filter(|e| *e <= 10)
        {
            let ent = &s[i + 1..i + end];
            let c = if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                hexval(h, 16)
            } else if let Some(d) = ent.strip_prefix('#') {
                hexval(d, 10)
            } else {
                match ent {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => None,
                }
            };
            if let Some(c) = c {
                out.push(c);
                i += end + 1;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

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
mod encoded_tests {
    use super::*;
    const S: &[u8] = b"AEGIS-CANARY-gw7Hq2LmZx9Pk";
    #[test]
    fn secrets_inside_larger_base64_documents_are_scrubbed() {
        for user in ["", "a", "ab", "api", "user1234"] {
            let doc = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode(format!("{user}:{}", std::str::from_utf8(S).unwrap()))
            );
            let (out, n) = scrub_string(&doc, &[S]);
            assert!(n > 0, "user={user:?}: {out}");
            // at most two characters of each edge stay (partial groups)
            let rest = out.replace(REDACTED, "");
            assert!(rest.len() <= "Basic ".len() + 8 + 4, "{out}");
        }
    }
    #[test]
    fn escaped_and_entity_encoded_reflections_are_detected() {
        assert!(contains_encoded(
            r#"{"e":"\u0041EGIS-CANARY-gw7Hq2LmZx9Pk"}"#,
            &[S]
        ));
        assert!(contains_encoded("&amp;#65;EGIS-CANARY-gw7Hq2LmZx9Pk", &[S]));
        assert!(contains_encoded("&#x41;EGIS-CANARY-gw7Hq2LmZx9Pk", &[S]));
        assert!(contains_encoded(r"\x41EGIS-CANARY-gw7Hq2LmZx9Pk", &[S]));
        assert!(!contains_encoded("nothing to see &amp; \\u0041", &[S]));
    }
}

#[cfg(test)]
mod parse_error_tests {
    #[test]
    fn parse_errors_never_quote_input() {
        let m = super::parse_error(
            "invalid type: string \"AGE-SECRET-KEY-PQ-1QQQ\", expected struct Manifest",
        );
        assert!(!m.contains("AGE-SECRET"), "{m}");
        let m = super::parse_error("unknown field `projetc`, expected one of `project`");
        assert!(m.contains("`projetc`") && m.contains("`project`"), "{m}");
        let m = super::parse_error("unknown variant `AEGIS-CANARY-abcdefgh12`, expected x");
        assert!(!m.contains("CANARY"), "{m}");
        let m = super::parse_error("bad 'DB_PASSWORD=plainpw-synth-77' here");
        assert!(!m.contains("plainpw"), "{m}");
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
