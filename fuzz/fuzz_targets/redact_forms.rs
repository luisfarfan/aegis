#![no_main]
// Reflections in the encodings the gateway handles (1.1.0: G6, G9, G10, M11). The invariant
// is the gateway's: after `scrub_bytes`, an injected encoding of the secret either no longer
// appears or `contains_encoded` flags the output (the response is then withheld). Scrubbing a
// parsed JSON string removes the decoded secret. `parse_error` never quotes its input.
use base64::Engine;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let n = (data[0] as usize % 24) + 8;
    let form = data[1] % 8;
    if data.len() < 2 + n {
        return;
    }
    let secret = &data[2..2 + n];
    let rest = &data[2 + n..];
    let b64 = base64::engine::general_purpose::STANDARD;
    let text = std::str::from_utf8(secret).ok();
    let injected: Vec<u8> = match form {
        0 => secret.to_vec(),
        1 => b64.encode(secret).into_bytes(),
        // `Basic base64(user:secret)`, for every alignment of the secret
        2..=4 => {
            let mut doc = b"user:"[..(form as usize - 2) + 3].to_vec();
            doc.extend_from_slice(secret);
            b64.encode(&doc).into_bytes()
        }
        5 => secret.iter().map(|b| format!("%{b:02X}")).collect::<String>().into_bytes(),
        6 => match text {
            Some(t) if t.chars().all(|c| (c as u32) < 0x10000) => {
                t.chars().map(|c| format!("\\u{:04x}", c as u32)).collect::<String>().into_bytes()
            }
            _ => return,
        },
        _ => match text {
            Some(t) => t.chars().map(|c| format!("&#{};", c as u32)).collect::<String>().into_bytes(),
            None => return,
        },
    };
    // A separator keeps the reflection self-contained: a trailing `\\` or `&` in the random
    // prefix would turn it into a different (deliberately constructed) escape chain, which is
    // the collusion case THREAT_MODEL T25 states as residual.
    let mut body = rest.to_vec();
    body.push(b' ');
    body.extend_from_slice(&injected);
    body.extend_from_slice(b"\n");
    aegis_core::redact::scrub_bytes(&mut body, &[secret]);
    let survived = body.windows(injected.len()).any(|w| w == injected.as_slice());
    let flagged = aegis_core::redact::contains_encoded(&String::from_utf8_lossy(&body), &[secret]);
    assert!(!survived || flagged, "encoding {form} survived scrubbing unflagged");
    assert!(!body.windows(secret.len()).any(|w| w == secret), "raw secret survived scrubbing");

    // A parsed JSON string carrying the secret is scrubbed after decoding.
    if let Some(t) = text {
        let mut v = serde_json::json!({ "echo": format!("{}{t}", String::from_utf8_lossy(rest)), t: 1 });
        aegis_core::redact::scrub_json(&mut v, &[secret]);
        // Check the decoded strings and keys: the serialized text can contain the secret's
        // characters by accident (`\u0000` followed by `00…`) without carrying it.
        let o = v.as_object().expect("object");
        assert!(
            o.keys().all(|k| !k.contains(t)) && o.values().all(|x| !x.as_str().is_some_and(|s| s.contains(t))),
            "secret survived scrub_json"
        );
    }

    // Parser messages: quoted input never comes back.
    let quoted = String::from_utf8_lossy(rest).replace(['"', '\'', '`'], "");
    let msg = format!("invalid type: string \"{quoted}\", expected a map");
    let out = aegis_core::redact::parse_error(&msg);
    // With the quotes stripped from the input, the whole quoted span is replaced, so the
    // output is exactly the template. (A substring check gave a false positive when the input
    // matched the template's own text, e.g. "put>, expected a ma".)
    assert_eq!(out, "invalid type: string <input>, expected a map", "parse_error echoed its input");
    let _ = aegis_core::redact::parse_error(&String::from_utf8_lossy(data));
});
