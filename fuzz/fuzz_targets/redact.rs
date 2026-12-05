#![no_main]
// Scrubbing: after scrub_bytes, no raw form of the secret may remain in the output.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let n = (data[0] as usize % 24) + 8;
    if data.len() < 1 + n {
        return;
    }
    let secret = &data[1..1 + n];
    let mut body = data[1 + n..].to_vec();
    body.extend_from_slice(secret);
    aegis_core::redact::scrub_bytes(&mut body, &[secret]);
    assert!(!body.windows(secret.len()).any(|w| w == secret), "raw secret survived scrubbing");
    let _ = aegis_core::redact::strip_url_credentials(&String::from_utf8_lossy(data));
});
