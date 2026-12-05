#![no_main]
// aegis.yaml and aegis:// reference parsing: errors are fine, panics are not.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = aegis_core::manifest::parse(s);
        let _ = aegis_core::manifest::parse_ref(s);
    }
});
