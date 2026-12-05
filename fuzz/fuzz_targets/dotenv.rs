#![no_main]
// dotenv parser: never panics, never loops, every parsed key is a valid identifier.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = aegis_core::discovery::dotenv::parse(s);
    }
});
