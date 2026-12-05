#![no_main]
// Policy and service manifests (YAML) plus duration strings.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(p) = aegis_core::policy::Policy::parse(s) {
            let _ = p.validate();
        }
        let _ = aegis_core::services::ServiceManifest::parse(s);
        let _ = aegis_core::policy::parse_duration(s);
    }
});
