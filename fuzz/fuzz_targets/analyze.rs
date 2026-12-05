#![no_main]
// Every discovery analyzer (compose, workflows, terraform, MCP configs, source refs, ...).
use aegis_core::registry::model::FileKind;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let kinds = FileKind::all();
    let kind = kinds[data[0] as usize % kinds.len()];
    if let Ok(s) = std::str::from_utf8(&data[1..]) {
        let _ = aegis_core::discovery::parsers::analyze(kind, "fuzz.input", s);
        let _ = aegis_core::discovery::classify::detect_in_text(s);
        let _ = aegis_core::discovery::parsers::strip_jsonc(s);
    }
});
