//! Every file in examples/ must be accepted by the real parsers, the example policy must
//! pass its own test suite, and the JSON schemas must stay in step with the structs
//! (every top-level example key is declared in the matching schema).
use aegis_core::manifest;
use aegis_core::policy::{self, Policy};
use aegis_core::providers::ProviderConfig;
use aegis_core::services::ServiceManifest;
use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn yaml_files(dir: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(repo().join(dir))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    v.sort();
    assert!(!v.is_empty(), "no examples in {dir}");
    v
}

fn schema(name: &str) -> serde_json::Value {
    serde_json::from_str(&read(&format!("schemas/{name}")))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn keys_declared(doc: &serde_norway::Value, schema: &serde_json::Value, what: &str) {
    let props = schema["properties"].as_object().expect("schema properties");
    for (k, _) in doc.as_mapping().expect("mapping") {
        let k = k.as_str().unwrap();
        assert!(
            props.contains_key(k),
            "{what}: key '{k}' is not declared in the schema"
        );
    }
}

#[test]
fn manifest_example_parses_and_validates() {
    let s = read("examples/aegis.yaml");
    let m = manifest::parse(&s).expect("examples/aegis.yaml");
    let issues = manifest::validate_static(&m);
    assert!(issues.iter().all(|i| i.severity != "error"), "{issues:?}");
    keys_declared(
        &serde_norway::from_str(&s).unwrap(),
        &schema("aegis.manifest.v1.schema.json"),
        "aegis.yaml",
    );
}

#[test]
fn policy_example_passes_its_suite() {
    let s = read("examples/policy.yaml");
    let p = Policy::parse(&s).expect("examples/policy.yaml");
    let results = policy::run_tests(&p, &read("examples/policy-tests.yaml")).unwrap();
    assert!(results.len() >= 6);
    for r in &results {
        assert!(
            r.passed,
            "policy test failed: {} ({:?})",
            r.name, r.decision
        );
    }
    keys_declared(
        &serde_norway::from_str(&s).unwrap(),
        &schema("aegis.policy.v1.schema.json"),
        "policy.yaml",
    );
}

#[test]
fn service_examples_parse() {
    let sch = schema("aegis.service.v1.schema.json");
    for f in yaml_files("examples/services") {
        let s = std::fs::read_to_string(&f).unwrap();
        ServiceManifest::parse(&s).unwrap_or_else(|e| panic!("{}: {}", f.display(), e.message));
        keys_declared(
            &serde_norway::from_str(&s).unwrap(),
            &sch,
            &f.display().to_string(),
        );
    }
}

#[test]
fn provider_examples_parse() {
    for f in yaml_files("examples/providers") {
        let s = std::fs::read_to_string(&f).unwrap();
        let _: ProviderConfig =
            serde_norway::from_str(&s).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
    }
}

#[test]
fn mcp_client_examples_are_well_formed() {
    let v: serde_json::Value =
        serde_json::from_str(&read("examples/mcp/claude-code.mcp.json")).unwrap();
    assert_eq!(v["mcpServers"]["aegis"]["args"][0], "mcp");
    let t: toml::Value = toml::from_str(&read("examples/mcp/codex-config.toml")).unwrap();
    assert_eq!(t["mcp_servers"]["aegis"]["command"].as_str(), Some("aegis"));
}
