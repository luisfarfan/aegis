//! Studio's value surface (spec §4.1), checked on the app's source. A change that adds a way
//! for a value to reach a view, the plain clipboard or the console fails here.

use std::path::Path;

/// (file relative to src/, its contents), test modules excluded.
fn sources() -> Vec<(String, String)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let rel = p.strip_prefix(root).unwrap().display().to_string();
                if rel != "ui_tests.rs" {
                    let text = std::fs::read_to_string(&p).unwrap();
                    // Drop inline unit tests: they may build any request against fakes.
                    let text = text.split("#[cfg(test)]").next().unwrap().to_string();
                    out.push((rel, text));
                }
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut v = vec![];
    walk(&root, &root, &mut v);
    v
}

fn sites(needle: &str) -> Vec<String> {
    sources()
        .iter()
        .flat_map(|(f, t)| {
            t.lines()
                .enumerate()
                .filter(|(_, l)| l.contains(needle))
                .map(move |(i, _)| format!("{f}:{}", i + 1))
        })
        .collect()
}

#[test]
fn a_value_is_exposed_in_one_place_only() {
    let s = sites("expose_secret(");
    assert_eq!(s.len(), 1, "{s:?}");
    assert!(s[0].starts_with("views/secrets.rs:"), "{s:?}");
}

#[test]
fn the_app_never_builds_value_or_profile_requests() {
    // Values come only through aegis_studio_core::values (reveal, copy, put).
    for needle in [
        "Req::SecretValue",
        "Req::ProfileRun",
        "\"secret_value\"",
        "\"profile_run\"",
        "ValuePurpose",
    ] {
        assert!(sites(needle).is_empty(), "{needle}: {:?}", sites(needle));
    }
}

#[test]
fn the_plain_clipboard_carries_commands_only() {
    // Copy of a value goes through values::copy (concealed, cleared). The plain clipboard is
    // used only for the CLI commands on the Machines & devices page.
    let s = sites("write_to_clipboard");
    assert!(
        s.iter().all(|x| x.starts_with("views/machines.rs:")),
        "{s:?}"
    );
}

#[test]
fn nothing_prints_but_help_and_bench_timings() {
    let mut s = sites("println!");
    s.extend(sites("eprintln!"));
    s.extend(sites("dbg!"));
    s.extend(sites("log::"));
    assert!(
        s.iter().all(|x| x.starts_with("main.rs:")
            || x.starts_with("bench.rs:")
            || x.starts_with("graph.rs:")),
        "{s:?}"
    );
}
