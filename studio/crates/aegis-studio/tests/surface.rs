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
                    out.push((rel, without_tests(&text)));
                }
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut v = vec![];
    walk(&root, &root, &mut v);
    v
}

/// `text` without its test modules (they may build any request against fakes): each
/// `#[cfg(test)]` item is removed, `mod x;` or `mod x { … }` up to its matching brace. Code
/// before and after a test module is kept.
fn without_tests(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..i]);
        let after = &rest[i..];
        let semi = after.find(';');
        let open = after.find('{');
        rest = match (semi, open) {
            // `mod x;`: the module is a file of its own, skipped by name in `sources`.
            (Some(s), Some(o)) if s < o => &after[s + 1..],
            (Some(s), None) => &after[s + 1..],
            (_, Some(o)) => {
                let mut depth = 0usize;
                let mut end = after.len();
                for (k, c) in after[o..].char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = o + k + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                &after[end..]
            }
            (None, None) => "",
        };
    }
    out.push_str(rest);
    out
}

#[test]
fn test_modules_are_the_only_code_skipped() {
    let src = "a();\n#[cfg(test)]\nmod ui_tests;\nfn main() { b(); }\n#[cfg(test)]\nmod tests {\n    fn t() { if x { c(); } }\n}\nfn after() { d(); }\n";
    let kept = without_tests(src);
    for k in ["a();", "fn main() { b(); }", "fn after() { d(); }"] {
        assert!(kept.contains(k), "{k} was skipped: {kept}");
    }
    assert!(
        !kept.contains("c();") && !kept.contains("ui_tests"),
        "{kept}"
    );
    // The real lib.rs: `pub mod views;` follows `#[cfg(test)] mod ui_tests;`.
    let lib = sources()
        .into_iter()
        .find(|(f, _)| f == "lib.rs")
        .unwrap()
        .1;
    assert!(
        lib.contains("pub mod views;"),
        "lib.rs is not checked past its test module"
    );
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
