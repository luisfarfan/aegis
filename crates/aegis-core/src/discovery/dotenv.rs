//! Strict, side-effect-free dotenv parser.
//!
//! Supports `KEY=VALUE`, `export KEY=VALUE`, `KEY: VALUE` (YAML-ish, some tools accept it),
//! single quotes (literal), double quotes (with `\n`, `\"`, `\\` escapes, multi-line),
//! unquoted values with trailing ` # comment`. It **never** performs interpolation or
//! executes anything (THREAT_MODEL T34). Lines that do not parse are reported, not guessed.

use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub value: String,
    pub line: usize,
    pub quoted: bool,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub reason: &'static str,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub entries: Vec<Entry>,
    pub errors: Vec<ParseError>,
}

pub fn is_valid_key(k: &str) -> bool {
    let mut chars = k.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    k.len() <= 256 && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

pub fn parse(input: &str) -> Parsed {
    let mut out = Parsed::default();
    let lines: Vec<&str> = input.split('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let lineno = i + 1;
        let raw = lines[i].strip_suffix('\r').unwrap_or(lines[i]);
        i += 1;
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let sep = match body.find(['=', ':']) {
            Some(p) => p,
            None => {
                out.errors.push(ParseError {
                    line: lineno,
                    reason: "missing '='",
                });
                continue;
            }
        };
        // `KEY: VALUE` form only when ':' is followed by a space (avoid URLs as keys)
        if body.as_bytes()[sep] == b':' && !body[sep + 1..].starts_with(' ') {
            out.errors.push(ParseError {
                line: lineno,
                reason: "missing '='",
            });
            continue;
        }
        let key = body[..sep].trim();
        if !is_valid_key(key) {
            out.errors.push(ParseError {
                line: lineno,
                reason: "invalid key",
            });
            continue;
        }
        let rest = body[sep + 1..].trim_start();
        let (value, quoted) = if let Some(r) = rest.strip_prefix('\'') {
            match r.find('\'') {
                Some(end) => (r[..end].to_string(), true),
                None => {
                    // multi-line single-quoted
                    match read_multiline(r, &lines, &mut i, '\'') {
                        Some(v) => (v, true),
                        None => {
                            out.errors.push(ParseError {
                                line: lineno,
                                reason: "unterminated quote",
                            });
                            continue;
                        }
                    }
                }
            }
        } else if let Some(r) = rest.strip_prefix('"') {
            match find_unescaped_quote(r) {
                Some(end) => (unescape_double(&r[..end]), true),
                None => match read_multiline(r, &lines, &mut i, '"') {
                    Some(v) => (unescape_double(&v), true),
                    None => {
                        out.errors.push(ParseError {
                            line: lineno,
                            reason: "unterminated quote",
                        });
                        continue;
                    }
                },
            }
        } else if let Some(r) = rest.strip_prefix('`') {
            match r.find('`') {
                Some(end) => (r[..end].to_string(), true),
                None => {
                    out.errors.push(ParseError {
                        line: lineno,
                        reason: "unterminated quote",
                    });
                    continue;
                }
            }
        } else {
            let v = match rest.find(" #").or_else(|| rest.find("\t#")) {
                Some(p) => &rest[..p],
                None => rest,
            };
            (v.trim_end().to_string(), false)
        };
        out.entries.push(Entry {
            key: key.to_string(),
            value,
            line: lineno,
            quoted,
        });
    }
    out
}

fn find_unescaped_quote(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn read_multiline(first: &str, lines: &[&str], i: &mut usize, q: char) -> Option<String> {
    let mut acc = first.to_string();
    let start = *i;
    while *i < lines.len() && *i - start < 2000 {
        let l = lines[*i].strip_suffix('\r').unwrap_or(lines[*i]);
        *i += 1;
        acc.push('\n');
        let end = if q == '"' {
            find_unescaped_quote(l)
        } else {
            l.find(q)
        };
        if let Some(e) = end {
            acc.push_str(&l[..e]);
            return Some(acc);
        }
        acc.push_str(l);
    }
    acc.zeroize();
    None
}

fn unescape_double(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Detect a SOPS-encrypted dotenv file (keys stay cleartext, values are `ENC[...]`).
pub fn is_sops(parsed: &Parsed) -> bool {
    parsed
        .entries
        .iter()
        .any(|e| e.key.starts_with("sops_mac") || e.key == "sops_version")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_common_forms() {
        let p = parse(
            "# c\nA=1\nexport B='two words'\nC=\"x\\ny\"\nD=val # comment\nE=\nF: yaml\nG=\"multi\nline\"\nbad line\n",
        );
        let kv: Vec<(&str, &str)> = p
            .entries
            .iter()
            .map(|e| (e.key.as_str(), e.value.as_str()))
            .collect();
        assert_eq!(
            kv,
            vec![
                ("A", "1"),
                ("B", "two words"),
                ("C", "x\ny"),
                ("D", "val"),
                ("E", ""),
                ("F", "yaml"),
                ("G", "multi\nline")
            ]
        );
        assert_eq!(p.errors.len(), 1);
        assert_eq!(p.entries[6].line, 8);
    }

    #[test]
    fn no_interpolation() {
        let p = parse("A=$(rm -rf /)\nB=${HOME}\n");
        assert_eq!(p.entries[0].value, "$(rm -rf /)");
        assert_eq!(p.entries[1].value, "${HOME}");
    }

    #[test]
    fn hash_inside_value_kept() {
        let p = parse("URL=https://x.io/#frag\n");
        assert_eq!(p.entries[0].value, "https://x.io/#frag");
    }

    proptest! {
        #[test]
        fn never_panics(s in "\\PC{0,400}") {
            let _ = parse(&s);
        }

        #[test]
        fn roundtrip_simple(key in "[A-Z_][A-Z0-9_]{0,20}", val in "[A-Za-z0-9_./:+=-]{0,40}") {
            let p = parse(&format!("{key}={val}\n"));
            prop_assert_eq!(p.entries.len(), 1);
            prop_assert_eq!(&p.entries[0].key, &key);
            prop_assert_eq!(&p.entries[0].value, &val);
        }

        #[test]
        fn roundtrip_double_quoted(key in "[A-Z][A-Z0-9_]{0,10}", val in "[ -!#-\\[\\]-~]{0,40}") {
            // printable ASCII without '"' and '\\'
            let p = parse(&format!("{key}=\"{val}\"\n"));
            prop_assert_eq!(p.entries.len(), 1);
            prop_assert_eq!(&p.entries[0].value, &val);
        }
    }
}
