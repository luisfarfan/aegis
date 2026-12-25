//! Parity with Studio 2.1.0 (docs/specs/studio-native.md §1.2).
//!
//! Every P-id in the spec must appear here with the requests and controls that implement it,
//! and each of those must be present in the native app's source. An id with no row, or a row
//! whose request is gone, fails the build. Behaviour is covered by the core's contract tests
//! and by the Computer Use walk recorded in docs/evidence.

use std::path::Path;

const PARITY: &[(&str, &[&str])] = &[
    (
        "P-01",
        &["Req::Overview", "\"initialized\"", "onboarding::render"],
    ),
    (
        "P-02",
        &[
            "\"Inventory\"",
            "\"Access\"",
            "\"Safety\"",
            "\"Dependency graph\"",
        ],
    ),
    (
        "P-03",
        &["\"sessions\"", "\"settings\"", "var:", "Route::parse"],
    ),
    ("P-04", &["open_palette_with", "Req::Search", ".take(8)"]),
    (
        "P-05",
        &["toast(window, cx, Status::Success", "Status::Danger"],
    ),
    (
        "P-06",
        &[
            "confirm(",
            "destructive",
            "close_dialog",
            "KeyBinding::new(\"escape\"",
        ],
    ),
    ("P-07", &["s.busy = Some(", "s.busy = None", "storing"]),
    (
        "P-08",
        &["ModeInfo::Owner", "aegis-presence", "end_session"],
    ),
    (
        "P-10",
        &[
            "\"findings_high\"",
            "\"broken_refs\"",
            "\"missing_requirements\"",
            "\"duplicate_groups\"",
            "\"pending_requests\"",
        ],
    ),
    ("P-11", &["Req::Search", "hit_label_and_route"]),
    (
        "P-12",
        &[
            "Req::Roots",
            "Req::RootAdd",
            "Req::RootRemove",
            "Req::Scan",
            "Req::ScanProgress",
        ],
    ),
    (
        "P-13",
        &[
            "Req::Findings",
            "Req::FindingTriage",
            "\"false_positive\"",
            "\"accepted\"",
        ],
    ),
    ("P-14", &["Req::ImportPreview", "Req::Import"]),
    (
        "P-15",
        &["Req::Projects", "Req::Project", "worktrees", "requirements"],
    ),
    ("P-16", &["Req::Validate", "Req::Bind"]),
    (
        "P-17",
        &["Req::ProfilePreview", "Req::ProfileApprove", "sha256"],
    ),
    (
        "P-18",
        &["Req::Secrets", "Req::Shares", "Req::Share", "Req::Unshare"],
    ),
    ("P-19", &["Req::Link", "Req::Secrets { provider"]),
    ("P-20", &["SECRET_TYPES", "NewValue::from_file", ".put("]),
    (
        "P-21",
        &[
            "Req::Describe",
            "Req::Impact",
            "same_value_locations",
            "\"services\"",
        ],
    ),
    (
        "P-22",
        &["reveal::ask", "reveal::copy", "Req::SecretRollback"],
    ),
    (
        "P-23",
        &[
            "Req::Destinations",
            "Req::DestAdd",
            "Req::SyncPlan",
            "Req::SyncApply",
            "overwrite_conflicts",
            "Req::DestRemove",
        ],
    ),
    ("P-24", &["Req::SecretDelete", "force: consumers"]),
    ("P-25", &["fn variable", "Req::Describe"]),
    (
        "P-26",
        &[
            "Req::Graph",
            "inferred",
            "\"value\"",
            "truncated",
            "open_target",
        ],
    ),
    (
        "P-27",
        &[
            "Req::Requests",
            "Req::RequestApprove",
            "Req::RequestDeny",
            "put::open_prepared",
            "TTLS",
        ],
    ),
    (
        "P-28",
        &[
            "Req::Sessions",
            "Req::SessionRevoke",
            "Req::Profiles",
            "Req::ProfileRevoke",
            "Req::ProjectAllow",
            "Req::ProjectDisallow",
            "Req::ProjectGrants",
            "setup::allow_all",
            "setup::look",
        ],
    ),
    ("P-29", &["Req::Policy", "Req::PolicyApplyContent"]),
    (
        "P-30",
        &[
            "Req::Providers",
            "Req::ProviderCheck",
            "Req::ProviderSync",
            "Req::ProviderRemove",
        ],
    ),
    (
        "P-31",
        &[
            "\"provider_add\"",
            "\"dotenv\"",
            "\"sops\"",
            "\"openbao\"",
            "\"aws-ssm\"",
            "\"aws-secrets-manager\"",
            "\"github\"",
            "\"cloudflare\"",
        ],
    ),
    ("P-32", &["Req::Leases", "Req::LeasesRevoke"]),
    (
        "P-33",
        &[
            "Req::Security",
            "shared_across_environments",
            "ref_duplicates",
            "conflicts",
            "broken_refs",
            "unencrypted_files",
        ],
    ),
    ("P-34", &["Req::Audit", "Req::AuditVerify"]),
    (
        "P-35",
        &["Req::BackupCreate", "Req::BackupVerify", "aegis restore"],
    ),
    ("P-36", &["Req::Doctor", "isolation", "ModeInfo::Local"]),
    (
        "P-37",
        &[
            "Req::Init",
            "\"keychain\"",
            "\"file\"",
            "discovery::add_root",
        ],
    ),
];

fn source() -> String {
    fn walk(dir: &Path, out: &mut String) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push_str(&std::fs::read_to_string(&p).unwrap());
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut s = String::new();
    walk(&root.join("src"), &mut s);
    walk(&root.join("../aegis-studio-core/src"), &mut s);
    s
}

#[test]
fn every_spec_item_has_a_row() {
    let spec = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/specs/studio-native.md"),
    )
    .unwrap();
    let ids: Vec<&str> = spec
        .lines()
        .filter_map(|l| {
            l.strip_prefix("| ")?
                .split(' ')
                .next()
                .filter(|id| id.starts_with("P-"))
        })
        .collect();
    assert!(ids.len() >= 36, "{ids:?}");
    for id in ids {
        assert!(
            PARITY.iter().any(|(p, _)| *p == id),
            "{id} has no parity row"
        );
    }
}

#[test]
fn every_row_is_implemented() {
    let src = source();
    let missing: Vec<String> = PARITY
        .iter()
        .flat_map(|(id, needles)| {
            needles
                .iter()
                .filter(|n| !src.contains(**n))
                .map(move |n| format!("{id}: {n}"))
        })
        .collect();
    assert!(missing.is_empty(), "missing: {missing:#?}");
}
