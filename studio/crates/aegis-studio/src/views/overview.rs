//! Overview (P-10): what needs attention, then the inventory ledger.

use crate::app::{Slot, Studio};
use crate::ui::{self, number, sp, stack};
use aegis_studio_core::Req;
use aegis_studio_core::json::Read;
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, SharedString, Window};
use prism_ui::prelude::*;

/// What can need attention: its count, the sentence for one and for many, why it matters, the
/// page that resolves it and what the button there says.
pub struct Attention {
    pub key: &'static str,
    one: &'static str,
    many: &'static str,
    why: &'static str,
    button: &'static str,
    pub to: &'static str,
}

/// The most urgent first: someone is waiting, then what can leak, then what can fail.
pub const ATTENTION: &[Attention] = &[
    Attention {
        key: "pending_requests",
        one: "agent request is waiting for your decision",
        many: "agent requests are waiting for your decision",
        why: "The agent is stopped until you approve or deny it.",
        button: "Decide",
        to: "agents",
    },
    Attention {
        key: "findings_high",
        one: "high-severity finding to review",
        many: "high-severity findings to review",
        why: "Credentials written in files that can be read or committed.",
        button: "Review",
        to: "discovery",
    },
    Attention {
        key: "broken_refs",
        one: "manifest reference points nowhere",
        many: "manifest references point nowhere",
        why: "Runs that need it fail.",
        button: "Show",
        to: "security",
    },
    Attention {
        key: "missing_requirements",
        one: "variable has no source",
        many: "variables have no source",
        why: "A project reads them, but no file or reference provides them.",
        button: "Show",
        to: "projects",
    },
    Attention {
        key: "duplicate_groups",
        one: "value is copied under more than one name",
        many: "values are copied under more than one name",
        why: "Rotating one name leaves the others with the old value.",
        button: "Show",
        to: "security",
    },
];

/// A count from the overview, wherever the core puts it (top level or `attention`).
pub fn count(v: &serde_json::Value, k: &str) -> i64 {
    v.get(k)
        .and_then(|x| x.as_i64())
        .or_else(|| v["attention"].get(k).and_then(|x| x.as_i64()))
        .or_else(|| v["counts"].get(k).and_then(|x| x.as_i64()))
        .unwrap_or(0)
}

pub fn render(s: &mut Studio, _: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let scanned = match s.data(Req::Overview {}, cx) {
        Slot::Ready(v) => Some(v.opt("last_scan")),
        _ => None,
    };
    let body = s.with(Req::Overview {}, cx, |_, v, cx| {
        stack(sp(cx).xl)
            .child(attention(v, cx))
            .child(Section::new("Inventory").child(inventory(v)))
            .into_any_element()
    });
    let mut page = ui::page(s, "Overview");
    if let Some(at) = scanned {
        page = page.description(match at {
            Some(t) => format!("Last scan {}.", ui::ago(&t)),
            None => "Nothing has been scanned yet.".into(),
        });
    }
    page.action(
        Button::new("scan-review", "Scan and review")
            .primary()
            .icon(IconName::ScanSearch)
            .on_click(Studio::link(cx, "discovery")),
    )
    .child(body)
    .into_any_element()
}

fn attention(v: &serde_json::Value, cx: &mut Context<Studio>) -> AnyElement {
    let open: Vec<(&Attention, i64)> = ATTENTION
        .iter()
        .map(|a| (a, count(v, a.key)))
        .filter(|(_, n)| *n > 0)
        .collect();
    if open.is_empty() && v.opt("last_scan").is_none() {
        return Banner::new(Status::Info, "Start with a scan")
            .message("Choose the folders that hold your projects. AEGIS finds the credentials in them and what each project needs.")
            .into_any_element();
    }
    if open.is_empty() {
        return Banner::new(Status::Success, "Nothing needs attention")
            .message("No pending requests, broken references or high-severity findings.")
            .into_any_element();
    }
    open.into_iter()
        .fold(
            SettingsGroup::new("attention", "Needs attention"),
            |group, (a, n)| {
                let sentence = format!("{} {}", number(n), if n == 1 { a.one } else { a.many });
                group.row(
                    SettingsRow::new(
                        sentence.clone(),
                        Button::new(SharedString::from(format!("attn-{}", a.key)), a.button)
                            .outline()
                            .small()
                            .accessibility_label(format!("{}: {sentence}", a.button))
                            .on_click(Studio::link(cx, a.to)),
                    )
                    .description(a.why),
                )
            },
        )
        .into_any_element()
}

/// Four figures a person acts on; the rest of the ledger explains them.
fn inventory(v: &serde_json::Value) -> AnyElement {
    let n = |k: &str| count(v, k);
    let of = |k: &str, one: &str| ui::plural(n(k).max(0) as usize, one);
    let tile = |key: &'static str, label: &'static str, icon, caption: String| {
        Stat::new(key, label, number(n(key)))
            .icon(icon)
            .caption(caption)
            .w_full()
            .h_full()
    };
    Grid::new("inventory", 200.)
        .child(tile(
            "vault_secrets",
            "Sealed in the vault",
            IconName::LockKeyhole,
            format!("{} more at providers", number(n("remote_items"))),
        ))
        .child(tile(
            "credentials",
            "Credentials in files",
            IconName::FileKey,
            format!("in {}", of("files", "indexed file")),
        ))
        .child(tile(
            "projects",
            "Projects",
            IconName::FolderGit2,
            format!(
                "{}, {}",
                of("worktrees", "worktree"),
                of("variables", "variable")
            ),
        ))
        .child(tile(
            "active_sessions",
            "Agent sessions",
            IconName::Bot,
            of("services", "brokered service"),
        ))
        .into_any_element()
}
