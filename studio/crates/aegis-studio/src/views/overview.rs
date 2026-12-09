//! Overview (P-10): the inventory ledger and what needs attention.

use crate::app::Studio;
use crate::ui::{self, sp, stack};
use aegis_studio_core::Req;
use aegis_studio_core::json::Read;
use prism_ui::gpui::{
    AnyElement, Context, IntoElement, ParentElement, SharedString, Styled, Window, div, px,
};
use prism_ui::prelude::*;

const LEDGER: &[(&str, &str, IconName)] = &[
    ("projects", "Projects", IconName::FolderGit2),
    ("worktrees", "Worktrees", IconName::GitBranch),
    ("files", "Indexed files", IconName::FileText),
    ("variables", "Variable names", IconName::Variable),
    (
        "credentials",
        "Credentials found in files",
        IconName::FileKey,
    ),
    (
        "vault_secrets",
        "Sealed in the vault",
        IconName::LockKeyhole,
    ),
    ("remote_items", "Remote items (metadata)", IconName::Cloud),
    ("services", "Brokered services", IconName::Waypoints),
    ("active_sessions", "Active agent sessions", IconName::Bot),
];

pub const ATTENTION: &[(&str, &str, &str)] = &[
    (
        "findings_high",
        "high-severity findings to review",
        "discovery",
    ),
    (
        "broken_refs",
        "manifest references that point nowhere",
        "security",
    ),
    (
        "missing_requirements",
        "variables a project needs but nothing provides",
        "projects",
    ),
    (
        "duplicate_groups",
        "values copied under more than one name",
        "security",
    ),
    (
        "pending_requests",
        "agent requests waiting for your decision",
        "agents",
    ),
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
    let lede = match s.data(Req::Overview {}, cx) {
        crate::app::Slot::Ready(v) => v
            .opt("last_scan")
            .map(|t| format!("Last scan {t}"))
            .unwrap_or("No scan yet.".into()),
        _ => String::new(),
    };
    let body = s.with(Req::Overview {}, cx, |_, v, cx| {
        let sp = sp(cx);
        let stats = div()
            .flex()
            .flex_wrap()
            .gap(px(sp.md))
            .children(LEDGER.iter().map(|(k, label, icon)| {
                Stat::new(
                    SharedString::from(format!("stat-{k}")),
                    *label,
                    count(v, k).to_string(),
                )
                .icon(*icon)
                .w(px(sp.xxxl * 4.))
            }));
        let items: Vec<_> = ATTENTION
            .iter()
            .filter(|(k, _, _)| count(v, k) > 0)
            .collect();
        let attention = if items.is_empty() {
            Banner::new(Status::Success, "Nothing needs attention right now.").into_any_element()
        } else {
            stack(sp.xs)
                .children(items.into_iter().map(|(k, label, to)| {
                    Button::new(
                        SharedString::from(format!("attn-{k}")),
                        format!("{} {label}", count(v, k)),
                    )
                    .link()
                    .icon(IconName::CircleAlert)
                    .on_click(Studio::link(cx, *to))
                }))
                .into_any_element()
        };
        stack(sp.xl)
            .child(stats)
            .child(ui::section("Needs attention", None, cx))
            .child(attention)
            .into_any_element()
    });
    let action = Button::new("scan-review", "Scan and review")
        .tonal()
        .icon(IconName::ScanSearch)
        .on_click(Studio::link(cx, "discovery"));
    ui::page(
        "Overview",
        Some(lede.into()),
        vec![div().child(action).into_any_element(), body],
        cx,
    )
}
