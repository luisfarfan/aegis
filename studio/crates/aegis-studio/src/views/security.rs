//! Security audit (P-30, P-31): findings, duplicated and shared values, conflicts, broken
//! references, plaintext credential files, and the audit log with its hash chain. Names,
//! files and lines only, never values.

use crate::app::Studio;
use crate::ui::{self, bdg, dim, mono, sp, stack, t};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, SharedString, Window};
use prism_ui::prelude::*;
use serde_json::Value;

fn strs(v: &Value, k: &str) -> Vec<String> {
    v.list(k)
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

/// The first few items, then "+N more" (lists of projects can run to hundreds).
fn few(xs: &[String], n: usize) -> String {
    if xs.len() <= n {
        return xs.join(", ");
    }
    format!("{} +{} more", xs[..n].join(", "), xs.len() - n)
}

fn place(p: &Value) -> String {
    let label = if p.s("kind") == "file" {
        forms::short_path(&p.s("label"))
    } else {
        p.s("label")
    };
    format!("{label} ({})", p.s("environment"))
}

fn lines(items: Vec<String>, cx: &Context<Studio>) -> AnyElement {
    stack(sp(cx).xxs)
        .children(items.into_iter().map(Text::new))
        .into_any_element()
}

pub fn render(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let report = s.with(Req::Security {}, cx, |s, r, cx| {
        let mut parts: Vec<AnyElement> = vec![ui::section("Findings", None, cx)];
        parts.push(
            ui::row(sp.xs)
                .child(Text::secondary("Review them, import credentials or mark false positives from"))
                .child(Button::new("to-discovery", "Discovery").link().on_click(Studio::link(cx, "discovery")))
                .into_any_element(),
        );
        let findings = r.list("findings");
        if findings.is_empty() {
            parts.push(Text::secondary("No open findings.").into_any_element());
        } else {
            let rows: Vec<(Vec<ui::Cell>, Option<String>)> = findings
                .iter()
                .map(|f| {
                    let line = f["line"].as_u64().map(|n| format!(":{n}")).unwrap_or_default();
                    let msg = match f.opt("detector") {
                        Some(d) => format!("{} · detector: {d}", f.s("message")),
                        None => f.s("message"),
                    };
                    (
                        vec![bdg(f.s("severity")), t(msg), mono(format!("{}{line}", forms::short_path(&f.s("file")))), f.opt("name").map(t).unwrap_or(dim("—"))],
                        f.opt("name").map(|n| format!("secrets/var:{n}")),
                    )
                })
                .collect();
            let table = s.table("sec-findings", crate::app::sig(&r["findings"]), move || ui::Rows::new(&[("Severity", 100.), ("Finding", 420.), ("Where", 300.), ("Variable", 180.)], rows), window, cx);
            parts.push(ui::data_table(&table, 10, cx));
        }

        parts.push(ui::section("The same value under different names", None, cx));
        let dups = r.list("duplicates");
        parts.push(if dups.is_empty() {
            Text::secondary("No duplicated values.").into_any_element()
        } else {
            lines(
                dups.iter()
                    .map(|d| {
                        let ps = strs(d, "projects");
                        format!("{}  —  in {} · {} places", few(&strs(d, "names"), 6), if ps.is_empty() { "unassigned files".into() } else { few(&ps, 6) }, d.list("locations").len())
                    })
                    .collect(),
                cx,
            )
        });

        parts.push(ui::section("The same value in production and outside it", None, cx));
        parts.push(Text::secondary("Informational. A production credential that also works in development widens who can use it. AEGIS does not split or rotate it for you: decide per credential.").into_any_element());
        let shared = r.list("shared_across_environments");
        parts.push(if shared.is_empty() {
            Text::secondary("No value is shared between production and other environments.").into_any_element()
        } else {
            stack(sp.xxs)
                .children(shared.iter().map(|g| {
                    let prod: Vec<String> = g.list("production").iter().map(place).collect();
                    let other: Vec<String> = g.list("non_production").iter().map(place).collect();
                    ui::row(sp.sm).child(Badge::new("shared").status(Status::Warning)).child(Text::mono(few(&prod, 3))).child(Text::secondary("also in")).child(Text::mono(few(&other, 3)))
                }))
                .into_any_element()
        });

        let refdups = r.list("ref_duplicates");
        if !refdups.is_empty() {
            parts.push(ui::section("References holding the same value", None, cx));
            parts.push(lines(refdups.iter().map(|d| few(&strs(d, "refs"), 4)).collect(), cx));
        }
        let conflicts = r.list("conflicts");
        if !conflicts.is_empty() {
            parts.push(ui::section("Conflicting values for one name", None, cx));
            parts.push(lines(conflicts.iter().map(|c| format!("{} has {} different values in {} ({})", c.s("name"), c.n("distinct_values"), c.s("project"), c.s("environment"))).collect(), cx));
        }
        let broken = r.list("broken_refs");
        if !broken.is_empty() {
            parts.push(ui::section("Manifest references that point nowhere", None, cx));
            parts.push(lines(broken.iter().map(|b| format!("{} · {} ({}) → {}", b.s("project"), b.s("key"), b.s("environment"), b.s("ref"))).collect(), cx));
        }
        let plain = strs(r, "unencrypted_files");
        if !plain.is_empty() {
            parts.push(ui::section("Credential files in plaintext", None, cx));
            parts.push(lines(plain.iter().map(|f| forms::short_path(f)).collect(), cx));
        }
        stack(sp.md).children(parts).into_any_element()
    });

    // Activity
    let chain = s.with(Req::AuditVerify {}, cx, |_, c, _| {
        if c.b("valid") {
            Banner::new(
                Status::Success,
                format!(
                    "Audit log intact: {} events, hash chain verified.",
                    c.n("events")
                ),
            )
            .into_any_element()
        } else {
            Banner::new(
                Status::Danger,
                format!(
                    "Audit log was modified near event {}.",
                    c.n("first_broken_id")
                ),
            )
            .into_any_element()
        }
    });
    // Filter chips: the actions present in the recent log, most frequent first.
    let mut chips = ui::row(sp.xs).child(
        Chip::new("aud-all", "All")
            .selected(s.view.audit_action.is_none())
            .on_click(Studio::click(cx, |s, _, cx| {
                s.view.audit_action = None;
                cx.notify();
            })),
    );
    if let Some(all) = s.cached(&Req::Audit { action: None }) {
        let mut counts: Vec<(String, usize)> = vec![];
        for e in items(&all) {
            let a = e.s("action");
            match counts.iter_mut().find(|(x, _)| *x == a) {
                Some((_, n)) => *n += 1,
                None => counts.push((a, 1)),
            }
        }
        counts.sort_by_key(|c| std::cmp::Reverse(c.1));
        for (a, _) in counts.into_iter().take(8) {
            let sel = s.view.audit_action.as_deref() == Some(a.as_str());
            let a2 = a.clone();
            chips = chips.child(
                Chip::new(SharedString::from(format!("aud-{a}")), a)
                    .selected(sel)
                    .on_click(Studio::click(cx, move |s, _, cx| {
                        s.view.audit_action = Some(a2.clone());
                        cx.notify();
                    })),
            );
        }
    } else {
        let _ = s.data(Req::Audit { action: None }, cx);
    }
    let action = s.view.audit_action.clone();
    let audit = s.with(
        Req::Audit {
            action: action.clone(),
        },
        cx,
        |s, v, cx| {
            let rows: Vec<(Vec<ui::Cell>, Option<String>)> = items(v)
                .iter()
                .map(|e| {
                    let via = e["details"]
                        .opt("via")
                        .map(|x| format!(" · {x}"))
                        .unwrap_or_default();
                    (
                        vec![
                            dim(ui::when(&e.s("ts"))),
                            t(format!("{} ({}{via})", e.s("actor"), e.s("actor_kind"))),
                            mono(e.s("action")),
                            mono(e.opt("target").unwrap_or("—".into())),
                            bdg(e.s("outcome")),
                        ],
                        None,
                    )
                })
                .collect();
            let table = s.table(
                "audit",
                crate::app::sig(v),
                move || {
                    ui::Rows::new(
                        &[
                            ("When", 170.),
                            ("Who", 240.),
                            ("Action", 180.),
                            ("Target", 320.),
                            ("Outcome", 100.),
                        ],
                        rows,
                    )
                },
                window,
                cx,
            );
            ui::data_table(&table, 14, cx)
        },
    );
    ui::page(
        "Security audit",
        Some("What could leak, what is copied, and what happened. Findings name files and lines, never values.".into()),
        vec![report, ui::section("Activity", None, cx), chain, chips.into_any_element(), audit],
        cx,
    )
}
