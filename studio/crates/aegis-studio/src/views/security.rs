//! Security audit (P-30, P-31): findings, duplicated and shared values, conflicts, broken
//! references, plaintext credential files, and the audit log with its hash chain. Names,
//! files and lines only, never values.

use crate::app::{Slot, Studio};
use crate::ui::{self, Col, dim, mono, sp, stack, strs, t};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Window};
use prism_ui::prelude::*;
use serde_json::Value;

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

/// Problems of one sort: what, where, and a fact at the end.
fn problems(
    id: &'static str,
    title: &'static str,
    why: &'static str,
    icon: IconName,
    rows: Vec<(String, String, String)>,
) -> Option<AnyElement> {
    if rows.is_empty() {
        return None;
    }
    let rows = rows.into_iter().map(|(what, place, fact)| {
        let row = ListRow::new(what).icon(icon);
        let row = if place.is_empty() {
            row
        } else {
            row.subtitle(place)
        };
        if fact.is_empty() {
            row
        } else {
            row.trailing(Text::secondary(fact))
        }
    });
    Some(
        Section::new(title)
            .description(why)
            .child(List::new(id, title).rows(rows))
            .into_any_element(),
    )
}

pub fn render(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let report = s.with(Req::Security {}, cx, |s, r, cx| report(s, r, window, cx));
    let log = activity(s, window, cx);
    ui::page(s, "Security audit")
        .description(
            "What could leak, what is copied and what happened. Names and places, never values.",
        )
        .action(
            Button::new("to-discovery", "Review findings")
                .primary()
                .on_click(Studio::link(cx, "discovery")),
        )
        .child(report)
        .child(log)
        .into_any_element()
}

fn report(s: &mut Studio, r: &Value, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let mut parts = vec![findings(s, r, window, cx)];
    let broken = r.list("broken_refs").iter().map(|b| {
        let place = format!("{}, {}: {}", b.s("project"), b.s("environment"), b.s("ref"));
        (b.s("key"), place, String::new())
    });
    parts.extend(problems(
        "broken",
        "References that point nowhere",
        "Runs that need them fail.",
        IconName::Unlink,
        broken.collect(),
    ));
    let plain = strs(r, "unencrypted_files");
    parts.extend(problems(
        "plain",
        "Credential files in plaintext",
        "Anyone who can read the file has the values.",
        IconName::FileExclamationPoint,
        plain
            .iter()
            .map(|f| (forms::short_path(f), String::new(), String::new()))
            .collect(),
    ));
    let duplicates = r.list("duplicates").iter().map(|d| {
        let projects = strs(d, "projects");
        let place = if projects.is_empty() {
            "In files of no project".to_string()
        } else {
            format!("In {}", few(&projects, 6))
        };
        let places = ui::plural(d.list("locations").len(), "place");
        (few(&strs(d, "names"), 6), place, places)
    });
    parts.extend(problems(
        "duplicates",
        "One value, several names",
        "Rotating one name leaves the others with the old value.",
        IconName::Copy,
        duplicates.collect(),
    ));
    let shared = r.list("shared_across_environments").iter().map(|g| {
        let at = |k: &str| few(&g.list(k).iter().map(place).collect::<Vec<_>>(), 3);
        let also = format!("Also in {}", at("non_production"));
        (at("production"), also, String::new())
    });
    parts.extend(problems(
        "shared",
        "Production values used elsewhere",
        "A production credential that also works in development widens who can use it.",
        IconName::Share2,
        shared.collect(),
    ));
    let same = r
        .list("ref_duplicates")
        .iter()
        .map(|d| (few(&strs(d, "refs"), 4), String::new(), String::new()));
    parts.extend(problems(
        "same",
        "References with the same value",
        "One of them may be enough.",
        IconName::KeyRound,
        same.collect(),
    ));
    let conflicts = r.list("conflicts").iter().map(|c| {
        let place = format!("{}, {}", c.s("project"), c.s("environment"));
        let values = ui::plural(c.n("distinct_values").max(0) as usize, "value");
        (c.s("name"), place, values)
    });
    parts.extend(problems(
        "conflicts",
        "One name, different values",
        "Which one a process gets depends on the file it reads.",
        IconName::Variable,
        conflicts.collect(),
    ));
    stack(sp(cx).xl).children(parts).into_any_element()
}

fn findings(
    s: &mut Studio,
    r: &Value,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let section = Section::new("Open findings");
    let list = r.list("findings");
    if list.is_empty() {
        return section
            .child(ui::none("None. Run a scan to look again."))
            .into_any_element();
    }
    let rows: Vec<(Vec<ui::Cell>, Option<String>)> = list
        .iter()
        .map(|f| {
            (
                vec![
                    ui::st(f.s("severity")),
                    t(f.s("message")),
                    mono(f.s("name")),
                    dim(ui::tail(&ui::at_line(
                        &forms::short_path(&f.s("file")),
                        &f["line"],
                    ))),
                    dim(ui::label(&f.s("detector"))),
                ],
                f.opt("name").map(|n| format!("secrets/var:{n}")),
            )
        })
        .collect();
    let columns = [
        Col::fixed("Severity", 100.),
        Col::grow("Finding", 1.),
        Col::grow("Variable", 0.4).from(640.),
        Col::grow("Where", 1.),
        Col::fixed("Found by", 100.).from(960.),
    ];
    let table = s.table(
        "sec-findings",
        crate::app::sig(&r["findings"]),
        move || ui::Rows::new(columns, rows),
        window,
        cx,
    );
    section
        .child(ui::data_table(&table, "Open findings", 10, cx))
        .into_any_element()
}

/// The audit log, its integrity and a filter by action.
fn activity(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let mut section = Section::new("Activity");
    match s.data(Req::AuditVerify {}, cx) {
        Slot::Ready(c) if c.b("valid") => {
            section = section.description(format!(
                "{} events. The log is intact: its hash chain was verified.",
                ui::number(c.n("events"))
            ));
        }
        Slot::Ready(c) => {
            section = section.child(
                Banner::new(
                    Status::Danger,
                    format!(
                        "The audit log was modified near event {}",
                        c.n("first_broken_id")
                    ),
                )
                .message("Events after it cannot be trusted."),
            );
        }
        Slot::Failed(e) => section = section.child(ui::failed(&e, cx)),
        Slot::Loading => {}
    }
    // The actions present in the recent log, most frequent first.
    let mut actions: Vec<(String, usize)> = vec![];
    if let Slot::Ready(all) = s.data(Req::Audit { action: None }, cx) {
        for e in items(&all) {
            let a = e.s("action");
            match actions.iter_mut().find(|(x, _)| *x == a) {
                Some((_, n)) => *n += 1,
                None => actions.push((a, 1)),
            }
        }
    }
    actions.sort_by_key(|c| std::cmp::Reverse(c.1));
    let actions: Vec<String> = actions.into_iter().map(|(a, _)| a).take(12).collect();
    let action = s.view.audit_action.clone();
    if !actions.is_empty() {
        let selected = action
            .as_ref()
            .and_then(|a| actions.iter().position(|x| x == a))
            .map_or(0, |i| i + 1);
        let mut options = vec!["Every action".to_string()];
        options.extend(actions.iter().map(|a| ui::operation(a)));
        section = section.action(
            Picker::new("audit-action", "Action")
                .value_only()
                .size(ControlSize::Small)
                .options(options)
                .selected(selected)
                .on_select(Studio::on(cx, move |s, ix: usize, _, _| {
                    s.view.audit_action = ix.checked_sub(1).and_then(|i| actions.get(i).cloned());
                })),
        );
    }
    let events = s.with(Req::Audit { action }, cx, |s, v, cx| {
        events(s, v, window, cx)
    });
    section.child(events).into_any_element()
}

fn events(s: &mut Studio, v: &Value, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    if items(v).is_empty() {
        return ui::none("Nothing has happened yet.");
    }
    let rows: Vec<(Vec<ui::Cell>, Option<String>)> = items(v)
        .iter()
        .map(|e| {
            let who = match (e.s("actor_kind").as_str(), e.s("actor")) {
                ("owner", _) => "You".to_string(),
                (_, actor) => actor,
            };
            (
                vec![
                    ui::Cell::Time(e.s("ts").into()),
                    ui::strong(who),
                    t(ui::operation(&e.s("action"))),
                    dim(e.s("target")),
                    dim(ui::label(&e["details"].s("via"))),
                    ui::st(e.s("outcome")),
                ],
                None,
            )
        })
        .collect();
    let columns = [
        Col::fixed("When", 110.),
        Col::fixed("Who", 140.),
        Col::fixed("What", 150.),
        Col::grow("Target", 1.),
        Col::fixed("Through", 90.).from(820.),
        Col::fixed("Outcome", 100.),
    ];
    let table = s.table(
        "audit",
        crate::app::sig(v),
        move || ui::Rows::new(columns, rows),
        window,
        cx,
    );
    ui::data_table(&table, "Activity", 14, cx)
}
