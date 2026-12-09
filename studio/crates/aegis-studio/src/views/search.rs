//! Search (P-11) and the hit model shared with the command palette (P-04).

use crate::app::Studio;
use crate::ui::{self, bdg, dim, mono, sp, stack, t};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, Route};
use prism_ui::gpui::{
    AnyElement, AppContext as _, Context, IntoElement, ParentElement, SharedString, Styled, Window,
    div, px,
};
use prism_ui::kit::{DataTable, InputEvent, InputState};
use prism_ui::prelude::*;
use serde_json::Value;

const KINDS: &[(&str, &str)] = &[
    ("", "Everything"),
    ("variable", "Variables"),
    ("secret", "Secrets"),
    ("project", "Projects"),
    ("provider", "Providers"),
    ("service", "Services"),
];

/// Where a hit opens, as in Studio 2.1.0.
pub fn hit_route(h: &Value) -> String {
    let name = h.s("name");
    let first = name.split(' ').next().unwrap_or("").to_string();
    match h.s("kind").as_str() {
        "secret" => format!("secrets/{}", h.s("id")),
        "variable" => format!("secrets/var:{first}"),
        "project" => format!("projects/{}", h.s("id")),
        "provider" => "providers".into(),
        "service" => "agents".into(),
        _ => "search".into(),
    }
}

pub fn hit_name(h: &Value) -> String {
    if h.s("kind") == "secret" {
        h.s("id")
    } else {
        h.s("name").split(' ').next().unwrap_or("").to_string()
    }
}

pub fn hit_label_and_route(h: &Value) -> (String, String) {
    let ctx: Vec<String> = ["project", "environment", "provider"]
        .iter()
        .filter_map(|k| h.opt(k))
        .collect();
    let label = if ctx.is_empty() {
        hit_name(h)
    } else {
        format!("{}  ·  {}", hit_name(h), ctx.join(" · "))
    };
    (label, hit_route(h))
}

pub fn hit_icon(h: &Value) -> IconName {
    match h.s("kind").as_str() {
        "secret" => IconName::KeyRound,
        "variable" => IconName::Variable,
        "project" => IconName::FolderGit2,
        "provider" => IconName::Plug,
        "service" => IconName::Waypoints,
        _ => IconName::Search,
    }
}

fn input(
    s: &mut Studio,
    q: &str,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> prism_ui::gpui::Entity<InputState> {
    if let Some(i) = &s.view.search_page {
        return i.clone();
    }
    let i = cx.new(|cx| {
        let mut st =
            InputState::new(window, cx).placeholder("DATABASE_URL, stripe, aegis://shop/…");
        st.set_value(q.to_string(), window, cx);
        st
    });
    cx.subscribe_in(&i, window, |s, st, ev: &InputEvent, _, cx| {
        if let InputEvent::PressEnter { .. } = ev {
            let q = st.read(cx).value().trim().to_string();
            s.go(Route::Search(q), cx);
        }
    })
    .detach();
    s.view.search_page = Some(i.clone());
    i
}

pub fn render(
    s: &mut Studio,
    q: &str,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let field = input(s, q, window, cx);
    let kind = s.view.search_kind;
    let bar = ui::row(sp.sm)
        .child(
            div().flex_1().min_w(px(sp.xxxl * 6.)).child(
                prism_ui::kit::Input::new(&field)
                    .prefix(Icon::new(IconName::Search).tone(Tone::Tertiary))
                    .cleanable(true),
            ),
        )
        .child(
            SegmentedControl::new("search-kind")
                .size(ControlSize::Small)
                .options(KINDS.iter().map(|(_, l)| *l))
                .selected(kind)
                .on_select(Studio::on(cx, |s, ix: usize, _, _| s.view.search_kind = ix)),
        )
        .child(
            Button::new("search-go", "Search")
                .primary()
                .on_click(Studio::click(cx, move |s, _, cx| {
                    let q = field.read(cx).value().trim().to_string();
                    s.go(Route::Search(q), cx);
                })),
        );
    let body = if q.trim().is_empty() {
        EmptyState::new(IconName::Search, "Search the inventory")
            .message("Type a name or part of one. Prefixes work: “stri” finds STRIPE_SECRET_KEY. Several words narrow the results: “proxima stripe”. Press ⌘K anywhere to search without leaving the page.")
            .into_any_element()
    } else {
        let req = Req::Search {
            query: q.to_string(),
            kind: Some(KINDS[kind].0.to_string()).filter(|k| !k.is_empty()),
        };
        let q = q.to_string();
        s.with(req, cx, |s, v, cx| results(s, &q, v, window, cx))
    };
    ui::page(
        "Search",
        Some("Every name AEGIS knows: variables in files, secret references, projects, providers and services. Search never looks at values.".into()),
        vec![bar.into_any_element(), body],
        cx,
    )
}

fn results(
    s: &mut Studio,
    q: &str,
    v: &Value,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let hits = items(v);
    if hits.is_empty() {
        return EmptyState::new(IconName::SearchX, format!("No matches for “{q}”"))
            .message(
                "Names are indexed by the last scan: run one from Discovery if the file is new.",
            )
            .action(
                Button::new("to-discovery", "Open Discovery")
                    .on_click(Studio::link(cx, "discovery")),
            )
            .into_any_element();
    }
    let mut counts: Vec<(String, usize)> = vec![];
    for h in hits {
        let k = h.s("kind");
        match counts.iter_mut().find(|(n, _)| *n == k) {
            Some(c) => c.1 += 1,
            None => counts.push((k, 1)),
        }
    }
    let summary = if counts.len() > 1 {
        format!(
            "{} results: {}",
            hits.len(),
            counts
                .iter()
                .map(|(k, n)| format!("{n} {k}{}", if *n == 1 { "" } else { "s" }))
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else {
        format!("{} results", hits.len())
    };
    let sig = crate::app::sig(v);
    let rows = hits.to_vec();
    let table = s.table(
        "search",
        sig,
        move || {
            ui::Rows::new(
                &[
                    ("Kind", 110.),
                    ("Name", 360.),
                    ("Project", 180.),
                    ("Environment", 140.),
                    ("Source", 140.),
                ],
                rows.iter()
                    .map(|h| {
                        let name = if h.s("kind") == "secret" {
                            mono(hit_name(h))
                        } else {
                            t(hit_name(h))
                        };
                        (
                            vec![
                                bdg(h.s("kind")),
                                name,
                                dim(h.opt("project").unwrap_or("—".into())),
                                dim(h.opt("environment").unwrap_or("—".into())),
                                bdg(h.s("provider")),
                            ],
                            Some(hit_route(h)),
                        )
                    })
                    .collect(),
            )
        },
        window,
        cx,
    );
    stack(sp(cx).sm)
        .child(Text::caption(SharedString::from(summary)))
        .child(
            div()
                .h(px(sp(cx).xxxl * 10.))
                .child(DataTable::new(&table).stripe(true)),
        )
        .child(Text::caption("Double-click a row to open it."))
        .into_any_element()
}
