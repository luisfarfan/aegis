//! Secrets (P-18 … P-24): the reference list and shares, one reference's facts, impact,
//! versions, value actions, destinations and deletion, and a variable's occurrences.
//!
//! Values stay sealed. A value appears only after the owner asks and confirms, inline in
//! its page for 30 s ([`crate::sheets::reveal`]); copy goes from the core to the clipboard.

use crate::app::{Slot, Studio};
use crate::sheets;
use crate::ui::{self, dim, mono, sp, stack, t};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, Route, forms};
use prism_ui::gpui::{
    AnyElement, AppContext as _, Context, Entity, IntoElement, ParentElement, SharedString, Styled,
    Window, div, px,
};
use prism_ui::kit::{InputEvent, InputState};
use prism_ui::prelude::*;
use serde_json::Value;

pub fn render(
    s: &mut Studio,
    p: Option<&str>,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    match p {
        None => list(s, window, cx),
        Some(v) if v.starts_with("var:") => variable(s, v[4..].to_string(), cx),
        Some(r) => detail(s, r.to_string(), window, cx),
    }
}

fn kind_label(t: &str) -> String {
    if t.is_empty() {
        "generic".into()
    } else {
        t.replace('_', " ")
    }
}

fn filter_input(
    s: &mut Studio,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> Entity<InputState> {
    if let Some(i) = &s.view.secrets_filter {
        return i.clone();
    }
    let i = cx.new(|cx| InputState::new(window, cx).placeholder("Filter references"));
    cx.subscribe_in(&i, window, |_, _, ev: &InputEvent, _, cx| {
        if let InputEvent::Change = ev {
            cx.notify();
        }
    })
    .detach();
    s.view.secrets_filter = Some(i.clone());
    i
}

// ---------------------------------------------------------------- list

fn list(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    // The link and destination sheets read providers from the cache: warm it.
    let _ = s.data(Req::Providers {}, cx);
    let filter = filter_input(s, window, cx);
    let needle = filter.read(cx).value().trim().to_lowercase();
    let actions = ui::row(sp.sm)
        .child(
            Button::new("share-ns", "Share a namespace…")
                .ghost()
                .icon(IconName::Share2)
                .on_click(Studio::click(cx, |_, w, cx| sheets::share::open(w, cx))),
        )
        .child(
            Button::new("link-item", "Link a provider item…")
                .ghost()
                .icon(IconName::Link)
                .on_click(Studio::click(cx, sheets::link::open)),
        )
        .child(
            Button::new("new-secret", "New secret…")
                .primary()
                .icon(IconName::Plus)
                .on_click(Studio::click(cx, |s, w, cx| {
                    sheets::put::open(s, None, w, cx)
                })),
        );
    let body = s.with(Req::Secrets { provider: None }, cx, move |s, v, cx| {
        let all = items(v);
        let refs: Vec<&Value> = all.iter().filter(|x| x.s("ref").starts_with("aegis://") && (needle.is_empty() || x.s("ref").to_lowercase().contains(&needle))).collect();
        let remote = all.iter().filter(|x| !x.s("ref").starts_with("aegis://")).count();
        if refs.is_empty() && needle.is_empty() {
            return ui::empty(IconName::KeyRound, "No references yet", "Import a dotenv file from Discovery or a project page, or link an item a provider holds.");
        }
        let rows: Vec<(Vec<ui::Cell>, Option<String>)> = refs
            .iter()
            .map(|x| {
                let source = if x.s("provider") == "aegis-vault" {
                    "vault".to_string()
                } else {
                    format!("{} · {}", x.s("provider"), if x.s("external_id").starts_with("lease:") { "dynamic" } else { "linked" })
                };
                (
                    vec![
                        mono(x.s("ref")),
                        t(x.s("environment")),
                        dim(source),
                        t(kind_label(&x.s("secret_type"))),
                        ui::bdg(x.s("classification")),
                        ui::Cell::Sealed,
                        t(x.opt("current_version").unwrap_or("—".into())),
                    ],
                    Some(format!("secrets/{}", x.s("ref"))),
                )
            })
            .collect();
        let count = rows.len();
        let mut h = std::hash::DefaultHasher::new();
        std::hash::Hash::hash(&(crate::app::sig(v), &needle), &mut h);
        let table = s.table("secrets", std::hash::Hasher::finish(&h), move || {
            ui::Rows::new(&[("Reference", 340.), ("Environment", 120.), ("Source", 160.), ("Type", 130.), ("Classification", 130.), ("Value", 110.), ("Version", 80.)], rows)
        }, window, cx);
        stack(sp.sm)
            .child(ui::data_table(&table, 14, cx))
            .child(Text::caption(format!("{count} references · {remote} provider items listed as metadata · double-click a reference to open it.")))
            .into_any_element()
    });
    let shares = s.with(Req::Shares {}, cx, |_, v, cx| {
        let list = items(v);
        if list.is_empty() {
            return Text::secondary("No namespace is shared.").into_any_element();
        }
        stack(sp.xxs)
            .children(list.iter().map(|sh| {
                let (ns, pr) = (sh.s("namespace"), sh.s("project"));
                let (ns2, pr2) = (ns.clone(), pr.clone());
                div()
                    .flex()
                    .items_center()
                    .gap(px(sp.md))
                    .py(px(sp.xxs))
                    .child(div().w(px(sp.xxxl * 4.)).child(Text::new(ns.clone()).weight(prism_ui::tokens::Weight::MEDIUM)))
                    .child(div().w(px(sp.xxxl * 4.)).child(Text::secondary(pr.clone())))
                    .child(div().flex_1().child(Text::caption(format!("since {}", ui::when(&sh.s("granted_at"))))))
                    .child(Button::new(SharedString::from(format!("unshare-{ns}-{pr}")), "Withdraw").ghost().small().destructive().on_click(Studio::click(cx, move |s, w, cx| {
                        s.confirm_act(crate::app::Ask { title: ("Withdraw this share?").into(), consequence: (format!("Runs of {pr2} will no longer receive references of {ns2}. Agent profiles that use them stop working until you share again.")).into(), button: ("Withdraw").into(), destructive: true }, Req::Unshare { namespace: ns2.clone(), project: pr2.clone() }, "Share withdrawn.", |_, _, _, _| {}, w, cx)
                    })))
            }))
            .into_any_element()
    });
    let _ = s;
    ui::page(
        "Secrets",
        Some("References stored in the vault or linked to a provider. Values stay sealed: agents never receive them, and Studio shows or copies one only when you ask and confirm.".into()),
        vec![
            actions.into_any_element(),
            div().w(px(sp.xxxl * 8.)).child(prism_ui::kit::Input::new(&filter).cleanable(true)).into_any_element(),
            body,
            ui::section("Namespaces shared with other projects", None, cx),
            Text::secondary("A project's manifest may use references of its own namespace only, unless you share another namespace with it.").into_any_element(),
            shares,
        ],
        cx,
    )
}

// ---------------------------------------------------------------- detail

fn detail(
    s: &mut Studio,
    reference: String,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let req = Req::Describe {
        target: reference.clone(),
    };
    let (mut title, mut lede) = ("Secret".to_string(), None);
    if let Slot::Ready(v) = s.data(req.clone(), cx) {
        title = v["secret"].s("name");
        lede = v["secret"].opt("description").map(SharedString::from);
    }
    let body = s.with(req, cx, move |s, v, cx| {
        detail_body(s, &reference, v, window, cx)
    });
    ui::page(title, lede, vec![body], cx)
}

fn detail_body(
    s: &mut Studio,
    reference: &str,
    v: &Value,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let sec = &v["secret"];
    let r = sec.s("ref");
    let in_vault = sec.s("provider") == "aegis-vault";
    let current = sec["current_version"].as_u64().map(|n| n as u32);
    let impact = s.data(
        Req::Impact {
            reference: reference.to_string(),
        },
        cx,
    );
    let consumers = match &impact {
        Slot::Ready(i) => i.list("consumers").len(),
        _ => 0,
    };
    let mut parts = vec![header_actions(&r, in_vault, cx)];
    // A value the owner asked to see, while it lasts.
    if let Some(shown) = s.reveal.as_ref().filter(|x| x.reference == r) {
        parts.push(revealed(shown, cx));
    }
    parts.push(facts(sec, cx));
    parts.push(ui::section("Who depends on it", None, cx));
    parts.push(dependents(impact, cx));
    parts.extend(plaintext_copies(v, cx));
    let services: Vec<String> = v
        .list("services")
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    if !services.is_empty() {
        parts.push(ui::section("Brokered services", None, cx));
        parts.push(Text::new(services.join(", ")).into_any_element());
    }
    parts.push(ui::section("Versions", None, cx));
    parts.push(versions(v, &r, in_vault, current, cx));
    parts.push(destinations(s, &r, &sec.s("environment"), window, cx));
    parts.extend(delete(v, &r, in_vault, consumers, cx));
    stack(sp.lg).children(parts).into_any_element()
}

/// Back, and for vault values Show, Copy and New value.
fn header_actions(r: &str, in_vault: bool, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let r = r.to_string();
    let mut bar = ui::row(sp.sm).child(
        Button::new("all-secrets", "All secrets")
            .ghost()
            .icon(IconName::ArrowLeft)
            .on_click(Studio::link(cx, "secrets")),
    );
    if in_vault {
        let (r1, r2, r3) = (r.clone(), r.clone(), r.clone());
        bar = bar
            .child(
                Button::new("show", "Show…")
                    .ghost()
                    .icon(IconName::Eye)
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        sheets::reveal::ask(s, r1.clone(), None, w, cx)
                    })),
            )
            .child(
                Button::new("copy", "Copy")
                    .ghost()
                    .icon(IconName::Copy)
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        sheets::reveal::copy(s, r2.clone(), None, w, cx)
                    })),
            )
            .child(
                Button::new("new-value", "New value…")
                    .primary()
                    .icon(IconName::Upload)
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        sheets::put::open(s, Some(r3.clone()), w, cx)
                    })),
            );
    }
    bar.into_any_element()
}

/// Reference, type, provider and the rest; the value itself is sealed.
fn facts(sec: &Value, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let r = sec.s("ref");
    let provider = match sec.opt("external_id") {
        Some(id) => format!("{} · {id}", sec.s("provider")),
        None => sec.s("provider"),
    };
    let tags: Vec<String> = sec
        .list("tags")
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    let mut facts = stack(sp.xs)
        .child(ui::kv("Reference", Text::mono(r.clone()), cx))
        .child(ui::kv(
            "Value",
            ui::row(sp.sm)
                .child(ui::sealed())
                .child(Text::caption("use `aegis run` to inject it into a process")),
            cx,
        ))
        .child(ui::kv(
            "Type",
            Text::new(kind_label(&sec.s("secret_type"))),
            cx,
        ))
        .child(ui::kv("Provider", Text::new(provider), cx))
        .child(ui::kv("Environment", Text::new(sec.s("environment")), cx))
        .child(ui::kv(
            "Classification",
            ui::badge(sec.s("classification")),
            cx,
        ))
        .child(ui::kv("Verification", Text::new(sec.s("verification")), cx));
    if !tags.is_empty() {
        facts = facts.child(ui::kv(
            "Tags",
            ui::row(sp.xs).children(tags.into_iter().map(Badge::new)),
            cx,
        ));
    }
    Card::new("facts").child(facts).into_any_element()
}

/// The projects that consume this reference (the first 12).
fn dependents(impact: Slot, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    match impact {
        Slot::Loading => ui::loading(cx),
        Slot::Failed(e) => ui::failed(&e),
        Slot::Ready(i) if i.list("consumers").is_empty() => {
            Text::secondary("No project consumes this reference yet.").into_any_element()
        }
        Slot::Ready(i) => stack(sp.xxs)
            .children(i.list("consumers").iter().take(12).map(|c| {
                let rel = match c.s("relation").as_str() {
                    "binds" => "bound in its manifest".to_string(),
                    "holds_copy" => "keeps a plaintext copy".to_string(),
                    o => o.to_string(),
                };
                let inferred = if c.s("confidence") == "inferred" {
                    " (inferred)"
                } else {
                    ""
                };
                ui::row(sp.sm)
                    .child(Text::new(c.s("project")).weight(prism_ui::tokens::Weight::SEMIBOLD))
                    .child(Text::secondary(format!("{rel}{inferred}")))
            }))
            .children((i.list("consumers").len() > 12).then(|| {
                Text::caption(format!(
                    "and {} more; the dependency graph shows them all.",
                    i.list("consumers").len() - 12
                ))
            }))
            .into_any_element(),
    }
}

/// Files that still hold the same value in plaintext.
fn plaintext_copies(v: &Value, cx: &mut Context<Studio>) -> Vec<AnyElement> {
    let sp = sp(cx);
    let mut parts = vec![];
    let copies = v.list("same_value_locations");
    if !copies.is_empty() {
        parts.push(ui::section("Plaintext copies still on disk", None, cx));
        parts.push(
            Banner::new(
                Status::Warning,
                "The same value is still written in these files",
            )
            .message("Remove them once projects use `aegis run`.")
            .into_any_element(),
        );
        parts.push(
            stack(sp.xxs)
                .children(copies.iter().take(12).map(|l| {
                    let line = l["line"]
                        .as_u64()
                        .map(|n| format!(":{n}"))
                        .unwrap_or_default();
                    ui::row(sp.sm)
                        .child(Text::mono(format!(
                            "{}{line}",
                            forms::short_path(&l.s("file"))
                        )))
                        .child(Text::secondary(format!("as {}", l.s("name"))))
                }))
                .children(
                    (copies.len() > 12)
                        .then(|| Text::caption(format!("and {} more files.", copies.len() - 12))),
                )
                .into_any_element(),
        );
    }

    parts
}

/// Every version, with Show, Copy and Restore for vault values.
fn versions(
    v: &Value,
    r: &str,
    in_vault: bool,
    current: Option<u32>,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let r = r.to_string();
    stack(sp.xxs)
            .children(v.list("versions").iter().map(|ver| {
                let n = ver["version"].as_u64().unwrap_or(0) as u32;
                let src = ver.s("source");
                let src = if let Some(p) = src.strip_prefix("import:") {
                    format!("imported from {}", forms::short_path(p))
                } else if let Some(p) = src.strip_prefix("rollback:") {
                    format!("restored from version {p}")
                } else {
                    src
                };
                let mut row = div()
                    .flex()
                    .items_center()
                    .gap(px(sp.md))
                    .py(px(sp.xxs))
                    .child(div().w(px(sp.xxxl * 2.)).child(ui::row(sp.xs).child(Text::new(n.to_string()).weight(prism_ui::tokens::Weight::MEDIUM)).children((Some(n) == current).then(|| Badge::new("current").status(Status::Success)))))
                    .child(div().w(px(sp.xxxl * 4.)).child(Text::secondary(ui::when(&ver.s("created_at")))))
                    .child(div().flex_1().min_w_0().child(Text::secondary(src).truncate()))
                    .child(div().w(px(sp.xxxl * 2.5)).child(ui::sealed()));
                if in_vault {
                    let (r1, r2, r3) = (r.clone(), r.clone(), r.clone());
                    let next = current.unwrap_or(0) + 1;
                    row = row
                        .child(Button::new(SharedString::from(format!("show-{n}")), "Show…").ghost().small().on_click(Studio::click(cx, move |s, w, cx| sheets::reveal::ask(s, r1.clone(), Some(n), w, cx))))
                        .child(Button::new(SharedString::from(format!("copy-{n}")), "Copy").ghost().small().on_click(Studio::click(cx, move |s, w, cx| sheets::reveal::copy(s, r2.clone(), Some(n), w, cx))));
                    if Some(n) != current {
                        row = row.child(Button::new(SharedString::from(format!("restore-{n}")), "Restore").ghost().small().on_click(Studio::click(cx, move |s, w, cx| {
                            s.confirm_act(crate::app::Ask { title: (format!("Restore version {n}?")).into(), consequence: (format!("Its value becomes a new version, {next}. Nothing is deleted: you can go back the same way.")).into(), button: ("Restore").into(), destructive: false }, Req::SecretRollback { reference: r3.clone(), to: n }, format!("Version {n} restored."), |_, _, _, _| {}, w, cx)
                        })));
                    }
                }
                row
            }))
            .into_any_element()
}

/// What deleting removes, and Delete.
fn delete(
    v: &Value,
    r: &str,
    in_vault: bool,
    consumers: usize,
    cx: &mut Context<Studio>,
) -> Vec<AnyElement> {
    let sp = sp(cx);
    let sec = &v["secret"];
    let nver = v.list("versions").len();
    let what = if in_vault {
        "Deleting removes every stored version from the vault."
    } else {
        "Deleting removes the reference; the provider keeps its item."
    };
    let deps = if consumers > 0 {
        format!(
            " {consumers} project{} still depend on it.",
            if consumers > 1 { "s" } else { "" }
        )
    } else {
        String::new()
    };
    let note = Text::secondary(format!("{what}{deps}")).into_any_element();
    let (r4, prov) = (r.to_string(), sec.s("provider"));
    let button =         ui::row(sp.sm)
            .child(Button::new("delete", "Delete…").destructive().icon(IconName::Trash).on_click(Studio::click(cx, move |s, w, cx| {
                let mut msg = if in_vault { format!("All {nver} versions are overwritten and removed. This cannot be undone unless a backup holds them.") } else { format!("Only the reference goes; the item stays in {prov}.") };
                if consumers > 0 {
                    msg.push_str(" Bindings and brokered services that use it are removed too, and their runs will fail until you bind another reference.");
                }
                s.confirm_act(crate::app::Ask { title: (format!("Delete {r4}?")).into(), consequence: (msg).into(), button: ("Delete permanently").into(), destructive: true }, Req::SecretDelete { reference: r4.clone(), force: consumers > 0 }, format!("{r4} deleted."), |s, _, _, cx| s.go(Route::Secrets(None), cx), w, cx)
            })))
            .into_any_element();
    vec![ui::section("Delete", None, cx), note, button]
}

/// The revealed value, its countdown and Hide.
fn revealed(shown: &sheets::reveal::Shown, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let title = match shown.version {
        Some(v) => format!("Value of version {v}"),
        None => "Current value".to_string(),
    };
    let body = match &shown.value {
        // The text is laid out from this borrow; GPUI keeps a shaped copy for the frame.
        Ok(val) => stack(sp.sm)
            .child(
                div()
                    .id("revealed")
                    .p(px(sp.md))
                    .rounded(px(cx.prism().tokens().geometry.radius_md))
                    .bg(cx.prism().colors().surface_sunken.hsla())
                    .child(Text::mono(val.expose_secret().to_string())),
            )
            .child(Text::caption(format!(
                "Hidden in {} s · Esc hides it now.",
                shown.left()
            )))
            .into_any_element(),
        Err(e) => Banner::new(Status::Warning, "Not shown")
            .message(e.clone())
            .into_any_element(),
    };
    Card::new("revealed-card")
        .title(title)
        .child(
            stack(sp.sm).child(body).child(
                ui::row(sp.sm).child(
                    Button::new("hide", "Hide")
                        .outline()
                        .icon(IconName::EyeOff)
                        .on_click(Studio::click(cx, |s, _, cx| {
                            s.reveal = None;
                            cx.notify();
                        })),
                ),
            ),
        )
        .into_any_element()
}

const STATE_LABEL: &[(&str, &str)] = &[
    ("in_sync", "in sync"),
    ("drift", "out of date"),
    ("missing", "not there yet"),
    ("unknown", "pushed (cannot be verified)"),
    ("conflict", "changed upstream"),
    ("error", "error"),
];

fn destinations(
    s: &mut Studio,
    reference: &str,
    environment: &str,
    _window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let plan = s.view.sync_plan.clone().filter(|p| p.s("for") == reference);
    let list = s.with(Req::Destinations { reference: Some(reference.to_string()), provider: None }, cx, |_, v, cx| {
        let rows = items(v);
        if rows.is_empty() {
            return Text::secondary("Not deployed anywhere yet.").into_any_element();
        }
        stack(sp.xxs)
            .children(rows.iter().map(|d| {
                let (prov, item) = (d.s("provider"), d.s("item"));
                let planned = plan.as_ref().and_then(|p| p["rows"].as_array().and_then(|a| a.iter().find(|x| x.s("provider") == prov && x.s("item") == item)).cloned());
                let state: AnyElement = match &planned {
                    Some(p) => {
                        let st = p.s("state");
                        let label = STATE_LABEL.iter().find(|(k, _)| *k == st).map(|(_, l)| *l).unwrap_or("—");
                        stack(0.).child(ui::badge(label.to_string()).status(ui::tone(&st))).children((!p.s("detail").is_empty()).then(|| Text::caption(p.s("detail")))).into_any_element()
                    }
                    None => Text::secondary(if d.s("status") == "never" { "never pushed".into() } else { d.s("status") }).into_any_element(),
                };
                let (p2, i2) = (prov.clone(), item.clone());
                div()
                    .flex()
                    .items_center()
                    .gap(px(sp.md))
                    .py(px(sp.xxs))
                    .child(div().w(px(sp.xxxl * 3.)).child(Text::new(prov.clone())))
                    .child(div().flex_1().min_w_0().child(Text::mono(item.clone()).truncate()))
                    .child(div().w(px(sp.xxxl * 4.)).child(state))
                    .child(div().w(px(sp.xxxl * 4.)).child(Text::secondary(d.opt("pushed_at").map(|x| ui::when(&x)).unwrap_or("—".into()))))
                    .child(Button::new(SharedString::from(format!("untrack-{prov}-{item}")), "Stop tracking").ghost().small().on_click(Studio::click(cx, move |s, w, cx| {
                        s.confirm_act(crate::app::Ask { title: (format!("Stop tracking {p2}:{i2}?")).into(), consequence: (format!("The value stays in {p2}. AEGIS will no longer report or update it.")).into(), button: ("Stop tracking").into(), destructive: false }, Req::DestRemove { provider: p2.clone(), item: i2.clone() }, "No longer tracked.", |s, _, _, _| s.view.sync_plan = None, w, cx)
                    })))
            }))
            .into_any_element()
    });
    let has_rows = matches!(s.cached(&Req::Destinations { reference: Some(reference.to_string()), provider: None }).as_deref(), Some(v) if !items(v).is_empty());
    let count = |st: &str| {
        plan.as_ref()
            .and_then(|p| {
                p["rows"]
                    .as_array()
                    .map(|a| a.iter().filter(|x| x.s("state") == st).count())
            })
            .unwrap_or(0)
    };
    let needs = count("drift") + count("missing");
    let conflicts = count("conflict");
    let (r1, r2, r3, r4, env) = (
        reference.to_string(),
        reference.to_string(),
        reference.to_string(),
        reference.to_string(),
        environment.to_string(),
    );
    let mut bar = ui::row(sp.sm).child(
        Button::new("add-dest", "Add a destination…")
            .ghost()
            .icon(IconName::Plus)
            .on_click(Studio::click(cx, move |s, w, cx| {
                sheets::dest::open(s, r1.clone(), env.clone(), w, cx)
            })),
    );
    if has_rows {
        bar = bar.child(
            Button::new("check-dest", "Check destinations")
                .ghost()
                .icon(IconName::RefreshCw)
                .on_click(Studio::click(cx, move |s, w, cx| {
                    check(s, r2.clone(), w, cx)
                })),
        );
    }
    if needs > 0 {
        let ask = crate::app::Ask {
            title: "Push this value?".into(),
            consequence: format!("The current value goes to {needs} destination{} that are out of date or missing. In separate-user mode you confirm with Touch ID.", if needs > 1 { "s" } else { "" }).into(),
            button: "Push".into(),
            destructive: false,
        };
        bar = bar
            .child(push_button("push", format!("Push to {needs}"), ask, false, r3, cx).primary());
    }
    if conflicts > 0 {
        let ask = crate::app::Ask {
            title: "Replace values changed upstream?".into(),
            consequence: format!("{conflicts} destination{} a value AEGIS did not push. Replacing it may break whatever set it. Check with its owner first.", if conflicts > 1 { "s hold" } else { " holds" }).into(),
            button: "Replace".into(),
            destructive: true,
        };
        bar = bar.child(
            push_button(
                "overwrite",
                format!("Replace {conflicts} changed upstream"),
                ask,
                true,
                r4,
                cx,
            )
            .destructive(),
        );
    }
    stack(sp.sm)
        .child(ui::section("Destinations", None, cx))
        .child(Text::secondary("Stores this value is deployed to. This reference is the source; AEGIS pushes to them only when you say so, and never deletes anything there."))
        .child(list)
        .child(bar)
        .into_any_element()
}

/// A button that pushes `reference` to its destinations after `ask`. With
/// `overwrite_conflicts`, values changed upstream are replaced too.
fn push_button(
    id: &'static str,
    label: String,
    ask: crate::app::Ask,
    overwrite_conflicts: bool,
    reference: String,
    cx: &mut Context<Studio>,
) -> Button {
    let ask = std::rc::Rc::new(ask);
    Button::new(id, label).on_click(Studio::click(cx, move |s, w, cx| {
        let r = reference.clone();
        s.confirm_act(
            (*ask).clone(),
            Req::SyncApply {
                reference: Some(r.clone()),
                provider: None,
                overwrite_conflicts,
            },
            "",
            move |s, out, w, cx| applied(s, r.clone(), out, w, cx),
            w,
            cx,
        )
    }))
}

fn check(s: &mut Studio, reference: String, w: &mut Window, cx: &mut Context<Studio>) {
    let r = reference.clone();
    s.act(
        "Checking destinations",
        Req::SyncPlan {
            reference: Some(reference),
            provider: None,
        },
        "",
        move |s, v, _, _| s.view.sync_plan = Some(serde_json::json!({ "for": r, "rows": v })),
        w,
        cx,
    );
}

fn applied(
    s: &mut Studio,
    reference: String,
    out: Value,
    w: &mut Window,
    cx: &mut Context<Studio>,
) {
    let n = |o: &str| items(&out).iter().filter(|x| x.s("outcome") == o).count();
    toast(
        w,
        cx,
        Status::Success,
        format!(
            "{} pushed, {} skipped, {} failed.",
            n("pushed"),
            n("skipped"),
            n("error")
        ),
        None,
    );
    // `act` finished and released `busy`; check again so the states are current.
    cx.defer_in(w, move |s, w, cx| check(s, reference, w, cx));
    let _ = s;
}

// ---------------------------------------------------------------- variable

fn variable(s: &mut Studio, name: String, cx: &mut Context<Studio>) -> AnyElement {
    let req = Req::Describe {
        target: name.clone(),
    };
    let mut lede = None;
    if let Slot::Ready(v) = s.data(req.clone(), cx) {
        lede = Some(SharedString::from(format!(
            "Seen {} times in {} projects, with {} distinct values.",
            v.list("occurrences").len(),
            v.list("projects").len(),
            v.n("distinct_values")
        )));
    }
    let body = s.with(req, cx, |_, v, cx| {
        let sp = sp(cx);
        let mut parts: Vec<AnyElement> = vec![ui::row(sp.sm).child(Button::new("back", "Back").ghost().icon(IconName::ArrowLeft).on_click(Studio::click(cx, |s, w, cx| s.back_now(w, cx)))).into_any_element()];
        if let Some(note) = v.opt("note") {
            parts.push(Banner::new(Status::Warning, note).into_any_element());
        }
        let secrets = v.list("secrets");
        if !secrets.is_empty() {
            parts.push(ui::section("Matching references", None, cx));
            parts.push(
                stack(sp.xxs)
                    .children(secrets.iter().map(|x| Button::new(SharedString::from(format!("m-{}", x.s("ref"))), x.s("ref")).link().on_click(Studio::link(cx, format!("secrets/{}", x.s("ref"))))))
                    .into_any_element(),
            );
        }
        parts.push(ui::section("Where it appears", None, cx));
        parts.push(
            stack(sp.xxs)
                .children(v.list("occurrences").iter().map(|o| {
                    let line = o["line"].as_u64().map(|n| format!(":{n}")).unwrap_or_default();
                    let value: AnyElement = if o.s("role") == "definition" {
                        ui::row(sp.xs).child(ui::sealed()).children(o.opt("value_group").map(|g| Text::caption(format!("group {}", &g[..g.len().min(4)])))).into_any_element()
                    } else {
                        Text::secondary("—").into_any_element()
                    };
                    div()
                        .flex()
                        .items_center()
                        .gap(px(sp.md))
                        .py(px(sp.xxs))
                        .child(div().w(px(sp.xxxl * 3.)).child(Text::new(o.opt("project").unwrap_or("—".into()))))
                        .child(div().flex_1().min_w_0().child(Text::mono(format!("{}{line}", forms::short_path(&o.s("file")))).truncate()))
                        .child(div().w(px(sp.xxxl * 2.)).child(Text::secondary(o.s("role"))))
                        .child(div().w(px(sp.xxxl * 2.)).child(Text::secondary(o.opt("environment").unwrap_or("—".into()))))
                        .child(div().w(px(sp.xxxl * 3.)).child(value))
                }))
                .into_any_element(),
        );
        parts.push(Text::caption("Rows with the same group hold the same value; the value itself is never shown here.").into_any_element());
        stack(sp.lg).children(parts).into_any_element()
    });
    ui::page(name, lede, vec![body], cx)
}
