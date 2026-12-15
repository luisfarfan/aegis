//! Secrets (P-18 … P-24): the reference list and shares, one reference's facts, impact,
//! versions, value actions, destinations and deletion, and a variable's occurrences.
//!
//! Values stay sealed. A value appears only after the owner asks and confirms, inline in
//! its page for 30 s ([`crate::sheets::reveal`]); copy goes from the core to the clipboard.

use crate::app::{Slot, Studio};
use crate::sheets;
use crate::ui::{self, Col, dim, sp, stack, strong, t};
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
    match t {
        "" => "Generic".into(),
        "service_account_json" => "Service account".into(),
        t => ui::label(t),
    }
}

/// `aegis://checkout/production/stripe-key` → (`checkout`, `stripe-key`).
fn split(reference: &str) -> (&str, &str) {
    let path = reference.strip_prefix("aegis://").unwrap_or(reference);
    let (namespace, rest) = path.split_once('/').unwrap_or(("", path));
    (
        namespace,
        rest.split_once('/').map_or(rest, |(_, name)| name),
    )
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
    // The link and destination sheets read providers from the cache: warm it.
    let _ = s.data(Req::Providers {}, cx);
    let filter = filter_input(s, window, cx);
    let needle = filter.read(cx).value().trim().to_lowercase();
    let body = s.with(Req::Secrets { provider: None }, cx, move |s, v, cx| {
        table(s, v, &filter, needle, window, cx)
    });
    let shares = s.with(Req::Shares {}, cx, |_, v, cx| shares(items(v), cx));
    ui::page(s, "Secrets")
        .description(
            "Values stay sealed. Agents never receive them, and you see one only when you ask.",
        )
        .action(
            Button::new("link-item", "Link a provider item…")
                .outline()
                .on_click(Studio::click(cx, sheets::link::open)),
        )
        .action(
            Button::new("new-secret", "New secret…")
                .primary()
                .icon(IconName::Plus)
                .on_click(Studio::click(cx, |s, w, cx| {
                    sheets::put::open(s, None, w, cx)
                })),
        )
        .child(body)
        .child(
            Section::new("Shared namespaces")
                .description(
                    "A project uses only its own namespace, unless you share another one with it.",
                )
                .action(
                    Button::new("share-ns", "Share a namespace…")
                        .outline()
                        .small()
                        .on_click(Studio::click(cx, |_, w, cx| sheets::share::open(w, cx))),
                )
                .child(shares),
        )
        .into_any_element()
}

fn table(
    s: &mut Studio,
    v: &Value,
    filter: &Entity<InputState>,
    needle: String,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let all = items(v);
    let stored: Vec<&Value> = all
        .iter()
        .filter(|x| x.s("ref").starts_with("aegis://"))
        .collect();
    let remote = all.len() - stored.len();
    if stored.is_empty() {
        return ui::empty(
            IconName::KeyRound,
            "No secrets yet",
            "Store one here, import a .env file from a project, or link an item a provider holds.",
        )
        .into_any_element();
    }
    let total = stored.len();
    let rows: Vec<(Vec<ui::Cell>, Option<String>)> = stored
        .into_iter()
        .filter(|x| needle.is_empty() || x.s("ref").to_lowercase().contains(&needle))
        .map(|x| {
            let r = x.s("ref");
            let (namespace, name) = split(&r);
            let source = if x.s("provider") == "aegis-vault" {
                "Vault".to_string()
            } else if x.s("external_id").starts_with("lease:") {
                format!("{}, dynamic", x.s("provider"))
            } else {
                x.s("provider")
            };
            (
                vec![
                    strong(name.to_string()),
                    t(namespace.to_string()),
                    t(x.s("environment")),
                    dim(kind_label(&x.s("secret_type"))),
                    dim(source),
                    dim(x.s("classification")),
                    dim(x.opt("current_version").unwrap_or_default()),
                ],
                Some(format!("secrets/{r}")),
            )
        })
        .collect();
    let count = rows.len();
    let mut found = if needle.is_empty() {
        ui::plural(total, "secret")
    } else {
        format!("{count} of {total}")
    };
    if remote > 0 {
        found.push_str(&format!(
            ", {} listed by providers",
            ui::plural(remote, "item")
        ));
    }
    let body = if count == 0 {
        ui::empty(
            IconName::SearchX,
            "No match",
            "No secret has that text in its reference.",
        )
        .into_any_element()
    } else {
        let mut h = std::hash::DefaultHasher::new();
        std::hash::Hash::hash(&(crate::app::sig(v), &needle), &mut h);
        let table = s.table(
            "secrets",
            std::hash::Hasher::finish(&h),
            move || {
                ui::Rows::new(
                    [
                        Col::grow("Name", 2.),
                        Col::grow("Namespace", 1.),
                        Col::fixed("Environment", 120.),
                        Col::fixed("Type", 140.).from(700.),
                        Col::fixed("Source", 150.).from(560.),
                        Col::fixed("Class", 110.).from(1100.),
                        Col::fixed("Version", 84.).from(700.).trailing(),
                    ],
                    rows,
                )
            },
            window,
            cx,
        );
        ui::data_table(&table, "Secrets", 14, cx)
    };
    stack(sp.sm)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(sp.md))
                .child(
                    div().w(px(260.)).child(
                        prism_ui::kit::Input::new(filter)
                            .prefix(Icon::new(IconName::ListFilter).tone(Tone::Tertiary))
                            .cleanable(true),
                    ),
                )
                .child(Text::caption(found)),
        )
        .child(body)
        .into_any_element()
}

/// The namespaces shared with other projects, each with Withdraw.
fn shares(list: &[Value], cx: &mut Context<Studio>) -> AnyElement {
    if list.is_empty() {
        return ui::none("No namespace is shared.");
    }
    Table::new("shares", "Shared namespaces")
        .column(TableColumn::new("Namespace"))
        .column(TableColumn::new("Shared with"))
        .column(TableColumn::new("Since").width(120.))
        .column(TableColumn::new("").width(90.).trailing())
        .rows(list.iter().map(|sh| {
            let (ns, pr) = (sh.s("namespace"), sh.s("project"));
            let id = format!("{ns}-{pr}");
            vec![
                ui::strong_text(ns.clone()).into_any_element(),
                Text::new(pr.clone()).truncate().into_any_element(),
                ui::time(
                    SharedString::from(format!("since-{id}")),
                    &sh.s("granted_at"),
                ),
                Button::new(SharedString::from(format!("unshare-{id}")), "Withdraw")
                    .ghost()
                    .small()
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        let ask = crate::app::Ask {
                            title: "Withdraw this share?".into(),
                            consequence: format!("Runs of {pr} will no longer receive references of {ns}. Agent profiles that use them stop working until you share again.").into(),
                            button: "Withdraw".into(),
                            destructive: true,
                        };
                        let req = Req::Unshare {
                            namespace: ns.clone(),
                            project: pr.clone(),
                        };
                        s.confirm_act(ask, req, "Share withdrawn.", |_, _, _, _| {}, w, cx)
                    }))
                    .into_any_element(),
            ]
        }))
        .into_any_element()
}

// ---------------------------------------------------------------- detail

fn detail(
    s: &mut Studio,
    reference: String,
    _window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let req = Req::Describe {
        target: reference.clone(),
    };
    let found = match s.data(req.clone(), cx) {
        Slot::Ready(v) => Some(v),
        _ => None,
    };
    let body = s.with(req, cx, |s, v, cx| detail_body(s, &reference, v, cx));
    let name = split(&reference).1.to_string();
    let mut page = ui::page(s, name);
    if let Some(v) = found {
        let sec = &v["secret"];
        if let Some(text) = sec.opt("description") {
            page = page.description(text);
        }
        let r = sec.s("ref");
        let in_vault = sec.s("provider") == "aegis-vault";
        let consumers = match s.cached(&Req::Impact { reference }) {
            Some(i) => i.list("consumers").len(),
            None => 0,
        };
        if in_vault {
            let r = r.clone();
            page = page.action(
                Button::new("new-value", "New value…")
                    .primary()
                    .icon(IconName::Upload)
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        sheets::put::open(s, Some(r.clone()), w, cx)
                    })),
            );
        }
        page = page.action(ui::actions(
            "secret-actions",
            vec![delete(&v, &r, in_vault, consumers)],
            cx,
        ));
    }
    page.child(body).into_any_element()
}

fn detail_body(s: &mut Studio, reference: &str, v: &Value, cx: &mut Context<Studio>) -> AnyElement {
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
    let mut parts = vec![];
    // A value the owner asked to see, while it lasts.
    let shown = s.reveal.as_ref().filter(|x| x.reference == r);
    if let Some(shown) = shown {
        parts.push(revealed(shown, cx));
    }
    let shown = shown.is_some();
    parts.push(
        Grid::new("about", 380.)
            .gap(sp(cx).xxl)
            .child(Section::new("Details").child(facts(v, in_vault, shown, cx)))
            .child(Section::new("Used by").child(dependents(impact, cx)))
            .into_any_element(),
    );
    parts.extend(plaintext_copies(v));
    if !v.list("versions").is_empty() {
        parts.push(versions(v, &r, in_vault, current, cx));
    }
    parts.push(destinations(s, &r, &sec.s("environment"), cx));
    stack(sp(cx).xl).children(parts).into_any_element()
}

/// Reference, type, provider and the rest; the value itself is sealed, or
/// `shown` above while the owner looks at it.
fn facts(v: &Value, in_vault: bool, shown: bool, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let sec = &v["secret"];
    let r = sec.s("ref");
    let mut value = if shown {
        ui::row(sp.xs).child(Text::secondary("Shown above"))
    } else {
        ui::row(sp.xs).child(ui::sealed())
    };
    if in_vault {
        let (r1, r2) = (r.clone(), r.clone());
        value = value.child(div().w(px(sp.xs))).when(!shown, |row| {
            row.child(
                Button::new("show", "Show…")
                    .outline()
                    .small()
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        sheets::reveal::ask(s, r1.clone(), None, w, cx)
                    })),
            )
        });
        value = value.child(
            Button::new("copy", "Copy")
                .outline()
                .small()
                .on_click(Studio::click(cx, move |s, w, cx| {
                    sheets::reveal::copy(s, r2.clone(), None, w, cx)
                })),
        );
    }
    let provider = sec.s("provider");
    let mut facts = PropertyList::new()
        .row_with("Value", value)
        .row_with("Reference", Text::mono(r))
        .row("Type", kind_label(&sec.s("secret_type")))
        .row(
            "Stored in",
            if in_vault {
                "Vault on this Mac".to_string()
            } else {
                provider
            },
        );
    if let Some(id) = sec.opt("external_id") {
        facts = facts.row_with("Item", Text::mono(id));
    }
    facts = facts.row("Environment", sec.s("environment"));
    for (label, key) in [
        ("Classification", "classification"),
        ("Verification", "verification"),
    ] {
        if let Some(word) = sec.opt(key) {
            facts = facts.row(label, ui::label(&word));
        }
    }
    let services = ui::strs(v, "services");
    if !services.is_empty() {
        facts = facts.row("Services", services.join(", "));
    }
    let tags = ui::strs(sec, "tags");
    if !tags.is_empty() {
        facts = facts.row_with(
            "Tags",
            ui::row(sp.xs).children(tags.into_iter().map(Badge::new)),
        );
    }
    facts.into_any_element()
}

/// The projects that consume this reference (the first 12).
fn dependents(impact: Slot, cx: &mut Context<Studio>) -> AnyElement {
    let i = match impact {
        Slot::Loading => return ui::loading(cx),
        Slot::Failed(e) => return ui::failed(&e, cx),
        Slot::Ready(i) => i,
    };
    let list = i.list("consumers");
    if list.is_empty() {
        return ui::none("No project uses it yet.");
    }
    stack(sp(cx).sm)
        .child(
            List::new("dependents", "Used by").rows(list.iter().take(12).map(|c| {
                let (what, icon) = match c.s("relation").as_str() {
                    "binds" if c.s("confidence") == "inferred" => (
                        "Reads it, inferred from code".to_string(),
                        IconName::FolderGit2,
                    ),
                    "binds" => ("Bound in its manifest".to_string(), IconName::FolderGit2),
                    "holds_copy" => (
                        "Keeps a plaintext copy".to_string(),
                        IconName::FileExclamationPoint,
                    ),
                    o => (ui::label(o), IconName::FolderGit2),
                };
                ListRow::new(c.s("project")).subtitle(what).icon(icon)
            })),
        )
        .children((list.len() > 12).then(|| {
            Text::caption(format!(
                "And {} more. The dependency graph shows them all.",
                list.len() - 12
            ))
        }))
        .into_any_element()
}

/// Files that still hold the same value in plaintext.
fn plaintext_copies(v: &Value) -> Option<AnyElement> {
    let copies = v.list("same_value_locations");
    if copies.is_empty() {
        return None;
    }
    let list = List::new("copies", "Plaintext copies").rows(copies.iter().take(12).map(|l| {
        ListRow::new(ui::at_line(&forms::short_path(&l.s("file")), &l["line"]))
            .icon(IconName::FileExclamationPoint)
            .trailing(Text::mono(l.s("name")).tone(Tone::Secondary))
    }));
    Some(
        Section::new("Plaintext copies still on disk")
            .description("Anyone who can read these files has the value. Remove it from them once the projects start with aegis run.")
            .child(list)
            .children(
                (copies.len() > 12)
                    .then(|| Text::caption(format!("And {} more files.", copies.len() - 12))),
            )
            .into_any_element(),
    )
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
    let table = Table::new("versions", "Versions")
        .column(TableColumn::new("Version").width(130.))
        .column(TableColumn::new("Origin"))
        .column(TableColumn::new("Stored").width(120.))
        .column(TableColumn::new("").width(36.).trailing())
        .rows(v.list("versions").iter().map(|ver| {
            let n = ver["version"].as_u64().unwrap_or(0) as u32;
            let source = ver.s("source");
            let origin = if let Some(p) = source.strip_prefix("import:") {
                format!("Imported from {}", forms::short_path(p))
            } else if let Some(p) = source.strip_prefix("rollback:") {
                format!("Restored from version {p}")
            } else if source == "owner" {
                "Entered by you".into()
            } else {
                ui::label(&source)
            };
            let menu = if in_vault {
                let (r1, r2) = (r.to_string(), r.to_string());
                let mut items = vec![
                    ui::action("Show…", IconName::Eye, move |s, w, cx| {
                        sheets::reveal::ask(s, r1.clone(), Some(n), w, cx)
                    }),
                    ui::action("Copy", IconName::Copy, move |s, w, cx| {
                        sheets::reveal::copy(s, r2.clone(), Some(n), w, cx)
                    }),
                ];
                if Some(n) != current {
                    items.push(None);
                    items.push(restore(r.to_string(), n, current.unwrap_or(0) + 1));
                }
                ui::actions(("version-actions", n as usize), items, cx).into_any_element()
            } else {
                div().into_any_element()
            };
            vec![
                ui::row(sp.sm)
                    .child(ui::strong_text(n.to_string()))
                    .children((Some(n) == current).then(|| Badge::new("Current")))
                    .into_any_element(),
                ui::quiet(origin),
                ui::time(("stored", n as usize), &ver.s("created_at")),
                menu,
            ]
        }));
    Section::new("Versions").child(table).into_any_element()
}

fn restore(r: String, n: u32, next: u32) -> Option<(SharedString, IconName, ui::Do)> {
    ui::action("Restore…", IconName::RotateCcwClock, move |s, w, cx| {
        let ask = crate::app::Ask {
            title: format!("Restore version {n}?").into(),
            consequence: format!("Its value becomes a new version, {next}. Nothing is deleted: you can go back the same way.").into(),
            button: "Restore".into(),
            destructive: false,
        };
        let req = Req::SecretRollback {
            reference: r.clone(),
            to: n,
        };
        s.confirm_act(
            ask,
            req,
            format!("Version {n} restored."),
            |_, _, _, _| {},
            w,
            cx,
        )
    })
}

/// Delete, with what it removes in the confirmation.
fn delete(
    v: &Value,
    r: &str,
    in_vault: bool,
    consumers: usize,
) -> Option<(SharedString, IconName, ui::Do)> {
    let nver = v.list("versions").len();
    let (r, provider) = (r.to_string(), v["secret"].s("provider"));
    ui::action("Delete…", IconName::Trash, move |s, w, cx| {
        let mut msg = if in_vault {
            format!(
                "All {nver} versions are overwritten and removed. This cannot be undone unless a backup holds them."
            )
        } else {
            format!("Only the reference goes; the item stays in {provider}.")
        };
        if consumers > 0 {
            msg.push_str(&format!(" {} still depend{} on it. Bindings and brokered services that use it are removed too, and their runs will fail until you bind another reference.", ui::plural(consumers, "project"), if consumers == 1 { "s" } else { "" }));
        }
        let ask = crate::app::Ask {
            title: format!("Delete {r}?").into(),
            consequence: msg.into(),
            button: "Delete permanently".into(),
            destructive: true,
        };
        let req = Req::SecretDelete {
            reference: r.clone(),
            force: consumers > 0,
        };
        s.confirm_act(
            ask,
            req,
            format!("{r} deleted."),
            |s, _, _, cx| s.go(Route::Secrets(None), cx),
            w,
            cx,
        )
    })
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
        Ok(val) => div()
            .id("revealed")
            .w_full()
            .p(px(sp.md))
            .rounded(px(cx.prism().tokens().geometry.radius_sm))
            .bg(cx.prism().colors().surface_sunken.hsla())
            .child(Text::mono(val.expose_secret().to_string()))
            .into_any_element(),
        Err(e) => Text::secondary(ui::sentence(e)).into_any_element(),
    };
    let left = match shown.value {
        Ok(_) => format!("Hides in {} s", shown.left()),
        Err(_) => "Not shown".to_string(),
    };
    Card::new("revealed-card")
        .title(title)
        .action(
            ui::row(sp.md).child(Text::caption(left)).child(
                Button::new("hide", "Hide")
                    .outline()
                    .small()
                    .shortcut("esc")
                    .on_click(Studio::click(cx, |s, _, cx| {
                        s.reveal = None;
                        cx.notify();
                    })),
            ),
        )
        .child(body)
        .into_any_element()
}

const STATE_LABEL: &[(&str, &str)] = &[
    ("in_sync", "In sync"),
    ("drift", "Out of date"),
    ("missing", "Not there yet"),
    ("unknown", "Pushed, cannot be verified"),
    ("conflict", "Changed upstream"),
    ("error", "Error"),
];

fn destinations(
    s: &mut Studio,
    reference: &str,
    environment: &str,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let req = Req::Destinations {
        reference: Some(reference.to_string()),
        provider: None,
    };
    let plan = s.view.sync_plan.clone().filter(|p| p.s("for") == reference);
    let list = s.with(req.clone(), cx, |_, v, cx| {
        let rows = items(v);
        if rows.is_empty() {
            ui::none("Not deployed anywhere.")
        } else {
            destination_table(rows, plan.as_ref(), cx)
        }
    });
    let has_rows = s.cached(&req).is_some_and(|v| !items(&v).is_empty());
    let count = |st: &str| {
        plan.as_ref()
            .and_then(|p| p["rows"].as_array())
            .map_or(0, |a| a.iter().filter(|x| x.s("state") == st).count())
    };
    let needs = count("drift") + count("missing");
    let conflicts = count("conflict");
    let (r1, r2, env) = (
        reference.to_string(),
        reference.to_string(),
        environment.to_string(),
    );
    let mut section = Section::new("Destinations").description(
        "Where this value is deployed. AEGIS pushes only when you say so and never deletes there.",
    );
    let mut bar = ui::row(sp.sm);
    if has_rows {
        bar = bar.child(
            Button::new("check-dest", "Check")
                .outline()
                .small()
                .tooltip("Compare each destination with the current value")
                .on_click(Studio::click(cx, move |s, w, cx| {
                    check(s, r2.clone(), w, cx)
                })),
        );
    }
    bar = bar.child(
        Button::new("add-dest", "Add a destination…")
            .outline()
            .small()
            .on_click(Studio::click(cx, move |s, w, cx| {
                sheets::dest::open(s, r1.clone(), env.clone(), w, cx)
            })),
    );
    section = section.action(bar).child(list);
    let mut push = ui::row(sp.sm);
    if needs > 0 {
        let ask = crate::app::Ask {
            title: "Push this value?".into(),
            consequence: format!("The current value goes to {needs} destination{} that are out of date or missing. In separate-user mode you confirm with Touch ID.", if needs > 1 { "s" } else { "" }).into(),
            button: "Push".into(),
            destructive: false,
        };
        let label = format!("Push to {}…", ui::plural(needs, "destination"));
        push =
            push.child(push_button("push", label, ask, false, reference.to_string(), cx).tonal());
    }
    if conflicts > 0 {
        let ask = crate::app::Ask {
            title: "Replace values changed upstream?".into(),
            consequence: format!("{conflicts} destination{} a value AEGIS did not push. Replacing it may break whatever set it. Check with its owner first.", if conflicts > 1 { "s hold" } else { " holds" }).into(),
            button: "Replace".into(),
            destructive: true,
        };
        let label = format!("Replace {conflicts} changed upstream…");
        push = push
            .child(push_button("overwrite", label, ask, true, reference.to_string(), cx).outline());
    }
    if needs + conflicts > 0 {
        section = section.child(push);
    }
    section.into_any_element()
}

/// Where the value is deployed, and, once checked, how each place compares.
fn destination_table(rows: &[Value], plan: Option<&Value>, cx: &mut Context<Studio>) -> AnyElement {
    Table::new("destinations", "Destinations")
        .column(TableColumn::new("Destination"))
        .column(TableColumn::new("State").width(200.))
        .column(TableColumn::new("Pushed").width(100.))
        .column(TableColumn::new("").width(36.).trailing())
        .rows(rows.iter().map(|d| {
            let (prov, item) = (d.s("provider"), d.s("item"));
            let planned = plan.and_then(|p| p["rows"].as_array()).and_then(|a| {
                a.iter()
                    .find(|x| x.s("provider") == prov && x.s("item") == item)
            });
            let state: AnyElement = match planned {
                Some(p) => {
                    let st = p.s("state");
                    let label = STATE_LABEL
                        .iter()
                        .find(|(k, _)| *k == st)
                        .map_or("—", |(_, l)| *l);
                    stack(2.)
                        .items_start()
                        .child(ui::state(&st, label))
                        .children(
                            p.opt("detail")
                                .map(|d| Text::caption(ui::sentence(&d)).truncate()),
                        )
                        .into_any_element()
                }
                None if d.s("status") == "never" => ui::quiet("Never pushed"),
                None => ui::quiet(ui::label(&d.s("status"))),
            };
            let id = format!("{prov}-{item}");
            let (p2, i2) = (prov.clone(), item.clone());
            let untrack = ui::action("Stop tracking…", IconName::Unlink, move |s, w, cx| {
                let ask = crate::app::Ask {
                    title: format!("Stop tracking {p2}:{i2}?").into(),
                    consequence: format!(
                        "The value stays in {p2}. AEGIS will no longer report or update it."
                    )
                    .into(),
                    button: "Stop tracking".into(),
                    destructive: false,
                };
                let req = Req::DestRemove {
                    provider: p2.clone(),
                    item: i2.clone(),
                };
                s.confirm_act(
                    ask,
                    req,
                    "No longer tracked.",
                    |s, _, _, _| s.view.sync_plan = None,
                    w,
                    cx,
                )
            });
            vec![
                ui::two_lines(prov, item),
                state,
                ui::time(
                    SharedString::from(format!("pushed-{id}")),
                    &d.s("pushed_at"),
                ),
                ui::actions(SharedString::from(format!("dest-{id}")), vec![untrack], cx)
                    .into_any_element(),
            ]
        }))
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
    let lede = match s.data(req.clone(), cx) {
        Slot::Ready(v) => Some(format!(
            "Seen {} in {}, with {}.",
            ui::plural(v.list("occurrences").len(), "time"),
            ui::plural(v.list("projects").len(), "project"),
            ui::plural(v.n("distinct_values").max(0) as usize, "different value"),
        )),
        _ => None,
    };
    let body = s.with(req, cx, |_, v, cx| {
        let mut parts: Vec<AnyElement> = vec![];
        if let Some(note) = v.opt("note") {
            parts.push(Banner::new(Status::Warning, note).into_any_element());
        }
        let secrets = v.list("secrets");
        if !secrets.is_empty() {
            let group = secrets.iter().fold(
                SettingsGroup::new("matching", "In the vault or at a provider"),
                |group, x| {
                    let r = x.s("ref");
                    group.row(SettingsRow::new(
                        r.clone(),
                        Button::new(SharedString::from(format!("m-{r}")), "Open")
                            .outline()
                            .small()
                            .accessibility_label(format!("Open {r}"))
                            .on_click(Studio::link(cx, format!("secrets/{r}"))),
                    ))
                },
            );
            parts.push(group.into_any_element());
        }
        parts.push(
            Section::new("Where it appears")
                .description("Places with the same letter hold the same value.")
                .child(occurrences(v.list("occurrences")))
                .into_any_element(),
        );
        stack(sp(cx).xl).children(parts).into_any_element()
    });
    let mut page = ui::page(s, name);
    if let Some(lede) = lede {
        page = page.description(lede);
    }
    page.child(body).into_any_element()
}

/// Each place a name is defined or read. Values that are equal share a letter, never shown.
fn occurrences(list: &[Value]) -> AnyElement {
    let mut groups: Vec<String> = vec![];
    Table::new("occurrences", "Where it appears")
        .column(TableColumn::new("File").grow(2.))
        .column(TableColumn::new("Project"))
        .column(TableColumn::new("Environment").width(110.))
        .column(TableColumn::new("Value").width(90.))
        .rows(list.iter().map(|o| {
            let file = forms::short_path(&o.s("file"));
            let (folder, name) = file.rsplit_once('/').unwrap_or(("", &file));
            let value = if o.s("role") != "definition" {
                ui::quiet("Read here")
            } else if let Some(g) = o.opt("value_group") {
                let ix = groups.iter().position(|x| *x == g).unwrap_or_else(|| {
                    groups.push(g);
                    groups.len() - 1
                });
                Badge::new(group_name(ix)).into_any_element()
            } else {
                ui::quiet("Defined")
            };
            vec![
                ui::two_lines(ui::at_line(name, &o["line"]), folder.to_string()),
                ui::quiet(o.s("project")),
                ui::quiet(o.s("environment")),
                value,
            ]
        }))
        .into_any_element()
}

/// A, B … Z, then 27, 28…
fn group_name(ix: usize) -> String {
    match u8::try_from(ix) {
        Ok(i @ 0..26) => char::from(b'A' + i).to_string(),
        _ => (ix + 1).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_split_into_namespace_and_name() {
        assert_eq!(
            split("aegis://checkout/production/key"),
            ("checkout", "key")
        );
        assert_eq!(split("aegis://a/b/c/d"), ("a", "c/d"));
        assert_eq!(split("odd"), ("", "odd"));
        assert_eq!((group_name(0), group_name(26)), ("A".into(), "27".into()));
    }
}
