//! Providers (P-35, P-36): where values live, their capabilities, check/refresh/remove, and
//! OpenBao leases issued to `aegis run`.

use crate::app::Studio;
use crate::sheets;
use crate::ui::{self, sp, stack};
use aegis_studio_core::Req;
use aegis_studio_core::json::{Read, items};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, SharedString, Window, div};
use prism_ui::prelude::*;
use serde_json::Value;

const CAPS: &[(&str, &str)] = &[
    ("list_metadata", "list"),
    ("read", "read"),
    ("write", "write"),
    ("dynamic_credentials", "issue credentials"),
];

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let list = s.with(Req::Providers {}, cx, |_, v, cx| providers(items(v), cx));
    let leases = s.with(Req::Leases {}, cx, |_, v, cx| leases(items(v), cx));
    ui::page(s, "Providers")
        .description(
            "Where values live. AEGIS lists names, and reads a value only when a run needs it.",
        )
        .action(
            Button::new("refresh-all", "Refresh all")
                .outline()
                .on_click(Studio::click(cx, |s, w, cx| {
                    s.act(
                        "Refreshing providers",
                        Req::ProviderSync { name: None },
                        "",
                        |_, v, w, cx| {
                            let all = items(&v);
                            let ok = all.iter().filter(|x| x.b("ok")).count();
                            toast(
                                w,
                                cx,
                                Status::Success,
                                format!("Listed {ok} of {} providers.", all.len()),
                                None,
                            );
                        },
                        w,
                        cx,
                    )
                })),
        )
        .action(
            Button::new("add-provider", "Add a provider…")
                .primary()
                .icon(IconName::Plus)
                .on_click(Studio::click(cx, sheets::provider::open)),
        )
        .child(list)
        .child(
            Section::new("Dynamic credentials")
                .description("Leases OpenBao issued to aegis run.")
                .child(leases),
        )
        .into_any_element()
}

fn providers(list: &[Value], cx: &mut Context<Studio>) -> AnyElement {
    if list.is_empty() {
        return ui::empty(
            IconName::Plug,
            "No providers",
            "Add the place where your other secrets live.",
        )
        .into_any_element();
    }
    let sp = sp(cx);
    let table = Table::new("providers", "Providers")
        .column(TableColumn::new("Provider").grow(1.4))
        .column(TableColumn::new("State").width(110.))
        .column(TableColumn::new("AEGIS can"))
        .column(TableColumn::new("Checked").width(90.))
        .column(TableColumn::new("Items").width(52.).trailing())
        .column(TableColumn::new("").width(36.).trailing())
        .rows(list.iter().map(|p| {
            let (name, kind) = (p.s("name"), p.s("kind"));
            let remote = kind != "aegis-vault";
            let status = p.s("status");
            let caps = &p["capabilities"]["capabilities"];
            let can: Vec<&str> = CAPS
                .iter()
                .filter(|(k, _)| caps.b(k))
                .map(|(_, l)| *l)
                .collect();
            let state = match status.as_str() {
                "ok" => ui::quiet("Connected"),
                "error" => ui::state("error", "Error"),
                _ => ui::quiet("Not checked"),
            };
            let checked = match p.opt("last_checked") {
                Some(at) => ui::time(SharedString::from(format!("checked-{name}")), &at),
                None => ui::quiet(""),
            };
            vec![
                ui::two_lines(
                    name.clone(),
                    sheets::provider::kind_label(&kind).to_string(),
                ),
                state,
                ui::tip(
                    SharedString::from(format!("can-{name}")),
                    ui::sentence(&can.join(", ")),
                    Text::secondary(ui::sentence(&can.join(", "))).truncate(),
                ),
                checked,
                Text::secondary(ui::number(p.n("items"))).into_any_element(),
                if remote {
                    menu(name, cx).into_any_element()
                } else {
                    div().into_any_element()
                },
            ]
        }));
    let failing = list.iter().filter_map(|p| {
        let e = p.opt("last_error")?;
        Some(
            Banner::new(Status::Danger, format!("{} does not answer", p.s("name")))
                .message(ui::sentence(&e)),
        )
    });
    stack(sp.md)
        .children(failing)
        .child(table)
        .child(Text::caption("Credentials for remote providers come from the environment that runs AEGIS, such as BAO_TOKEN or your AWS profile. AEGIS never stores them."))
        .into_any_element()
}

/// Check, refresh and remove one provider.
fn menu(name: String, cx: &mut Context<Studio>) -> MenuButton {
    let (n1, n2, n3) = (name.clone(), name.clone(), name.clone());
    ui::actions(
        SharedString::from(format!("provider-{name}")),
        vec![
            ui::action("Check connection", IconName::Activity, move |s, w, cx| {
                let n = n1.clone();
                s.act(
                    "Checking",
                    Req::ProviderCheck { name: n.clone() },
                    "",
                    move |_, v, w, cx| {
                        let text = format!("{n}: reachable, {} items visible.", v.n("items"));
                        toast(w, cx, Status::Success, text, None)
                    },
                    w,
                    cx,
                )
            }),
            ui::action("Refresh items", IconName::RefreshCw, move |s, w, cx| {
                let n = n2.clone();
                s.act(
                    "Refreshing",
                    Req::ProviderSync {
                        name: Some(n.clone()),
                    },
                    "",
                    move |_, v, w, cx| {
                        let first = items(&v).first().cloned().unwrap_or_default();
                        let (status, text) = if first.b("ok") {
                            (
                                Status::Success,
                                format!("{n}: {} items listed.", first.n("items")),
                            )
                        } else {
                            (Status::Danger, format!("{n}: {}", first.s("error")))
                        };
                        toast(w, cx, status, text, None)
                    },
                    w,
                    cx,
                )
            }),
            None,
            ui::action("Remove…", IconName::Trash, move |s, w, cx| {
                let ask = crate::app::Ask {
                    title: format!("Remove {n3}?").into(),
                    consequence: "AEGIS forgets this provider and its listed metadata. References linked to it stop resolving. Nothing changes in the provider itself.".into(),
                    button: "Remove provider".into(),
                    destructive: true,
                };
                let req = Req::ProviderRemove { name: n3.clone() };
                let ok = format!("Removed {n3}.");
                s.confirm_act(ask, req, ok, |_, _, _, _| {}, w, cx)
            }),
        ],
        cx,
    )
}

fn leases(all: &[Value], cx: &mut Context<Studio>) -> AnyElement {
    if all.is_empty() {
        return ui::none("None has been issued.");
    }
    let outstanding = all.iter().filter(|l| l.opt("revoked_at").is_none()).count();
    let banner = (outstanding > 0).then(|| {
        let verb = if outstanding == 1 { "is" } else { "are" };
        Banner::new(
            Status::Warning,
            format!("{} {verb} still open", ui::plural(outstanding, "lease")),
        )
        .message("Usually from a run that was killed.")
        .action(
            Button::new("revoke-leases", "Revoke…")
                .outline()
                .small()
                .on_click(Studio::click(cx, |s, w, cx| {
                    let ask = crate::app::Ask {
                        title: "Revoke outstanding leases?".into(),
                        consequence: "OpenBao revokes the credentials of these leases now. A process still using them loses access.".into(),
                        button: "Revoke".into(),
                        destructive: true,
                    };
                    let done = |_: &mut Studio, v: Value, w: &mut Window, cx: &mut Context<Studio>| {
                        let text = format!(
                            "Revoked {}; {} could not be revoked.",
                            v.n("revoked"),
                            v.n("failed")
                        );
                        toast(w, cx, Status::Success, text, None)
                    };
                    s.confirm_act(ask, Req::LeasesRevoke {}, "", done, w, cx)
                })),
        )
    });
    let table = Table::new("leases", "Leases")
        .column(TableColumn::new("Lease"))
        .column(TableColumn::new("Issued").width(110.))
        .column(TableColumn::new("State").width(130.))
        .rows(all.iter().enumerate().map(|(i, l)| {
            let state = match (l.opt("revoked_at"), l.opt("expires_at")) {
                (Some(_), _) => ui::quiet("Revoked"),
                (None, Some(at)) => ui::tip(
                    ("lease-expires", i),
                    ui::exact(&at),
                    Text::secondary(format!("Expires {}", ui::ago(&at))).truncate(),
                ),
                (None, None) => ui::quiet("Open"),
            };
            vec![
                ui::two_lines(l.s("path"), l.s("provider")),
                ui::time(("lease-issued", i), &l.s("obtained_at")),
                state,
            ]
        }));
    stack(sp(cx).sm)
        .children(banner)
        .child(table)
        .into_any_element()
}
