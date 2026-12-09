//! Providers (P-35, P-36): where values live, their capabilities, check/refresh/remove, and
//! OpenBao leases issued to `aegis run`.

use crate::app::Studio;
use crate::sheets;
use crate::ui::{self, sp, stack};
use aegis_studio_core::Req;
use aegis_studio_core::json::{Read, items};
use prism_ui::gpui::{
    AnyElement, Context, IntoElement, ParentElement, SharedString, Styled, Window, div, px,
};
use prism_ui::prelude::*;

const CAPS: &[(&str, &str)] = &[
    ("list_metadata", "List names"),
    ("read", "Read values"),
    ("dynamic_credentials", "Dynamic"),
    ("write", "Write"),
];

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let actions = ui::row(sp.sm)
        .child(
            Button::new("refresh-all", "Refresh all")
                .ghost()
                .icon(IconName::RefreshCw)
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
        .child(
            Button::new("add-provider", "Add a provider…")
                .primary()
                .icon(IconName::Plus)
                .on_click(Studio::click(cx, |s, w, cx| {
                    sheets::provider::open(s, w, cx)
                })),
        );
    let list = s.with(Req::Providers {}, cx, |_, v, cx| {
        let header = div()
            .flex()
            .gap(px(sp.md))
            .pb(px(sp.xs))
            .child(div().w(px(sp.xxxl * 4.)).child(Text::caption("Provider")))
            .child(div().w(px(sp.xxxl * 3.)).child(Text::caption("Kind")))
            .child(div().w(px(sp.xxxl * 1.5)).child(Text::caption("Status")))
            .child(div().w(px(sp.xxxl * 1.2)).child(Text::caption("Items")))
            .children(CAPS.iter().map(|(_, l)| div().w(px(sp.xxxl * 1.3)).child(Text::caption(*l))));
        stack(sp.xxs)
            .child(header)
            .children(items(v).iter().map(|p| {
                let name = p.s("name");
                let caps = &p["capabilities"]["capabilities"];
                let remote = p.s("kind") != "aegis-vault";
                let st = p.s("status");
                let (n1, n2, n3) = (name.clone(), name.clone(), name.clone());
                let mut row = div()
                    .flex()
                    .items_center()
                    .gap(px(sp.md))
                    .py(px(sp.xs))
                    .child(
                        stack(0.)
                            .w(px(sp.xxxl * 4.))
                            .flex_none()
                            .child(Text::new(name.clone()).weight(prism_ui::tokens::Weight::SEMIBOLD))
                            .children(p.opt("last_error").map(|e| Text::caption(e).tone(Tone::Danger)))
                            .children(p.opt("last_checked").map(|c| Text::caption(format!("checked {}", ui::when(&c))))),
                    )
                    .child(div().w(px(sp.xxxl * 3.)).child(Text::secondary(p.s("kind"))))
                    .child(div().w(px(sp.xxxl * 1.5)).child(Badge::new(st.clone()).status(match st.as_str() {
                        "ok" => Status::Success,
                        "error" => Status::Danger,
                        _ => Status::Neutral,
                    })))
                    .child(div().w(px(sp.xxxl * 1.2)).child(Text::new(p.n("items").to_string())))
                    .children(CAPS.iter().map(|(k, _)| div().w(px(sp.xxxl * 1.3)).child(if caps.b(k) { Text::new("yes") } else { Text::secondary("no") })));
                if remote {
                    row = row.child(
                        ui::row(sp.xs)
                            .flex_none()
                            .child(Button::new(SharedString::from(format!("check-{name}")), "Check").ghost().small().on_click(Studio::click(cx, move |s, w, cx| {
                                let n = n1.clone();
                                s.act("Checking", Req::ProviderCheck { name: n.clone() }, "", move |_, v, w, cx| toast(w, cx, Status::Success, format!("{n}: reachable, {} items visible.", v.n("items")), None), w, cx)
                            })))
                            .child(Button::new(SharedString::from(format!("refresh-{name}")), "Refresh").ghost().small().on_click(Studio::click(cx, move |s, w, cx| {
                                let n = n2.clone();
                                s.act("Refreshing", Req::ProviderSync { name: Some(n.clone()) }, "", move |_, v, w, cx| {
                                    let first = items(&v).first().cloned().unwrap_or_default();
                                    if first.b("ok") {
                                        toast(w, cx, Status::Success, format!("{n}: {} items listed.", first.n("items")), None)
                                    } else {
                                        toast(w, cx, Status::Danger, format!("{n}: {}", first.s("error")), None)
                                    }
                                }, w, cx)
                            })))
                            .child(Button::new(SharedString::from(format!("remove-{name}")), "Remove").ghost().small().on_click(Studio::click(cx, move |s, w, cx| {
                                s.confirm_act(
                                    format!("Remove {n3}?"),
                                    "AEGIS forgets this provider and its listed metadata. References linked to it stop resolving. Nothing changes in the provider itself.",
                                    "Remove provider",
                                    true,
                                    Req::ProviderRemove { name: n3.clone() },
                                    format!("Removed {n3}."),
                                    |_, _, _, _| {},
                                    w,
                                    cx,
                                )
                            }))),
                    );
                }
                row
            }))
            .child(Text::caption("Credentials for remote providers are read from the environment that runs AEGIS (for example BAO_TOKEN or your AWS profile). AEGIS never stores them."))
            .into_any_element()
    });
    let leases = s.with(Req::Leases {}, cx, |_, v, cx| {
        let all = items(v);
        if all.is_empty() {
            return Text::secondary("No OpenBao lease has been issued to aegis run.").into_any_element();
        }
        let outstanding = all.iter().filter(|l| l.opt("revoked_at").is_none()).count();
        let mut parts: Vec<AnyElement> = vec![];
        if outstanding > 0 {
            parts.push(
                Banner::new(Status::Warning, format!("{outstanding} {} still outstanding, usually from a run that was killed.", if outstanding == 1 { "lease is" } else { "leases are" }))
                    .action(Button::new("revoke-leases", "Revoke outstanding").destructive().small().on_click(Studio::click(cx, |s, w, cx| {
                        s.confirm_act(
                            "Revoke outstanding leases?",
                            "OpenBao revokes the credentials of these leases now. A process still using them loses access.",
                            "Revoke",
                            true,
                            Req::LeasesRevoke {},
                            "",
                            |_, v, w, cx| toast(w, cx, Status::Success, format!("Revoked {}; {} could not be revoked.", v.n("revoked"), v.n("failed")), None),
                            w,
                            cx,
                        )
                    })))
                    .into_any_element(),
            );
        }
        parts.push(
            stack(sp.xxs)
                .children(all.iter().map(|l| {
                    let revoked = l.opt("revoked_at").is_some();
                    div()
                        .flex()
                        .items_center()
                        .gap(px(sp.md))
                        .py(px(sp.xxs))
                        .child(div().flex_1().min_w_0().child(Text::mono(l.s("path")).truncate()))
                        .child(div().w(px(sp.xxxl * 3.)).child(Text::secondary(l.s("provider"))))
                        .child(div().w(px(sp.xxxl * 4.)).child(Text::secondary(ui::when(&l.s("obtained_at")))))
                        .child(div().w(px(sp.xxxl * 4.)).child(Text::secondary(l.opt("expires_at").map(|x| ui::when(&x)).unwrap_or("—".into()))))
                        .child(div().w(px(sp.xxxl * 2.)).child(if revoked { Badge::new("revoked").status(Status::Success) } else { Badge::new("outstanding").status(Status::Warning) }))
                }))
                .into_any_element(),
        );
        stack(sp.sm).children(parts).into_any_element()
    });
    ui::page(
        "Providers",
        Some("Where values live. AEGIS lists metadata from remote providers and reads a value only when a linked reference is injected. It never writes, rotates or deletes there.".into()),
        vec![actions.into_any_element(), list, ui::section("Dynamic credentials", None, cx), leases],
        cx,
    )
}
