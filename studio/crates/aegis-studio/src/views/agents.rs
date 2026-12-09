//! Agents (P-25 … P-28): requests waiting for a decision, sessions, approved run profiles
//! and recent decisions. Tokens are credentials: Studio never shows one.

use crate::app::Studio;
use crate::ui::{self, sp, stack};
use aegis_studio_core::Req;
use aegis_studio_core::forms::{DEFAULT_TTL, TTLS};
use aegis_studio_core::json::{Read, items};
use prism_ui::gpui::{
    AnyElement, Context, IntoElement, ParentElement, SharedString, Styled, Window, div, px,
};
use prism_ui::prelude::*;
use serde_json::Value;

/// One sentence: exactly what approving grants.
fn what(r: &Value) -> String {
    if let Some(op) = r.opt("service_operation") {
        let method = r
            .opt("method")
            .map(|m| format!(" ({m})"))
            .unwrap_or_default();
        return format!("call {}.{op}{method}", r.s("target"));
    }
    let verb = match r.s("operation").as_str() {
        "service.invoke" => "call".to_string(),
        "runtime.inject" => "run with".to_string(),
        "secret.describe" => "describe".to_string(),
        "inventory.read" => "read the inventory of".to_string(),
        o => o.to_string(),
    };
    format!("{verb} {}", r.s("target"))
}

fn in_env(r: &Value) -> String {
    r.opt("environment")
        .map(|e| format!(" in {e}"))
        .unwrap_or_default()
}

fn strs(v: &Value, k: &str) -> Vec<String> {
    v.list(k)
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let requests = s.with(Req::Requests {}, cx, |s, v, cx| {
        let all = items(v);
        let pending: Vec<&Value> = all.iter().filter(|r| r.s("status") == "pending").collect();
        let decided: Vec<&Value> = all.iter().filter(|r| r.s("status") != "pending").take(20).collect();
        let mut parts: Vec<AnyElement> = vec![];
        if pending.is_empty() {
            parts.push(Text::secondary("No requests are waiting.").into_any_element());
        }
        for r in pending {
            let id = r.s("id");
            let pick = *s.view.ttl.get(&id).unwrap_or(&DEFAULT_TTL);
            let reason = r.opt("reason").map(|x| format!("“{x}”")).unwrap_or("No reason given".into());
            let manifest = r.opt("manifest").map(|m| format!(" · service definition {m}")).unwrap_or_default();
            let sentence = format!("{} wants to {}{}", r.s("principal"), what(r), in_env(r));
            let consequence = format!(
                "{} will be able to {}{} for {}. Only this operation is approved{}. The agent still never receives a credential.",
                r.s("principal"),
                what(r),
                in_env(r),
                TTLS[pick].0,
                if r.opt("manifest").is_some() { ", and only while the service definition stays unchanged" } else { "" }
            );
            let (id1, id2, id3) = (id.clone(), id.clone(), id.clone());
            parts.push(
                Card::new(SharedString::from(format!("req-{id}")))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(sp.lg))
                            .child(
                                stack(sp.xxs)
                                    .flex_1()
                                    .min_w_0()
                                    .child(Text::new(sentence).weight(prism_ui::tokens::Weight::MEDIUM))
                                    .child(Text::caption(format!("{reason} · asked {}{manifest}", ui::when(&r.s("created_at"))))),
                            )
                            .child(
                                SegmentedControl::new(SharedString::from(format!("ttl-{id}")))
                                    .size(ControlSize::Small)
                                    .options(TTLS.iter().map(|(l, _)| format!("for {l}")).collect::<Vec<_>>())
                                    .selected(pick)
                                    .on_select(Studio::on(cx, move |s, ix: usize, _, _| {
                                        s.view.ttl.insert(id1.clone(), ix);
                                    })),
                            )
                            .child(Button::new(SharedString::from(format!("approve-{id}")), "Approve").primary().on_click(Studio::click(cx, move |s, w, cx| {
                                let ttl = TTLS[*s.view.ttl.get(&id2).unwrap_or(&DEFAULT_TTL)].1;
                                s.confirm_act(crate::app::Ask { title: ("Approve this request?").into(), consequence: (consequence.clone()).into(), button: ("Approve").into(), destructive: false }, Req::RequestApprove { id: id2.clone(), ttl_secs: ttl }, "Approved.", |_, _, _, _| {}, w, cx)
                            })))
                            .child(Button::new(SharedString::from(format!("deny-{id}")), "Deny").destructive().on_click(Studio::click(cx, move |s, w, cx| {
                                s.act("Denying", Req::RequestDeny { id: id3.clone() }, "Denied.", |_, _, _, _| {}, w, cx)
                            }))),
                    )
                    .into_any_element(),
            );
        }
        if !decided.is_empty() {
            parts.push(ui::section("Recent decisions", None, cx));
            parts.push(
                stack(sp.xxs)
                    .children(decided.iter().map(|r| {
                        div()
                            .flex()
                            .items_center()
                            .gap(px(sp.md))
                            .py(px(sp.xxs))
                            .child(div().w(px(sp.xxxl * 3.)).child(Text::new(r.s("principal"))))
                            .child(div().flex_1().min_w_0().child(Text::secondary(format!("{}{}", what(r), in_env(r))).truncate()))
                            .child(div().w(px(sp.xxxl * 2.5)).child(ui::badge(r.s("status"))))
                            .child(div().w(px(sp.xxxl * 4.)).child(Text::secondary(r.opt("expires_at").map(|x| ui::when(&x)).unwrap_or("—".into()))))
                    }))
                    .into_any_element(),
            );
        }
        stack(sp.sm).children(parts).into_any_element()
    });
    let sessions = s.with(Req::Sessions {}, cx, |_, v, cx| {
        let list = items(v);
        if list.is_empty() {
            return Text::secondary("No sessions yet. Issue one in a terminal with `aegis session create --agent <name>`: its token is a credential, so Studio never displays it.").into_any_element();
        }
        stack(sp.xxs)
            .children(list.iter().map(|x| {
                let sc = &x["scope"];
                let scope = [strs(sc, "projects").join(", "), strs(sc, "environments").join(", "), strs(sc, "services").join(", ")].into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" / ");
                let (id, principal) = (x.s("id"), x.s("principal"));
                let active = x.s("status") == "active";
                div()
                    .flex()
                    .items_center()
                    .gap(px(sp.md))
                    .py(px(sp.xs))
                    .child(stack(0.).w(px(sp.xxxl * 4.)).child(Text::new(principal.clone()).weight(prism_ui::tokens::Weight::SEMIBOLD)).child(Text::caption(id.clone()).truncate()))
                    .child(div().w(px(sp.xxxl * 2.)).child(Text::secondary(x.s("kind"))))
                    .child(div().flex_1().min_w_0().child(Text::secondary(if scope.is_empty() { "policy only".into() } else { scope }).truncate()))
                    .child(div().w(px(sp.xxxl * 2.)).child(Badge::new(x.s("status")).status(if active { Status::Success } else { Status::Neutral })))
                    .child(div().w(px(sp.xxxl * 4.)).child(Text::secondary(ui::when(&x.s("expires_at")))))
                    .child(div().w(px(sp.xxxl * 2.)).children(active.then(|| {
                        Button::new(SharedString::from(format!("revoke-{id}")), "Revoke").ghost().small().on_click(Studio::click(cx, move |s, w, cx| {
                            s.confirm_act(crate::app::Ask { title: (format!("Revoke {principal}'s session?")).into(), consequence: ("Every request with this session fails from now on, including approvals already granted to it. Upstream credentials are not rotated by this.").into(), button: ("Revoke now").into(), destructive: true }, Req::SessionRevoke { id: id.clone() }, "Session revoked.", |_, _, _, _| {}, w, cx)
                        }))
                    })))
            }))
            .into_any_element()
    });
    let profiles = s.with(Req::Profiles {}, cx, |_, v, cx| {
        let list = items(v);
        if list.is_empty() {
            return Text::secondary("No profile is approved. Review one from its project page.")
                .into_any_element();
        }
        stack(sp.xxs)
            .children(list.iter().map(|p| {
                let command = strs(p, "command").join(" ");
                let refs = p
                    .list("mapping")
                    .iter()
                    .filter(|m| m.opt("ref").is_some())
                    .count();
                let revoked = p.opt("revoked_at").is_some();
                let (id, project, c2) = (p.s("id"), p.s("project"), command.clone());
                let sha = p.s("sha256");
                div()
                    .flex()
                    .items_center()
                    .gap(px(sp.md))
                    .py(px(sp.xs))
                    .child(
                        stack(0.)
                            .w(px(sp.xxxl * 4.))
                            .child(
                                Text::new(format!("{} / {}", p.s("project"), p.s("profile")))
                                    .weight(prism_ui::tokens::Weight::SEMIBOLD),
                            )
                            .child(Text::caption(format!(
                                "snapshot {}",
                                &sha[..sha.len().min(12)]
                            ))),
                    )
                    .child(
                        div()
                            .w(px(sp.xxxl * 2.5))
                            .child(Text::secondary(p.s("environment"))),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Text::mono(command).truncate()),
                    )
                    .child(
                        div()
                            .w(px(sp.xxxl * 2.))
                            .child(Text::secondary(format!("{refs} refs"))),
                    )
                    .child(div().w(px(sp.xxxl * 2.)).child(if revoked {
                        Badge::new("revoked")
                    } else {
                        Badge::new("active").status(Status::Success)
                    }))
                    .child(div().w(px(sp.xxxl * 2.)).children((!revoked).then(|| {
                        Button::new(SharedString::from(format!("prevoke-{id}")), "Revoke")
                            .ghost()
                            .small()
                            .on_click(Studio::click(cx, move |s, w, cx| {
                                s.confirm_act(
                                    crate::app::Ask {
                                        title: ("Revoke this approval?").into(),
                                        consequence: (format!(
                                            "Agents can no longer run {c2} for {project}."
                                        ))
                                        .into(),
                                        button: ("Revoke").into(),
                                        destructive: true,
                                    },
                                    Req::ProfileRevoke { id: id.clone() },
                                    "Approval revoked.",
                                    |_, _, _, _| {},
                                    w,
                                    cx,
                                )
                            }))
                    })))
            }))
            .into_any_element()
    });
    ui::page(
        "Agents",
        Some("Agents act through sessions you issue. They see metadata, call brokered services and run approved profiles; they never receive a value.".into()),
        vec![ui::section("Waiting for your decision", None, cx), requests, ui::section("Sessions", None, cx), sessions, ui::section("Approved run profiles", None, cx), profiles],
        cx,
    )
}
