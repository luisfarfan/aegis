//! Policy (P-29): the applied policy, its rules, and applying a policy file. The file is read
//! here and its text is sent (`policy_apply_content`), so it works over the owner plane too,
//! where the custodian cannot read the owner's files (2.1.0 defect fixed).

use crate::app::Studio;
use crate::sheets;
use crate::ui::{self, sp, stack};
use aegis_studio_core::json::Read;
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Styled, Window, div, px};
use prism_ui::prelude::*;
use serde_json::Value;

fn strs(v: &Value, k: &str) -> Vec<String> {
    v.list(k)
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let body = s.with(Req::Policy {}, cx, |_, v, cx| {
        let pol = &v["policy"];
        let applied = match v.get("applied").filter(|a| !a.is_null()) {
            Some(a) => {
                let sha = a.s("sha256");
                format!(
                    "{} by {} · {}",
                    ui::when(&a.s("applied_at")),
                    a.s("applied_by"),
                    &sha[..sha.len().min(12)]
                )
            }
            None => "No policy applied: every agent request is denied.".into(),
        };
        let default = pol.s("default");
        let facts = stack(sp.xs)
            .child(ui::kv("Applied", Text::new(applied), cx))
            .child(ui::kv(
                "Unmatched requests",
                Badge::new(default.clone()).status(if default == "deny" {
                    Status::Success
                } else {
                    Status::Danger
                }),
                cx,
            ))
            .child(ui::kv(
                "Isolation",
                if pol.b("require_isolation") {
                    Badge::new("agents must run as another OS user").status(Status::Success)
                } else {
                    Badge::new("not required").status(Status::Warning)
                },
                cx,
            ));
        let rules = pol.list("rules");
        let rules_el =
            if rules.is_empty() {
                Text::secondary("No rules.").into_any_element()
            } else {
                stack(sp.xxs)
                    .children(rules.iter().map(|r| {
                        let who = r
                            .list("principals")
                            .iter()
                            .map(|p| match p.opt("name") {
                                Some(n) => format!("{} {n}", p.s("kind")),
                                None => p.s("kind"),
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        let wher = [
                            ("projects", "projects"),
                            ("environments", "env"),
                            ("services", "services"),
                        ]
                        .iter()
                        .filter_map(|(k, l)| {
                            let xs = strs(r, k);
                            (!xs.is_empty()).then(|| format!("{l} {}", xs.join(", ")))
                        })
                        .collect::<Vec<_>>()
                        .join(" · ");
                        let effect = r.s("effect");
                        div()
                            .flex()
                            .items_center()
                            .gap(px(sp.md))
                            .py(px(sp.xs))
                            .child(
                                stack(sp.xxs)
                                    .w(px(sp.xxxl * 4.))
                                    .child(
                                        Text::new(r.s("id"))
                                            .weight(prism_ui::tokens::Weight::SEMIBOLD),
                                    )
                                    .children(r.b("require_approval").then(|| {
                                        Badge::new("needs your approval").status(Status::Warning)
                                    })),
                            )
                            .child(div().w(px(sp.xxxl * 1.5)).child(
                                Badge::new(effect.clone()).status(if effect == "allow" {
                                    Status::Success
                                } else {
                                    Status::Danger
                                }),
                            ))
                            .child(div().w(px(sp.xxxl * 3.5)).child(Text::secondary(
                                if who.is_empty() { "anyone".into() } else { who },
                            )))
                            .child(
                                div()
                                    .w(px(sp.xxxl * 4.))
                                    .child(Text::mono(strs(r, "operations").join(", "))),
                            )
                            .child(div().flex_1().min_w_0().child(Text::caption(
                                if wher.is_empty() {
                                    "everywhere".into()
                                } else {
                                    wher
                                },
                            )))
                    }))
                    .into_any_element()
            };
        stack(sp.lg)
            .child(Card::new("policy-facts").child(facts))
            .child(ui::section("Rules", None, cx))
            .child(rules_el)
            .into_any_element()
    });
    let apply = Button::new("apply-policy", "Apply a policy file…").tonal().icon(IconName::FileCheck).on_click(Studio::click(cx, |_, w, cx| {
        sheets::path::open(
            sheets::path::Spec {
                title: "Apply a policy",
                label: "Policy file",
                hint: "Every agent request is decided by the rules in this file from now on. Sessions and approvals already granted stay, but the new rules apply to their next request.".into(),
                button: "Apply policy",
                ok: String::new(),
                directory: false,
                destructive: false,
            },
            |p| forms::read_policy(p).map(|content| Req::PolicyApplyContent { content }),
            |_, v, w, cx| toast(w, cx, Status::Success, format!("Policy applied: {} rules.", v.n("rules")), None),
            w,
            cx,
        )
    }));
    ui::page(
        "Policy",
        Some("Who may do what. A request no rule allows is denied; you are never subject to the policy.".into()),
        vec![
            body,
            ui::section("Apply a policy file", None, cx),
            Text::secondary("Policies are YAML files you keep in version control (see docs/policy.md). Applying one replaces the active policy; the previous one stays in the history.").into_any_element(),
            ui::row(sp.sm).child(apply).into_any_element(),
        ],
        cx,
    )
}
