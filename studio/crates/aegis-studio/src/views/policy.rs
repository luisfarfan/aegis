//! Policy (P-29): the applied policy, its rules, and applying a policy file. The file is read
//! here and its text is sent (`policy_apply_content`), so it works over the owner plane too,
//! where the custodian cannot read the owner's files (2.1.0 defect fixed).

use crate::app::Studio;
use crate::sheets;
use crate::ui::{self, sp, stack, strs};
use aegis_studio_core::json::Read;
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, SharedString, Window};
use prism_ui::prelude::*;
use serde_json::Value;

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let body = s.with(Req::Policy {}, cx, |_, v, cx| {
        let policy = &v["policy"];
        let mut parts: Vec<AnyElement> = vec![];
        if v.get("applied").is_none_or(Value::is_null) {
            parts.push(
                Banner::new(Status::Info, "No policy is applied")
                    .message("Every agent request is denied until you apply one.")
                    .into_any_element(),
            );
        }
        parts.push(facts(v));
        parts.push(
            Section::new("Rules")
                .description("The first rule that matches decides.")
                .child(rules(policy.list("rules")))
                .into_any_element(),
        );
        stack(sp(cx).xl).children(parts).into_any_element()
    });
    let apply = Button::new("apply-policy", "Apply a policy file…").primary().on_click(Studio::click(cx, |_, w, cx| {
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
    ui::page(s, "Policy")
        .description("What agents and machines may do. It never limits you.")
        .action(apply)
        .child(body)
        .child(Text::caption("Policies are YAML files you keep in version control. Applying one replaces the active policy; the previous one stays in the history."))
        .into_any_element()
}

/// When the policy was applied and what happens when no rule matches.
fn facts(v: &Value) -> AnyElement {
    let policy = &v["policy"];
    let mut facts = PropertyList::new().label_width(150.);
    if let Some(a) = v.get("applied").filter(|a| !a.is_null()) {
        let (at, sha) = (a.s("applied_at"), a.s("sha256"));
        let by = match a.s("applied_by").as_str() {
            "owner" => "by you".to_string(),
            who => format!("by {who}"),
        };
        facts = facts.row_with(
            "Applied",
            ui::tip(
                "applied",
                format!("{}, snapshot {}", ui::exact(&at), &sha[..sha.len().min(12)]),
                Text::new(format!("{} {by}", ui::sentence(&ui::ago(&at)))),
            ),
        );
    }
    let denied = policy.s("default") == "deny";
    facts
        .row_with(
            "Without a rule",
            if denied {
                Text::new("Denied").into_any_element()
            } else {
                Badge::new(ui::label(&policy.s("default")))
                    .status(Status::Danger)
                    .into_any_element()
            },
        )
        .row_with(
            "Agent isolation",
            if policy.b("require_isolation") {
                Text::new("Required: agents run as another OS user").into_any_element()
            } else {
                Badge::new("Not required")
                    .status(Status::Warning)
                    .into_any_element()
            },
        )
        .into_any_element()
}

fn rules(rules: &[Value]) -> AnyElement {
    if rules.is_empty() {
        return ui::none("No rules.");
    }
    Table::new("rules", "Rules")
        .column(TableColumn::new("Rule").grow(1.3))
        .column(TableColumn::new("Decision").width(110.))
        .column(TableColumn::new("May do"))
        .column(TableColumn::new("Where"))
        .rows(rules.iter().map(|r| {
            let who: Vec<String> = r
                .list("principals")
                .iter()
                .map(|p| match (p.opt("name"), p.s("kind").as_str()) {
                    (Some(n), _) => n,
                    (None, "agent") => "Any agent".into(),
                    (None, "ci") => "Any CI job".into(),
                    (None, kind) => format!("Any {kind}"),
                })
                .collect();
            let who = if who.is_empty() {
                "Anyone".to_string()
            } else {
                who.join(", ")
            };
            let (icon, decision) = match (r.s("effect").as_str(), r.b("require_approval")) {
                ("allow", true) => (IconName::Hand, "Asks you"),
                ("allow", false) => (IconName::Check, "Allowed"),
                _ => (IconName::Ban, "Denied"),
            };
            let mut place = strs(r, "projects");
            place.extend(strs(r, "environments"));
            let services = strs(r, "services").join(", ");
            let operations: Vec<String> = strs(r, "operations")
                .iter()
                .map(|o| ui::operation(o).to_lowercase())
                .collect();
            let operations = ui::sentence(&operations.join(", "));
            vec![
                ui::two_lines(r.s("id"), who),
                ui::row(6.)
                    .child(Icon::new(icon).size(14.).tone(Tone::Secondary))
                    .child(Text::new(decision))
                    .into_any_element(),
                ui::tip(
                    SharedString::from(format!("may-{}", r.s("id"))),
                    operations.clone(),
                    Text::new(operations).truncate(),
                ),
                match (place.is_empty(), services.is_empty()) {
                    (true, true) => ui::quiet("Everywhere"),
                    (true, false) => ui::two_lines("Everywhere", services),
                    _ => ui::two_lines(place.join(", "), services),
                },
            ]
        }))
        .into_any_element()
}
