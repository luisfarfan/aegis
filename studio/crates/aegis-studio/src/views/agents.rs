//! Agents (P-25 … P-28): requests waiting for a decision, sessions, approved run profiles
//! and recent decisions. Tokens are credentials: Studio never shows one.

use crate::app::Studio;
use crate::ui::{self, sp, stack, strs};
use aegis_core::grants::ALL_PROJECTS;
use aegis_studio_core::Req;
use aegis_studio_core::forms::{DEFAULT_TTL, TTLS};
use aegis_studio_core::json::{Read, items};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, SharedString, Window, div};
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
        "secret.write" => "have a value stored for".to_string(),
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

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let waiting = s.with(Req::Requests {}, cx, |s, v, cx| {
        let pending: Vec<&Value> = items(v)
            .iter()
            .filter(|r| r.s("status") == "pending")
            .collect();
        if pending.is_empty() {
            return Section::new("Waiting for your decision")
                .child(ui::none("No agent is waiting."))
                .into_any_element();
        }
        pending
            .into_iter()
            .fold(
                SettingsGroup::new("pending", "Waiting for your decision")
                    .footer("Approving never gives the agent a credential."),
                |group, r| group.row(request(s, r, cx)),
            )
            .into_any_element()
    });
    let sessions = s.with(Req::Sessions {}, cx, |_, v, cx| sessions(items(v), cx));
    let allowed = s.with(Req::ProjectGrants {}, cx, |_, v, cx| allowed(items(v), cx));
    let profiles = s.with(Req::Profiles {}, cx, |_, v, cx| profiles(items(v), cx));
    let decided = s.with(Req::Requests {}, cx, |_, v, _| decisions(items(v)));
    ui::page(s, "Agents")
        .description("They see names, call brokered services, and run programs with the development values of the projects you allow. No tool shows them a value.")
        .child(waiting)
        .child(Section::new("Sessions").child(sessions))
        .child(Section::new("Allowed projects").child(allowed))
        .child(Section::new("Approved run profiles").child(profiles))
        .child(Section::new("Recent decisions").child(decided))
        .into_any_element()
}

/// One pending request: what it wants and why, for how long, and the decision.
fn request(s: &Studio, r: &Value, cx: &mut Context<Studio>) -> SettingsRow {
    let id = r.s("id");
    let pick = *s.view.ttl.get(&id).unwrap_or(&DEFAULT_TTL);
    let wants = format!("{} wants to {}{}", r.s("principal"), what(r), in_env(r));
    let reason = match r.opt("reason") {
        Some(x) => format!("“{x}”"),
        None => "No reason given.".into(),
    };
    let manifest = match r.opt("manifest") {
        Some(m) => format!(" Defined in {m}."),
        None => String::new(),
    };
    let asked = ui::ago(&r.s("created_at"));
    let consequence = format!(
        "{} will be able to {}{} for {}. Only this operation is approved{}. The agent still never receives a credential.",
        r.s("principal"),
        what(r),
        in_env(r),
        TTLS[pick].0,
        if r.opt("manifest").is_some() {
            ", and only while the service definition stays unchanged"
        } else {
            ""
        }
    );
    let (id1, id2, id3) = (id.clone(), id.clone(), id.clone());
    let deny = Button::new(SharedString::from(format!("deny-{id}")), "Deny")
        .outline()
        .small()
        .accessibility_label(format!("Deny: {wants}"))
        .on_click(Studio::click(cx, move |s, w, cx| {
            let req = Req::RequestDeny { id: id3.clone() };
            s.act("Denying", req, "Denied.", |_, _, _, _| {}, w, cx)
        }));
    let about = format!("{reason} Asked {asked}.{manifest}");
    // Storing the value is the approval: there is nothing to grant for a time.
    if r.s("operation") == "secret.write" {
        let target = r.s("target");
        let store = Button::new(SharedString::from(format!("store-{id}")), "Store value…")
            .tonal()
            .small()
            .accessibility_label(format!("Store a value for {target}"))
            .on_click(Studio::click(cx, move |_, w, cx| {
                crate::sheets::put::open_prepared(&target, w, cx)
            }));
        return SettingsRow::new(wants, ui::row(sp(cx).sm).child(deny).child(store))
            .description(about);
    }
    let duration = Picker::new(SharedString::from(format!("ttl-{id}")), "Approve for")
        .value_only()
        .size(ControlSize::Small)
        .options(TTLS.iter().map(|(l, _)| format!("For {l}")))
        .selected(pick)
        .on_select(Studio::on(cx, move |s, ix: usize, _, _| {
            s.view.ttl.insert(id1.clone(), ix);
        }));
    let approve = Button::new(SharedString::from(format!("approve-{id}")), "Approve…")
        .tonal()
        .small()
        .accessibility_label(format!("Approve: {wants}"))
        .on_click(Studio::click(cx, move |s, w, cx| {
            let ttl = TTLS[*s.view.ttl.get(&id2).unwrap_or(&DEFAULT_TTL)].1;
            let ask = crate::app::Ask {
                title: "Approve this request?".into(),
                consequence: consequence.clone().into(),
                button: "Approve".into(),
                destructive: false,
            };
            let req = Req::RequestApprove {
                id: id2.clone(),
                ttl_secs: ttl,
            };
            s.confirm_act(ask, req, "Approved.", |_, _, _, _| {}, w, cx)
        }));
    let controls = ui::row(sp(cx).sm)
        .child(duration)
        .child(deny)
        .child(approve);
    SettingsRow::new(wants, controls).description(about)
}

fn decisions(all: &[Value]) -> AnyElement {
    let decided: Vec<&Value> = all
        .iter()
        .filter(|r| r.s("status") != "pending")
        .take(20)
        .collect();
    if decided.is_empty() {
        return ui::none("Nothing has been decided yet.");
    }
    Table::new("decisions", "Recent decisions")
        .column(TableColumn::new("Request").grow(2.))
        .column(TableColumn::new("Decision").width(110.))
        .column(TableColumn::new("Until").width(120.))
        .rows(decided.into_iter().map(|r| {
            let id = r.s("id");
            vec![
                ui::two_lines(
                    ui::sentence(&format!("{}{}", what(r), in_env(r))),
                    r.s("principal"),
                ),
                ui::quiet(ui::label(&r.s("status"))),
                ui::time(
                    SharedString::from(format!("until-{id}")),
                    &r.s("expires_at"),
                ),
            ]
        }))
        .into_any_element()
}

fn sessions(list: &[Value], cx: &mut Context<Studio>) -> AnyElement {
    if list.is_empty() {
        return ui::empty(
            IconName::Bot,
            "No sessions",
            "Connect one in a terminal with aegis client add claude-code (or codex). Its token is a credential, so Studio never shows it.",
        )
        .into_any_element();
    }
    Table::new("sessions", "Sessions")
        .column(TableColumn::new("Who"))
        .column(TableColumn::new("May reach").grow(1.6))
        .column(TableColumn::new("State").width(150.))
        .column(TableColumn::new("").width(84.).trailing())
        .rows(list.iter().map(|x| {
            let scope = &x["scope"];
            let (id, principal) = (x.s("id"), x.s("principal"));
            let active = x.s("status") == "active";
            let mut rest = strs(scope, "environments");
            rest.extend(strs(scope, "services"));
            let projects = strs(scope, "projects").join(", ");
            let reach = match (projects.is_empty(), rest.is_empty()) {
                (true, true) => ui::quiet("Whatever the policy allows"),
                (true, false) => ui::two_lines("Any project", rest.join(", ")),
                _ => ui::two_lines(projects, rest.join(", ")),
            };
            let until = x.s("expires_at");
            let state = match x.s("status").as_str() {
                "active" => format!("Expires {}", ui::ago(&until)),
                "expired" => format!("Expired {}", ui::ago(&until)),
                other => ui::label(other),
            };
            let who = ui::two_lines(principal.clone(), ui::label(&x.s("kind")));
            vec![
                ui::tip(SharedString::from(format!("who-{id}")), format!("Session {id}"), who),
                reach,
                ui::tip(
                    SharedString::from(format!("state-{id}")),
                    ui::exact(&until),
                    Text::secondary(state).truncate(),
                ),
                if active {
                    Button::new(SharedString::from(format!("revoke-{id}")), "Revoke…")
                        .ghost()
                        .small()
                        .accessibility_label(format!("Revoke {principal}'s session"))
                        .on_click(Studio::click(cx, move |s, w, cx| {
                            let ask = crate::app::Ask {
                                title: format!("Revoke {principal}'s session?").into(),
                                consequence: "Every request with this session fails from now on, including approvals already granted to it. Upstream credentials are not rotated by this.".into(),
                                button: "Revoke now".into(),
                                destructive: true,
                            };
                            let req = Req::SessionRevoke { id: id.clone() };
                            s.confirm_act(ask, req, "Session revoked.", |_, _, _, _| {}, w, cx)
                        }))
                        .into_any_element()
                } else {
                    div().into_any_element()
                },
            ]
        }))
        .into_any_element()
}

/// Projects whose development values agents may use (ADR 0024).
fn allowed(list: &[Value], cx: &mut Context<Studio>) -> AnyElement {
    let every = |g: &Value| g.s("project") == ALL_PROJECTS;
    let all = (!list.iter().any(every)).then(|| {
        Button::new("allow-all", "Allow every project…")
            .outline()
            .small()
            .on_click(Studio::click(cx, |s, w, cx| {
                let ask = crate::app::Ask {
                    title: "Allow agents in every project?".into(),
                    consequence: "Agents on this Mac can run any command with the development values of every project, those you create later included, so they can read those values. Never those stored as production. You can withdraw it here.".into(),
                    button: "Allow".into(),
                    destructive: false,
                };
                s.confirm_act(ask, aegis_studio_core::setup::allow_all(), "Agents can use every project now.", |_, _, _, _| {}, w, cx)
            }))
    });
    let all = all.map(|b| ui::row(0.).child(b));
    if list.is_empty() {
        return stack(sp(cx).sm)
            .child(ui::none("No project is allowed."))
            .children(all)
            .into_any_element();
    }
    let table = Table::new("allowed", "Allowed projects")
        .column(TableColumn::new("Project"))
        .column(TableColumn::new("Allowed").width(150.))
        .column(TableColumn::new("").width(110.).trailing())
        .rows(list.iter().map(|g| {
            let (project, environment) = (g.s("project"), g.s("environment"));
            let id = format!("{project}-{environment}");
            let (name, whose) = match every(g) {
                true => ("Every project".to_string(), "every project".to_string()),
                false => (project.clone(), project.clone()),
            };
            let rest = match every(g) {
                true => " This also withdraws the projects you allowed one by one.",
                false => "",
            };
            vec![
                ui::two_lines(name, environment.clone()),
                ui::time(
                    SharedString::from(format!("allowed-{id}")),
                    &g.s("granted_at"),
                ),
                Button::new(SharedString::from(format!("disallow-{id}")), "Withdraw…")
                    .ghost()
                    .small()
                    .accessibility_label(format!("Withdraw {whose} from agents"))
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        let ask = crate::app::Ask {
                            title: format!("Withdraw {whose} from agents?").into(),
                            consequence: format!("Agents can no longer run programs with the {environment} values of {whose}.{rest} Programs already running keep what they received.").into(),
                            button: "Withdraw".into(),
                            destructive: true,
                        };
                        let req = Req::ProjectDisallow {
                            project: project.clone(),
                            environment: Some(environment.clone()),
                        };
                        s.confirm_act(ask, req, "Withdrawn.", |_, _, _, _| {}, w, cx)
                    }))
                    .into_any_element(),
            ]
        }));
    stack(sp(cx).sm)
        .child(table)
        .children(all)
        .into_any_element()
}

fn profiles(list: &[Value], cx: &mut Context<Studio>) -> AnyElement {
    if list.is_empty() {
        return ui::none("No profile is approved. Review one from its project page.");
    }
    Table::new("profiles", "Approved run profiles")
        .column(TableColumn::new("Profile"))
        .column(TableColumn::new("Command").grow(1.6))
        .column(TableColumn::new("Receives").width(150.))
        .column(TableColumn::new("").width(84.).trailing())
        .rows(list.iter().map(|p| {
            let command = strs(p, "command").join(" ");
            let refs = p
                .list("mapping")
                .iter()
                .filter(|m| m.opt("ref").is_some())
                .count();
            let revoked = p.opt("revoked_at").is_some();
            let (id, project) = (p.s("id"), p.s("project"));
            let sha = p.s("sha256");
            let name = ui::two_lines(p.s("profile"), format!("{project}, {}", p.s("environment")));
            let shown = Text::mono(command.clone()).truncate();
            vec![
                ui::tip(
                    SharedString::from(format!("profile-{id}")),
                    format!("Approved snapshot {}", &sha[..sha.len().min(12)]),
                    name,
                ),
                if revoked {
                    shown.tone(Tone::Tertiary).into_any_element()
                } else {
                    shown.into_any_element()
                },
                ui::quiet(ui::plural(refs, "reference")),
                if revoked {
                    Text::secondary("Revoked").into_any_element()
                } else {
                    Button::new(SharedString::from(format!("prevoke-{id}")), "Revoke…")
                        .ghost()
                        .small()
                        .accessibility_label(format!("Revoke {} of {project}", p.s("profile")))
                        .on_click(Studio::click(cx, move |s, w, cx| {
                            let ask = crate::app::Ask {
                                title: "Revoke this approval?".into(),
                                consequence: format!(
                                    "Agents can no longer run {command} for {project}."
                                )
                                .into(),
                                button: "Revoke".into(),
                                destructive: true,
                            };
                            let req = Req::ProfileRevoke { id: id.clone() };
                            s.confirm_act(ask, req, "Approval revoked.", |_, _, _, _| {}, w, cx)
                        }))
                        .into_any_element()
                },
            ]
        }))
        .into_any_element()
}
