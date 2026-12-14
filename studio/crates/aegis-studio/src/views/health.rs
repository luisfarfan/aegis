//! Isolation & health (P-34): agent isolation, doctor checks, and how Studio is connected.

use crate::app::{Slot, Studio};
use crate::ui::{self, sp, stack};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{ModeInfo, Req};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Window};
use prism_ui::prelude::*;
use serde_json::Value;

fn label(name: &str) -> String {
    match name {
        "home" => "AEGIS home",
        "vault" => "Vault",
        "identity" => "Identity",
        "registry" => "Registry",
        "audit_chain" => "Audit log",
        "agent_isolation" => "Agent isolation",
        "require_isolation" => "Policy requires isolation",
        "gateway" => "Gateway",
        "keychain" => "Keychain",
        o => o,
    }
    .to_string()
}

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let mut description =
        "Whether agents can reach the vault, and whether AEGIS is sound.".to_string();
    if let Slot::Ready(v) = s.data(Req::Doctor {}, cx) {
        let open = items(&v).iter().filter(|c| c.s("status") != "ok").count();
        description = match open {
            0 => "Everything is in order.".into(),
            1 => "One check needs attention.".into(),
            n => format!("{n} checks need attention."),
        };
    }
    let body = s.with(Req::Doctor {}, cx, |_, v, cx| {
        let checks = items(v);
        let exposed = checks
            .iter()
            .find(|c| c.s("name") == "agent_isolation" && c.s("status") != "ok");
        let banner = exposed.map(|c| {
            Banner::new(Status::Warning, "Agents run as you")
                .message(format!("{} In separate-user mode the vault belongs to a dedicated OS user and agents talk to it through the gateway socket. An agent then cannot read the identity, even with full access to your account. An administrator sets it up once: see docs/isolation.md.", c.s("detail")))
        });
        // What needs attention first.
        let (open, sound): (Vec<&Value>, Vec<&Value>) =
            checks.iter().partition(|c| c.s("status") != "ok");
        let group = open.into_iter().chain(sound).fold(
            SettingsGroup::new("checks", "Checks"),
            |group, c| {
                group.row(
                    SettingsRow::new(label(&c.s("name")), state(&c.s("status")))
                        .description(ui::sentence(&c.s("detail"))),
                )
            },
        );
        stack(sp(cx).xl)
            .children(banner)
            .child(group)
            .into_any_element()
    });
    let mut about = PropertyList::new().row("Version", env!("CARGO_PKG_VERSION"));
    about = match &s.mode {
        ModeInfo::Owner { socket, .. } => about
            .row("Connected to", "The custodian's owner plane")
            .row_with("Socket", Text::mono(socket.display().to_string()))
            .row(
                "Touch ID",
                "Opens a 10-minute session. Showing, copying or changing a value asks again.",
            ),
        ModeInfo::Local => about.row("Connected to", "Your own vault"),
    };
    ui::page(s, "Isolation & health")
        .description(description)
        .child(body)
        .child(
            Section::new("About AEGIS Studio").child(about).child(Text::caption(
                "Studio shows a value only when you ask. A copy goes to the clipboard without passing through this window. It never holds a session token or a provider credential.",
            )),
        )
        .into_any_element()
}

/// A quiet check mark for what is sound, a badge for what is not.
fn state(status: &str) -> AnyElement {
    match status {
        "ok" => Icon::new(IconName::Check)
            .size(16.)
            .tone(Tone::Success)
            .into_any_element(),
        "fail" => Badge::new("Failed")
            .status(Status::Danger)
            .into_any_element(),
        _ => Badge::new("Attention")
            .status(Status::Warning)
            .into_any_element(),
    }
}
