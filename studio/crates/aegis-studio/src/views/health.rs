//! Isolation & health (P-34): agent isolation, doctor checks, and how Studio is connected.

use crate::app::Studio;
use crate::ui::{self, sp, stack};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{ModeInfo, Req};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Styled, Window, div, px};
use prism_ui::prelude::*;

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

fn status(st: &str) -> Status {
    match st {
        "ok" => Status::Success,
        "fail" => Status::Danger,
        _ => Status::Warning,
    }
}

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let body = s.with(Req::Doctor {}, cx, |_, v, cx| {
        let checks = items(v);
        let mut parts: Vec<AnyElement> = vec![];
        if let Some(iso) = checks.iter().find(|c| c.s("name") == "agent_isolation") {
            let ok = iso.s("status") == "ok";
            let mut msg = iso.s("detail");
            if !ok {
                msg.push_str(" In separate-user mode the vault belongs to a dedicated OS user and agents talk to it through the gateway socket. An agent then cannot read the identity, even with full access to your account. Setup: docs/isolation.md (needs an administrator to create the user).");
            }
            let b = Banner::new(if ok { Status::Success } else { Status::Warning }, format!("Agent isolation: {}", if ok { "separate OS user" } else { "same OS user" })).message(msg);
            parts.push(b.into_any_element());
        }
        parts.push(ui::section("Checks", None, cx));
        parts.push(
            stack(sp.xxs)
                .children(checks.iter().map(|c| {
                    div()
                        .flex()
                        .items_center()
                        .gap(px(sp.md))
                        .py(px(sp.xxs))
                        .child(div().w(px(sp.xxxl * 1.5)).child(Badge::new(c.s("status")).status(status(&c.s("status")))))
                        .child(div().w(px(sp.xxxl * 4.)).child(Text::new(label(&c.s("name")))))
                        .child(div().flex_1().min_w_0().child(Text::secondary(c.s("detail"))))
                }))
                .into_any_element(),
        );
        stack(sp.md).children(parts).into_any_element()
    });
    let about = match &s.mode {
        ModeInfo::Owner { socket, .. } => format!(
            "AEGIS Studio {}, native, connected to the custodian's owner plane ({}). Touch ID opens a 10-minute session; showing, copying or changing a value asks again.",
            env!("CARGO_PKG_VERSION"),
            socket.display()
        ),
        ModeInfo::Local => format!(
            "AEGIS Studio {}, native, connected to your own vault.",
            env!("CARGO_PKG_VERSION")
        ),
    };
    ui::page(
        "Isolation & health",
        Some("Whether agents can reach the vault, and whether the installation is sound.".into()),
        vec![
            body,
            ui::section("About", None, cx),
            Text::secondary(format!("{about} Studio returns a value only when you ask to show one; copies go to the clipboard without passing through this window. It never returns a session token or a provider credential.")).into_any_element(),
        ],
        cx,
    )
}
