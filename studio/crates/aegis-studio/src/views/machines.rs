//! Machines & devices: machine identities (`aegis identity`), devices (`aegis device`) and
//! generated env files (`aegis env`). The owner API has no requests for them, so Studio
//! explains them and gives the command; it does not run them (owner decision: read-only +
//! CLI). Tokens and device packages are credentials and never pass through Studio.

use crate::app::Studio;
use crate::ui::{self, sp, stack};
use prism_ui::gpui::{
    AnyElement, ClipboardItem, Context, IntoElement, ParentElement, SharedString, Styled, Window,
    div, px,
};
use prism_ui::prelude::*;

struct Group {
    title: &'static str,
    icon: IconName,
    lede: &'static str,
    commands: &'static [(&'static str, &'static str)],
}

const GROUPS: &[Group] = &[
    Group {
        title: "Machine identities",
        icon: IconName::Server,
        lede: "Non-human principals for CI jobs and deployed apps. An identity's token is shown once in the terminal or written to a 0600 file; the policy decides what it may do.",
        commands: &[
            (
                "aegis identity list",
                "Identities, their kind, scope and expiry",
            ),
            (
                "aegis identity add <name> --kind ci --ttl 30d --token-file <file>",
                "Create one; the token goes to a new private file",
            ),
            (
                "aegis identity rotate <name> --token-file <file>",
                "New token, same scope; the old one stops working at once",
            ),
            ("aegis identity remove <name>", "Revoke it"),
        ],
    },
    Group {
        title: "Devices",
        icon: IconName::Laptop,
        lede: "Other machines of yours that exchange encrypted, signed packages of the references you grant. Compare the fingerprint on both screens before adding a device.",
        commands: &[
            ("aegis device card", "This device's card and fingerprint"),
            (
                "aegis device add <card>",
                "Register another device from its card",
            ),
            ("aegis device list", "Devices, grants and package counters"),
            (
                "aegis device grant <name> 'aegis://namespace/environment/*'",
                "Allow matching references to flow to and from it",
            ),
            (
                "aegis device export <name> --out <file>",
                "Write a package of the granted references",
            ),
            (
                "aegis device import <file>",
                "Verify and apply a package made for this device",
            ),
            ("aegis device revoke <name>", "Stop all future transfers"),
        ],
    },
    Group {
        title: "Generated env files",
        icon: IconName::FileKey,
        lede: "For tools that cannot use `aegis run`: a 0600 file git would not track, registered so AEGIS can report drift and remove it. Production-tier environments need an explicit flag.",
        commands: &[
            (
                "aegis env export --environment development",
                "Write the manifest's values to a private file",
            ),
            ("aegis env status", "Current, drift, edited or missing"),
            ("aegis env clean", "Overwrite and remove generated files"),
        ],
    },
];

pub fn render(_s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let mut parts: Vec<AnyElement> = vec![
        Banner::new(Status::Info, "Managed from the terminal")
            .message("These features issue credentials or move sealed values between machines, so AEGIS keeps them in the CLI, where tokens and passphrases never pass through a window. Copying a command copies only the command.")
            .into_any_element(),
    ];
    for g in GROUPS {
        parts.push(
            Card::new(SharedString::from(g.title))
                .child(
                    stack(sp.sm)
                        .child(
                            ui::row(sp.sm)
                                .child(Icon::new(g.icon).tone(Tone::Accent))
                                .child(Text::headline(g.title)),
                        )
                        .child(Text::secondary(g.lede))
                        .children(g.commands.iter().map(|(cmd, what)| {
                            let c = cmd.to_string();
                            div()
                                .flex()
                                .items_center()
                                .gap(px(sp.md))
                                .child(div().flex_1().min_w_0().child(Text::mono(*cmd).truncate()))
                                .child(div().w(px(sp.xxxl * 7.)).child(Text::caption(*what)))
                                .child(
                                    IconButton::new(
                                        SharedString::from(format!("cp-{cmd}")),
                                        IconName::Copy,
                                        "Copy the command",
                                    )
                                    .on_click(
                                        move |_, w, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                c.clone(),
                                            ));
                                            toast(w, cx, Status::Success, "Command copied", None);
                                        },
                                    ),
                                )
                        })),
                )
                .into_any_element(),
        );
    }
    ui::page("Machines & devices", Some("Identities for CI and apps, your other devices, and env files for tools that cannot use `aegis run`.".into()), parts, cx)
}
