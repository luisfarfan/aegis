//! Machines & devices: machine identities (`aegis identity`), devices (`aegis device`) and
//! generated env files (`aegis env`). The owner API has no requests for them, so Studio
//! explains them and gives the command; it does not run them (owner decision: read-only +
//! CLI). Tokens and device packages are credentials and never pass through Studio.

use crate::app::Studio;
use crate::ui;
use prism_ui::gpui::{
    AnyElement, ClipboardItem, Context, IntoElement, ParentElement, SharedString, Window,
};
use prism_ui::prelude::*;

struct Group {
    title: &'static str,
    lede: &'static str,
    commands: &'static [(&'static str, &'static str)],
}

const GROUPS: &[Group] = &[
    Group {
        title: "Machine identities",
        lede: "For CI jobs and deployed apps. The policy decides what they may do.",
        commands: &[
            (
                "aegis identity list",
                "List identities, their scope and expiry",
            ),
            (
                "aegis identity add <name> --kind ci --ttl 30d --token-file <file>",
                "Create one, with its token in a private file",
            ),
            (
                "aegis identity rotate <name> --token-file <file>",
                "Replace its token at once",
            ),
            ("aegis identity remove <name>", "Revoke one"),
        ],
    },
    Group {
        title: "Devices",
        lede: "Your other machines, which exchange signed, encrypted packages of the references you grant. Compare the fingerprint on both screens first.",
        commands: &[
            (
                "aegis device card",
                "Show this device's card and fingerprint",
            ),
            (
                "aegis device add <card>",
                "Add another device from its card",
            ),
            (
                "aegis device list",
                "List devices and what they may receive",
            ),
            (
                "aegis device grant <name> 'aegis://namespace/environment/*'",
                "Share matching references with it",
            ),
            (
                "aegis device export <name> --out <file>",
                "Write a package for it",
            ),
            ("aegis device import <file>", "Verify and apply a package"),
            ("aegis device revoke <name>", "Stop all future transfers"),
        ],
    },
    Group {
        title: "Generated env files",
        lede: "For tools that cannot use aegis run: a private file git does not track, which AEGIS can check and remove.",
        commands: &[
            (
                "aegis env export --environment development",
                "Write a project's values to a private file",
            ),
            ("aegis env status", "See which files changed or are missing"),
            ("aegis env clean", "Overwrite and remove them"),
        ],
    },
];

pub fn render(s: &mut Studio, _window: &mut Window, _cx: &mut Context<Studio>) -> AnyElement {
    ui::page(s, "Machines & devices")
        .description("These commands issue credentials or move sealed values, so they run in the terminal, where tokens never pass through a window.")
        .children(GROUPS.iter().map(|g| {
            Section::new(g.title)
                .description(g.lede)
                .child(commands(g))
        }))
        .into_any_element()
}

fn commands(g: &Group) -> Table {
    Table::new(g.title, g.title)
        .column(TableColumn::new("To").grow(1.))
        .column(TableColumn::new("Command").grow(1.2))
        .column(TableColumn::new("").width(32.).trailing())
        .rows(g.commands.iter().map(|(command, what)| {
            let c = command.to_string();
            vec![
                Text::new(*what).truncate().into_any_element(),
                Text::mono(*command)
                    .tone(Tone::Secondary)
                    .truncate()
                    .into_any_element(),
                IconButton::new(
                    SharedString::from(format!("cp-{command}")),
                    IconName::Copy,
                    format!("Copy {command}"),
                )
                .tooltip("Copy the command")
                .small()
                .on_click(move |_, w, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(c.clone()));
                    toast(w, cx, Status::Success, "Command copied", None);
                })
                .into_any_element(),
            ]
        }))
}
