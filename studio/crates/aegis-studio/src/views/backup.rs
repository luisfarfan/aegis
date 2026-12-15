//! Backup & recovery (P-32, P-33): create and check encrypted backups; restore stays in the
//! terminal, where the identity passphrase is asked (never in Studio).

use crate::app::Studio;
use crate::sheets;
use crate::ui;
use aegis_studio_core::json::Read;
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Styled, Window, div, px};
use prism_ui::prelude::*;

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let create = Button::new("bk-create", "Create…").primary().on_click(Studio::click(cx, |_, w, cx| {
        sheets::path::open(
            sheets::path::Spec {
                title: "Create a backup",
                label: "Save into folder",
                hint: "An encrypted file named aegis-<date>.age is written to this folder. It contains every sealed value, encrypted; anyone with your identity can open it.".into(),
                button: "Create backup",
                ok: String::new(),
                directory: true,
                destructive: false,
            },
            |p| Ok(Req::BackupCreate { directory: p.to_string() }),
            |s, v, w, cx| {
                toast(w, cx, Status::Success, format!("Backup written: {} secrets.", v["manifest"].n("secrets")), None);
                s.view.backup_result = Some(v);
            },
            w,
            cx,
        )
    }));
    let check = Button::new("bk-check", "Check…").outline().on_click(Studio::click(cx, |_, w, cx| {
        sheets::path::open(
            sheets::path::Spec {
                title: "Check a backup",
                label: "Backup file",
                hint: "Decrypted in memory and checked against its manifest. Nothing is restored or written.".into(),
                button: "Check backup",
                ok: String::new(),
                directory: false,
                destructive: false,
            },
            |p| Ok(Req::BackupVerify { path: p.to_string() }),
            |s, v, _, _| s.view.backup_check = Some(v),
            w,
            cx,
        )
    }));
    let mut results: Vec<AnyElement> = vec![];
    if let Some(m) = &s.view.backup_result {
        let man = &m["manifest"];
        results.push(
            Banner::new(Status::Success, "Backup written")
                .message(format!(
                    "{} with {}, in {}",
                    ui::plural(man.n("secrets").max(0) as usize, "secret"),
                    ui::plural(man.n("secret_versions").max(0) as usize, "version"),
                    forms::short_path(&m.s("path")),
                ))
                .into_any_element(),
        );
    }
    if let Some(c) = &s.view.backup_check {
        let man = &c["manifest"];
        let (readable, files) = (c.n("readable_vault_files"), c.n("vault_files"));
        let ok = readable == files;
        results.push(
            Banner::new(
                if ok { Status::Success } else { Status::Danger },
                if ok { "Backup intact" } else { "Backup incomplete" },
            )
            .message(format!(
                "{} backup from {}, AEGIS {}: {} secrets, {} versions. {readable} of {files} sealed files open with this vault.",
                ui::label(&man.s("format")),
                ui::exact(&man.s("created_at")),
                man.s("aegis_version"),
                man.n("secrets"),
                man.n("secret_versions"),
            ))
            .into_any_element(),
        );
    }
    let actions = SettingsGroup::new("backup", "Backups")
        .row(SettingsRow::new("Create a backup", create).description(
            "Every sealed value, encrypted to this vault's identity and to any recovery key you added.",
        ))
        .row(SettingsRow::new("Check a backup", check).description(
            "Opens it in memory and compares every entry with its manifest. Nothing is restored.",
        ))
        .footer("Agent sessions, approvals and run profiles are not included: a restored vault starts with no agent access.");
    let steps = List::new("recover", "Recover on a new machine")
        .row(step(
            1,
            "Keep the identity export apart from the backup",
            "aegis key export",
        ))
        .row(step(
            2,
            "On the new machine, restore into an empty AEGIS home",
            "aegis restore --from <backup> --identity-export <export>",
        ))
        .row(step(
            3,
            "Export the new identity, review the policy and issue new sessions",
            "aegis key export",
        ));
    ui::page(s, "Backup & recovery")
        .description("A backup is useless without your identity, so keep the two apart.")
        .children(results)
        .child(actions)
        .child(
            Section::new("Recover on a new machine")
                .description(
                    "In a terminal, which asks for the passphrase. It never passes through Studio.",
                )
                .child(steps),
        )
        .into_any_element()
}

/// A numbered instruction and the command to type.
fn step(n: usize, text: &'static str, command: &'static str) -> ListRow {
    ListRow::new(text)
        .subtitle(command)
        .leading(div().w(px(12.)).child(Text::secondary(n.to_string())))
}
