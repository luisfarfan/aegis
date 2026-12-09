//! Backup & recovery (P-32, P-33): create and check encrypted backups; restore stays in the
//! terminal, where the identity passphrase is asked (never in Studio).

use crate::app::Studio;
use crate::sheets;
use crate::ui::{self, sp, stack};
use aegis_studio_core::Req;
use aegis_studio_core::json::Read;
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Window};
use prism_ui::prelude::*;

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let create = Button::new("bk-create", "Create backup…").primary().icon(IconName::Archive).on_click(Studio::click(cx, |_, w, cx| {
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
    let check = Button::new("bk-check", "Check a backup…").tonal().icon(IconName::ShieldCheck).on_click(Studio::click(cx, |_, w, cx| {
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
    let mut parts: Vec<AnyElement> = vec![
        ui::section("Create a backup", None, cx),
        Text::secondary("The backup is encrypted to this vault's identity (and any recovery key you add from the terminal). Agent sessions, approvals and profiles are not carried over: a restored vault starts with no agent access.").into_any_element(),
        ui::row(sp.sm).child(create).into_any_element(),
    ];
    if let Some(m) = &s.view.backup_result {
        let man = &m["manifest"];
        parts.push(
            Banner::new(Status::Success, "Backup written")
                .message(format!(
                    "{}: {} secrets, {} versions, format {}.",
                    m.s("path"),
                    man.n("secrets"),
                    man.n("secret_versions"),
                    man.s("format")
                ))
                .into_any_element(),
        );
    }
    parts.push(ui::section("Check a backup", None, cx));
    parts.push(Text::secondary("Decrypts the backup in memory, checks every entry against its manifest and that every sealed file opens with this vault. Nothing is restored or written.").into_any_element());
    parts.push(ui::row(sp.sm).child(check).into_any_element());
    if let Some(c) = &s.view.backup_check {
        let man = &c["manifest"];
        let ok = c.n("readable_vault_files") == c.n("vault_files");
        parts.push(
            Banner::new(if ok { Status::Success } else { Status::Danger }, if ok { "Backup intact" } else { "Backup incomplete" })
                .message(format!(
                    "{} backup from {} (AEGIS {}): {} secrets, {} versions. {} of {} sealed files open with this vault.",
                    man.s("format"),
                    ui::when(&man.s("created_at")),
                    man.s("aegis_version"),
                    man.n("secrets"),
                    man.n("secret_versions"),
                    c.n("readable_vault_files"),
                    c.n("vault_files")
                ))
                .into_any_element(),
        );
    }
    parts.push(ui::section("Recover on a new machine", None, cx));
    parts.push(
        stack(sp.sm)
            .child(step(1, "Keep the identity export from `aegis key export` somewhere other than the backup, protected by its passphrase.", None))
            .child(step(2, "On the new machine, in a terminal. Restore needs an empty AEGIS home and asks for the passphrase there, never in Studio.", Some("aegis restore --from <backup> --identity-export <export>")))
            .child(step(3, "The restored vault gets a new identity. Export it again, review the restored policy, and issue new agent sessions.", None))
            .into_any_element(),
    );
    ui::page("Backup & recovery", Some("An encrypted copy of the vault and the registry. It is useless without your identity, so keep the two apart.".into()), parts, cx)
}

/// A numbered instruction, with the command to type when there is one.
pub fn step(n: usize, text: &str, command: Option<&str>) -> impl IntoElement {
    ui::row(8.)
        .items_start()
        .child(Badge::new(n.to_string()))
        .child(
            stack(4.)
                .child(Text::new(text.to_string()))
                .children(command.map(|c| Text::mono(c.to_string()))),
        )
}
