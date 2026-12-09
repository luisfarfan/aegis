//! First run (P-37): create the vault, choose the directories to inventory, run the first
//! scan.

use crate::app::{Slot, Studio};
use crate::ui::{sp, stack};
use crate::views::discovery;
use aegis_studio_core::Req;
use aegis_studio_core::json::{Read, items};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Styled, Window, div, px};
use prism_ui::prelude::*;

const STEPS: &[&str] = &["Create the vault", "Choose directories", "First scan"];

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let step = s.view.onboarding_step.min(2);
    let steps = div()
        .flex()
        .gap(px(sp.sm))
        .children(STEPS.iter().enumerate().map(|(i, l)| {
            let b = Badge::new(format!("{}. {l}", i + 1));
            if i == step {
                b.status(Status::Accent)
            } else if i < step {
                b.status(Status::Success)
            } else {
                b
            }
        }));
    let body: AnyElement = match step {
        0 => {
            let backend = s.view.onboarding_backend;
            stack(sp.md)
                .child(Text::large_title("Keep secrets out of your code and away from agents"))
                .child(Text::secondary("AEGIS finds the credentials scattered across your projects, seals them in a local encrypted vault and injects them only into the processes you allow. Studio shows names, places and relationships; a value appears only when you ask for it."))
                .child(Text::headline("Where should the vault key live?"))
                .child(
                    SegmentedControl::new("ob-backend")
                        .options(vec!["System keychain (recommended)", "Identity file"])
                        .selected(backend)
                        .on_select(Studio::on(cx, |s, ix: usize, _, _| s.view.onboarding_backend = ix)),
                )
                .child(Text::caption(if backend == 0 {
                    "The key is protected at rest by the operating system."
                } else {
                    "A file readable only by your user. Use it where no keychain exists."
                }))
                .child(Text::caption("Neither choice isolates AEGIS from agents running as your user. For that, set up separate-user mode later from Isolation & health."))
                .child(div().flex().child(Button::new("ob-init", if s.busy.is_some() { "Creating…" } else { "Create the vault" }).primary().disabled(s.busy.is_some()).on_click(Studio::click(cx, |s, w, cx| {
                    let keychain = s.view.onboarding_backend == 0;
                    let backend = if keychain { "keychain" } else { "file" };
                    s.act("Creating the vault", Req::Init { backend: Some(backend.into()) }, "Vault created.", |s, _, _, _| s.view.onboarding_step = 1, w, cx);
                }))))
                .into_any_element()
        }
        1 => {
            let roots: Vec<String> = match s.data(Req::Roots {}, cx) {
                Slot::Ready(v) => items(&v).iter().map(|r| r.s("path")).collect(),
                _ => vec![],
            };
            let n = roots.len();
            stack(sp.md)
                .child(Text::large_title("Which directories may AEGIS read?"))
                .child(Text::secondary("Add the folders that hold your repositories. AEGIS reads only inside them, skips dependency and build folders, and never follows links out of them. Your home directory and / are refused."))
                .child(div().flex().child(Button::new("ob-add", "Add a directory…").tonal().icon(IconName::FolderPlus).on_click(Studio::click(cx, |_, w, cx| discovery::add_root(w, cx)))))
                .child(stack(sp.xxs).children(roots.into_iter().map(Text::mono)))
                .child(
                    div()
                        .flex()
                        .gap(px(sp.sm))
                        .child(Button::new("ob-skip", "Skip for now").ghost().on_click(Studio::click(cx, |s, _, cx| {
                            s.view.onboarding_step = 3;
                            cx.notify();
                        })))
                        .child(Button::new("ob-scan", if n == 1 { "Scan this directory" } else { "Scan these directories" }).primary().disabled(n == 0).on_click(Studio::click(cx, |s, w, cx| {
                            s.view.onboarding_step = 2;
                            discovery::start_scan(s, w, cx);
                        }))),
                )
                .into_any_element()
        }
        _ => {
            let done = !s.scan.running;
            stack(sp.md)
                .child(Text::large_title(if s.scan.result.is_some() {
                    "Inventory ready"
                } else {
                    "Reading your projects"
                }))
                .children(discovery::scan_card(s, cx))
                .child(
                    div().flex().child(
                        Button::new("ob-done", "Open the overview")
                            .primary()
                            .disabled(!done)
                            .on_click(Studio::click(cx, |s, _, cx| {
                                s.view.onboarding_step = 3;
                                s.invalidate(cx);
                            })),
                    ),
                )
                .into_any_element()
        }
    };
    div()
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .child(
            Card::new("onboarding").material(Material::Glass).child(
                stack(sp.xl)
                    .w(px(sp.xxxl * 16.))
                    .p(px(sp.lg))
                    .child(ui_mark(cx))
                    .child(steps)
                    .child(body),
            ),
        )
        .into_any_element()
}

fn ui_mark(cx: &Context<Studio>) -> impl IntoElement {
    crate::ui::row(sp(cx).sm)
        .child(Icon::new(IconName::ShieldCheck).tone(Tone::Accent))
        .child(Text::headline("AEGIS Studio"))
}
