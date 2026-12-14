//! First run (P-37): create the vault, choose the directories to inventory, run the first
//! scan.

use crate::app::{Slot, Studio};
use crate::ui::{self, sp, stack};
use crate::views::discovery;
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Styled, Window, div, px};
use prism_ui::prelude::*;

const STEPS: &[&str] = &["Create the vault", "Choose directories", "First scan"];

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let step = s.view.onboarding_step.min(2);
    let steps = Text::caption(format!(
        "Step {} of {}: {}",
        step + 1,
        STEPS.len(),
        STEPS[step]
    ));
    let body: AnyElement = match step {
        0 => {
            let backend = s.view.onboarding_backend;
            let file = backend == 1;
            let key = |ix: usize, label: &'static str, cx: &mut Context<Studio>| {
                Radio::new(("ob-backend", ix), label)
                    .position(ix, 2)
                    .checked(backend == ix)
                    .on_select({
                        let pick = Studio::on(cx, move |s, ix: usize, _, _| {
                            s.view.onboarding_backend = ix
                        });
                        move |window, cx| pick(ix, window, cx)
                    })
            };
            stack(sp.xl)
                .child(intro(
                    "Keep secrets out of your code and away from agents",
                    "AEGIS finds the credentials scattered across your projects, seals them in an encrypted vault on this Mac, and gives them only to the processes you allow.",
                    sp.sm,
                ))
                .child(
                    stack(sp.sm)
                        .child(Text::headline("Where should the vault key live?"))
                        .child(key(0, "System keychain (recommended)", cx))
                        .child(key(1, "Identity file", cx))
                        .child(Text::caption(if file {
                            "A file only your user can read. Use it where no keychain exists."
                        } else {
                            "macOS protects the key at rest."
                        })),
                )
                .child(ui::row(sp.sm).child(
                    Button::new(
                        "ob-init",
                        if s.busy.is_some() {
                            "Creating…"
                        } else {
                            "Create the vault"
                        },
                    )
                    .primary()
                    .large()
                    .disabled(s.busy.is_some())
                    .on_click(Studio::click(cx, |s, w, cx| {
                        let keychain = s.view.onboarding_backend == 0;
                        let backend = if keychain { "keychain" } else { "file" };
                        s.act(
                            "Creating the vault",
                            Req::Init {
                                backend: Some(backend.into()),
                            },
                            "Vault created.",
                            |s, _, _, _| s.view.onboarding_step = 1,
                            w,
                            cx,
                        );
                    })),
                ))
                .child(Text::caption("Agents that run as your user can still reach either one. Isolation & health explains how to separate them."))
                .into_any_element()
        }
        1 => {
            let roots: Vec<String> = match s.data(Req::Roots {}, cx) {
                Slot::Ready(v) => items(&v).iter().map(|r| r.s("path")).collect(),
                _ => vec![],
            };
            let n = roots.len();
            let folders = if n == 0 {
                ui::none("No directory yet.")
            } else {
                List::new("ob-roots", "Directories")
                    .rows(
                        roots
                            .iter()
                            .map(|r| ListRow::new(forms::short_path(r)).icon(IconName::Folder)),
                    )
                    .into_any_element()
            };
            stack(sp.xl)
                .child(intro(
                    "Which directories may AEGIS read?",
                    "Add the folders that hold your repositories. AEGIS reads only inside them and skips dependency and build folders.",
                    sp.sm,
                ))
                .child(
                    stack(sp.sm).child(folders).child(
                        ui::row(sp.sm).child(
                            Button::new("ob-add", "Add a directory…")
                                .outline()
                                .icon(IconName::FolderPlus)
                                .on_click(Studio::click(cx, |_, w, cx| discovery::add_root(w, cx))),
                        ),
                    ),
                )
                .child(
                    ui::row(sp.sm)
                        .child(
                            Button::new("ob-scan", "Scan now")
                                .primary()
                                .large()
                                .disabled(n == 0)
                                .on_click(Studio::click(cx, |s, w, cx| {
                                    s.view.onboarding_step = 2;
                                    discovery::start_scan(s, w, cx);
                                })),
                        )
                        .child(
                            Button::new("ob-skip", "Skip for now")
                                .ghost()
                                .large()
                                .on_click(Studio::click(cx, |s, _, cx| {
                                    s.view.onboarding_step = 3;
                                    cx.notify();
                                })),
                        ),
                )
                .into_any_element()
        }
        _ => {
            let done = !s.scan.running;
            stack(sp.xl)
                .child(intro(
                    if s.scan.result.is_some() {
                        "Inventory ready"
                    } else {
                        "Reading your projects"
                    },
                    "AEGIS records names and places. It never shows a value it finds.",
                    sp.sm,
                ))
                .children(discovery::scan_card(s, cx))
                .child(
                    ui::row(sp.sm).child(
                        Button::new("ob-done", "Open the overview")
                            .primary()
                            .large()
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
    // One centred column on the window itself: there is nothing else to separate it from.
    div()
        .id("onboarding")
        .size_full()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .items_center()
        .p(px(sp.xxl))
        .child(
            stack(sp.xl)
                .w_full()
                .max_w(px(520.))
                .my_auto()
                .child(
                    stack(sp.lg)
                        .items_start()
                        .child(crate::brand::mark(48., cx))
                        .child(steps),
                )
                .child(body),
        )
        .into_any_element()
}

fn intro(title: &'static str, text: &'static str, gap: f32) -> impl IntoElement {
    stack(gap)
        .child(Text::large_title(title))
        .child(Text::secondary(text))
}
