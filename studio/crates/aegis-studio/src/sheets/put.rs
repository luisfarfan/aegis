//! Store a value (P-20): typed (masked), pasted or read from a file. It goes straight to the
//! vault (over the owner plane after Touch ID in separate-user mode); Studio keeps no copy.

use crate::app::Studio;
use crate::sheets::{self, Choice, input, text};
use crate::ui::{self, sp, stack};
use aegis_studio_core::Route;
use aegis_studio_core::forms::{self, SECRET_TYPES};
use aegis_studio_core::json::Read;
use aegis_studio_core::values::NewValue;
use prism_ui::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement, PathPromptOptions, Render,
    SharedString, Styled, WeakEntity, Window, div, px,
};
use prism_ui::kit::InputState;
use prism_ui::prelude::*;
use std::path::PathBuf;

pub struct PutSheet {
    studio: WeakEntity<Studio>,
    fixed: Option<String>,
    reference: Entity<InputState>,
    kind: Entity<Choice>,
    value: Entity<InputState>,
    description: Entity<InputState>,
    file: Option<PathBuf>,
    error: Option<SharedString>,
    /// A Store in flight: a second click must not store a second version.
    storing: bool,
}

pub fn open(
    s: &mut Studio,
    reference: Option<String>,
    window: &mut Window,
    cx: &mut Context<Studio>,
) {
    let _ = s;
    show(reference, "", window, cx)
}

/// A new secret whose reference an agent already prepared.
pub fn open_prepared(reference: &str, window: &mut Window, cx: &mut Context<Studio>) {
    show(None, reference, window, cx)
}

fn show(reference: Option<String>, prepared: &str, window: &mut Window, cx: &mut Context<Studio>) {
    let studio = cx.entity().downgrade();
    let title = if reference.is_some() {
        "Store a new value"
    } else {
        "New secret"
    };
    let view = cx.new(|cx| {
        let mut labels: Vec<String> = vec![if reference.is_some() {
            "Keep the current type".into()
        } else {
            ui::label("generic")
        }];
        labels.extend(SECRET_TYPES.iter().skip(1).map(|t| ui::label(t)));
        PutSheet {
            studio,
            reference: input(
                "aegis://payments/development/stripe-key",
                reference.as_deref().unwrap_or(prepared),
                window,
                cx,
            ),
            fixed: reference,
            kind: sheets::select(labels, Some(0), window, cx),
            value: cx.new(|cx| {
                InputState::new(window, cx)
                    .masked(true)
                    .placeholder("Hidden while you type")
            }),
            description: input("What it is for", "", window, cx),
            file: None,
            error: None,
            storing: false,
        }
    });
    let secret = view.read(cx).value.clone();
    sheets::show_clearing(title, 600., view, secret, window, cx);
}

impl PutSheet {
    /// The core's type name, or None to keep / default.
    fn kind(&self, cx: &prism_ui::gpui::App) -> Option<String> {
        let label = sheets::chosen(&self.kind, cx)?;
        SECRET_TYPES
            .iter()
            .skip(1)
            .find(|x| ui::label(x) == label)
            .map(|x| x.to_string())
    }
}

impl Render for PutSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sp = sp(cx);
        let kind = self.kind(cx);
        let file_like = kind.as_deref().is_some_and(forms::is_file_type);
        let this = cx.entity().downgrade();
        let pick = Button::new(
            "put-file",
            if self.file.is_some() {
                "Choose another file…"
            } else {
                "Choose a file…"
            },
        )
        .outline()
        .icon(IconName::FileUp)
        .on_click(move |_, window, cx| {
            let rx = cx.prompt_for_paths(PathPromptOptions {
                files: true,
                directories: false,
                multiple: false,
                prompt: None,
            });
            let this = this.clone();
            window
                .spawn(cx, async move |cx| {
                    if let Ok(Ok(Some(paths))) = rx.await {
                        let _ = this.update(cx, |t, cx| {
                            t.file = paths.into_iter().next();
                            cx.notify();
                        });
                    }
                })
                .detach();
        });
        let has_value = self.file.is_some() || !self.value.read(cx).value().is_empty();
        let ready = has_value && (self.fixed.is_some() || !text(&self.reference, cx).is_empty());
        let mut body = stack(sp.md).child(Text::secondary(match &self.fixed {
            Some(reference) => format!("The current value of {reference} stays as an earlier version you can restore. Projects that use it receive the new one at their next aegis run."),
            None => "Sealed in the vault on this Mac. Projects receive it through its reference, never from a file. If the reference already has a value, that one stays as an earlier version.".into(),
        }));
        if self.fixed.is_none() {
            body = body.child(
                Field::new("Reference", prism_ui::kit::Input::new(&self.reference))
                    .description("aegis://namespace/environment/name"),
            );
        }
        body = body.child({
            let field = Field::new(
                "Type",
                prism_ui::select(&self.kind, ControlSize::Medium, cx),
            );
            match kind.as_deref() {
                Some("certificate" | "private_key") => {
                    field.description("Checked for well-formed PEM blocks.")
                }
                _ => field,
            }
        });
        if file_like || self.file.is_some() {
            body = body.child(
                Field::new(
                    "File",
                    div()
                        .flex()
                        .items_center()
                        .gap(px(sp.sm))
                        .child(pick)
                        .children(
                            self.file
                                .as_ref()
                                .map(|f| Text::mono(forms::short_path(&f.display().to_string()))),
                        ),
                )
                .description("Read byte for byte; the file is not modified. Up to 1 MiB."),
            );
        }
        if self.file.is_none() {
            body = body.child(
                Field::new("Value", prism_ui::kit::Input::new(&self.value)).description(
                    "Never shown while you type. Studio keeps no copy once it is stored.",
                ),
            );
        }
        if self.fixed.is_none() {
            body = body.child(Field::new(
                "Description (optional)",
                prism_ui::kit::Input::new(&self.description),
            ));
        }
        if let Some(e) = &self.error {
            body = body.child(Banner::new(Status::Danger, "Not stored").message(e.clone()));
        }
        let me = cx.entity().downgrade();
        let studio = self.studio.clone();
        body.child(sheets::footer(
            "put-go",
            "Store",
            ready && !self.storing,
            false,
            move |_, window, cx| {
                let Some(r) = me.upgrade() else { return };
                let (reference, kind, description, file, value_state, fixed) = {
                    let t = r.read(cx);
                    (
                        t.fixed.clone().unwrap_or_else(|| text(&t.reference, cx)),
                        t.kind(cx),
                        Some(text(&t.description, cx))
                            .filter(|d| !d.is_empty() && t.fixed.is_none()),
                        t.file.clone(),
                        t.value.clone(),
                        t.fixed.is_some(),
                    )
                };
                if r.read(cx).storing {
                    return;
                }
                // Typed text is encoded here and leaves the input at once. A file is read on
                // a background thread with the request (it may be on a slow disk).
                let typed = match &file {
                    Some(_) => None,
                    None => Some(NewValue::from_text(&value_state.read(cx).value())),
                };
                value_state.update(cx, |st, cx| st.set_value("", window, cx));
                let typed = match typed.transpose() {
                    Ok(n) => n,
                    Err(e) => {
                        r.update(cx, |t, cx| {
                            t.error = Some(e.into());
                            cx.notify();
                        });
                        return;
                    }
                };
                r.update(cx, |t, cx| {
                    t.storing = true;
                    t.error = None;
                    cx.notify();
                });
                let Some(st) = studio.upgrade() else { return };
                let backend = st.read(cx).backend.clone();
                st.update(cx, |s, cx| {
                    s.busy = Some("Storing".into());
                    cx.notify();
                });
                let me2 = me.clone();
                let studio2 = studio.clone();
                window
                    .spawn(cx, async move |cx| {
                        let r2 = reference.clone();
                        let res = cx
                            .background_spawn(async move {
                                let new = match (typed, file) {
                                    (Some(n), _) => n,
                                    (None, Some(f)) => NewValue::from_file(&f)?,
                                    (None, None) => return Err("nothing to store".to_string()),
                                };
                                new.put(&*backend, &r2, kind, description)
                            })
                            .await;
                        let _ = studio2.update_in(cx, |s, window, cx| {
                            s.busy = None;
                            s.mode = s.backend.mode();
                            match res {
                                Ok(v) => {
                                    s.invalidate(cx);
                                    toast(
                                        window,
                                        cx,
                                        Status::Success,
                                        format!(
                                            "{} is now at version {}.",
                                            v.s("ref"),
                                            v.n("version")
                                        ),
                                        None,
                                    );
                                    prism_ui::kit::WindowExt::close_dialog(window, cx);
                                    if !fixed {
                                        s.go(Route::Secrets(Some(v.s("ref"))), cx);
                                    }
                                }
                                Err(e) => {
                                    let _ = me2.update(cx, |t, cx| {
                                        t.storing = false;
                                        t.error = Some(e.into());
                                        cx.notify();
                                    });
                                }
                            }
                        });
                    })
                    .detach();
            },
        ))
    }
}
