//! Set up every project of a folder (P-28): choose it, see what would happen in each project,
//! confirm once. The work and the values are in `aegis_studio_core::setup`.

use crate::app::Studio;
use crate::sheets::{self, input, text};
use crate::ui::{self, sp, stack};
use aegis_studio_core::setup::{self, Look};
use aegis_studio_core::{Backend, forms};
use prism_ui::gpui::{
    AppContext as _, Context, Entity, InteractiveElement, IntoElement, ParentElement,
    PathPromptOptions, Render, StatefulInteractiveElement, Styled, WeakEntity, Window, div, px,
};
use prism_ui::kit::{InputState, WindowExt as _};
use prism_ui::prelude::*;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

enum State {
    Choosing,
    Looking,
    Failed(String),
    Ready(Rc<RefCell<Look>>),
}

pub struct SetupSheet {
    studio: WeakEntity<Studio>,
    backend: Arc<dyn Backend>,
    path: Entity<InputState>,
    state: State,
}

/// `dir` starts the look right away.
pub fn open(s: &mut Studio, dir: Option<String>, window: &mut Window, cx: &mut Context<Studio>) {
    let studio = cx.entity().downgrade();
    let backend = s.backend.clone();
    let view = cx.new(|cx| SetupSheet {
        studio,
        backend,
        path: input(
            "/path/to/your/projects",
            dir.as_deref().unwrap_or(""),
            window,
            cx,
        ),
        state: State::Choosing,
    });
    if let Some(d) = dir {
        view.update(cx, |t, cx| t.look(d, cx));
    }
    sheets::show("Set up projects", 640., view, window, cx);
}

impl SetupSheet {
    fn look(&mut self, dir: String, cx: &mut Context<Self>) {
        let dir = match forms::absolute(&dir) {
            Ok(d) => d,
            Err(e) => {
                self.state = State::Failed(e);
                return cx.notify();
            }
        };
        let backend = self.backend.clone();
        self.state = State::Looking;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let r = cx
                .background_spawn(async move { setup::look(&*backend, &dir) })
                .await;
            let _ = this.update(cx, |t, cx| {
                t.state = match r {
                    Ok(l) => State::Ready(Rc::new(RefCell::new(l))),
                    Err(e) => State::Failed(e),
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn choose(cx: &mut Context<Self>) -> Button {
        let this = cx.entity().downgrade();
        Button::new("setup-choose", "Choose…")
            .outline()
            .on_click(move |_, window, cx| {
                let rx = cx.prompt_for_paths(PathPromptOptions {
                    files: false,
                    directories: true,
                    multiple: false,
                    prompt: None,
                });
                let this = this.clone();
                window
                    .spawn(cx, async move |cx| {
                        if let Ok(Ok(Some(paths))) = rx.await
                            && let Some(p) = paths.into_iter().next()
                        {
                            let _ = this.update_in(cx, |t, window, cx| {
                                let p = p.display().to_string();
                                t.path
                                    .update(cx, |st, cx| st.set_value(p.clone(), window, cx));
                                t.look(p, cx);
                            });
                        }
                    })
                    .detach();
            })
    }
}

/// After the owner confirmed: write the manifests and say what could not be written.
fn finish(look: &Look, window: &mut Window, cx: &mut prism_ui::gpui::App) {
    let failed = look.write();
    if let Some(first) = failed.first() {
        let more = match failed.len() {
            1 => String::new(),
            n => format!(" (and {} more)", n - 1),
        };
        toast(
            window,
            cx,
            Status::Danger,
            "Some aegis.yaml could not be written",
            Some(format!("{first}{more}").into()),
        );
    }
}

impl Render for SetupSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sp = sp(cx);
        let field = Field::new(
            "Folder with your projects",
            div()
                .flex()
                .gap(px(sp.sm))
                .child(div().flex_1().child(prism_ui::kit::Input::new(&self.path)))
                .child(Self::choose(cx)),
        )
        .description("Studio looks for repositories in it and shows you what it would do. Nothing changes until you confirm.");
        let body = match &self.state {
            State::Choosing => None,
            State::Looking => Some(
                stack(sp.xs)
                    .child(Spinner::new())
                    .child(Text::caption(
                        "Looking at each project… this can take a minute.",
                    ))
                    .into_any_element(),
            ),
            State::Failed(e) => Some(
                Banner::new(Status::Danger, "Cannot set up this folder")
                    .message(e.clone())
                    .into_any_element(),
            ),
            State::Ready(l) if l.borrow().is_done() => Some(
                Banner::new(Status::Success, "Everything is set up")
                    .message("Agents can use the development values of every project here.")
                    .into_any_element(),
            ),
            State::Ready(l) => {
                let l = l.borrow();
                let rows = l.rows().into_iter().enumerate().map(|(i, r)| {
                    let this = cx.entity().downgrade();
                    let dir = r.dir;
                    let check = Checkbox::new(("setup-project", i))
                        .checked(r.chosen)
                        .disabled(r.failed)
                        .accessibility_label(format!("Set up {}", r.name))
                        .on_change(move |on, _, cx| {
                            let _ = this.update(cx, |t, cx| {
                                if let State::Ready(l) = &t.state {
                                    l.borrow_mut().choose(&dir, on);
                                }
                                cx.notify();
                            });
                        });
                    ListRow::new(r.name).subtitle(r.detail).leading(check)
                });
                let access = match l.allowed() {
                    true => "Agents can already use the development values of every project.",
                    false => {
                        "Agents on this Mac will be able to run any command with the development values of every project, those you create later included, so they can read those values. Never those stored as production. You can withdraw it in Agents."
                    }
                };
                Some(
                    stack(sp.md)
                        .child(
                            div()
                                .id("setup-projects")
                                .max_h(px(300.))
                                .overflow_y_scroll()
                                .child(List::new("setup-list", "Projects to set up").rows(rows)),
                        )
                        .child(Text::secondary(format!(
                            "This writes {} and stores {} from local .env files, which are not modified. Leave out the projects whose .env holds production credentials: AEGIS cannot always tell. {access}",
                            ui::plural(l.manifests(), "aegis.yaml file"),
                            ui::plural(l.values(), "value"),
                        )))
                        .into_any_element(),
                )
            }
        };
        let ready = match &self.state {
            State::Ready(l) if !l.borrow().is_done() => Some(l.clone()),
            _ => None,
        };
        let filled = !text(&self.path, cx).is_empty() && !matches!(self.state, State::Looking);
        let (studio, me, path) = (
            self.studio.clone(),
            cx.entity().downgrade(),
            self.path.clone(),
        );
        let work = ready.as_ref().is_some_and(|l| l.borrow().has_work());
        let footer = match ready {
            None => sheets::footer("setup-look", "Look", filled, false, move |_, _, cx| {
                let dir = text(&path, cx);
                let _ = me.update(cx, |t, cx| t.look(dir, cx));
            })
            .into_any_element(),
            Some(l) => sheets::footer("setup-go", "Set up", work, false, move |_, window, cx| {
                let request = l.borrow().request();
                match request {
                    Ok(Some(req)) => {
                        let l = l.clone();
                        sheets::submit(
                            &studio,
                            "Setting up your projects",
                            req,
                            "Your projects are set up. Review and commit each aegis.yaml.",
                            move |_, _, window, cx| finish(&l.borrow(), window, cx),
                            window,
                            cx,
                        );
                    }
                    Ok(None) => {
                        window.close_dialog(cx);
                        finish(&l.borrow(), window, cx);
                    }
                    Err(e) => {
                        let _ = me.update(cx, |t, cx| {
                            t.state = State::Failed(e);
                            cx.notify();
                        });
                    }
                }
            })
            .into_any_element(),
        };
        stack(sp.md).child(field).children(body).child(footer)
    }
}
