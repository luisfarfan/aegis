//! A sheet that asks for one absolute path, typed or chosen in the native picker, and runs
//! one request with it (authorize a directory, apply a policy, write or check a backup).

use crate::app::Studio;
use crate::sheets::{self, input, text};
use crate::ui::{sp, stack};
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement, PathPromptOptions, Render,
    SharedString, Styled, WeakEntity, Window, div, px,
};
use prism_ui::kit::InputState;
use prism_ui::prelude::*;
use serde_json::Value;
use std::rc::Rc;

type Build = Rc<dyn Fn(&str) -> Result<Req, String>>;
type Then = Rc<dyn Fn(&mut Studio, Value, &mut Window, &mut Context<Studio>)>;

pub struct PathSheet {
    studio: WeakEntity<Studio>,
    path: Entity<InputState>,
    label: SharedString,
    hint: SharedString,
    button: SharedString,
    ok: SharedString,
    directory: bool,
    destructive: bool,
    build: Build,
    then: Then,
    error: Option<SharedString>,
}

pub struct Spec {
    pub title: &'static str,
    pub label: &'static str,
    pub hint: String,
    pub button: &'static str,
    pub ok: String,
    pub directory: bool,
    pub destructive: bool,
}

pub fn open(
    spec: Spec,
    build: impl Fn(&str) -> Result<Req, String> + 'static,
    then: impl Fn(&mut Studio, Value, &mut Window, &mut Context<Studio>) + 'static,
    window: &mut Window,
    cx: &mut Context<Studio>,
) {
    let studio = cx.entity().downgrade();
    let view = cx.new(|cx| PathSheet {
        studio,
        path: input(
            if spec.directory {
                "/path/to/a/folder"
            } else {
                "/path/to/a/file"
            },
            "",
            window,
            cx,
        ),
        label: spec.label.into(),
        hint: spec.hint.into(),
        button: spec.button.into(),
        ok: spec.ok.into(),
        directory: spec.directory,
        destructive: spec.destructive,
        build: Rc::new(build),
        then: Rc::new(then),
        error: None,
    });
    sheets::show(spec.title, 560., view, window, cx);
}

impl Render for PathSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sp = sp(cx);
        let this = cx.entity().downgrade();
        let directory = self.directory;
        let choose =
            Button::new("path-choose", "Choose…")
                .outline()
                .on_click(move |_, window, cx| {
                    let rx = cx.prompt_for_paths(PathPromptOptions {
                        files: !directory,
                        directories: directory,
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
                                    t.path.update(cx, |st, cx| {
                                        st.set_value(p.display().to_string(), window, cx)
                                    });
                                    cx.notify();
                                });
                            }
                        })
                        .detach();
                });
        let (studio, build, then, ok, path) = (
            self.studio.clone(),
            self.build.clone(),
            self.then.clone(),
            self.ok.clone(),
            self.path.clone(),
        );
        let me = cx.entity().downgrade();
        let filled = !text(&self.path, cx).is_empty();
        stack(sp.md)
            .child(
                Field::new(
                    self.label.clone(),
                    div()
                        .flex()
                        .gap(px(sp.sm))
                        .child(div().flex_1().child(prism_ui::kit::Input::new(&self.path)))
                        .child(choose),
                )
                .description(self.hint.clone())
                .error(self.error.clone()),
            )
            .child(sheets::footer(
                "path-go",
                self.button.clone(),
                filled,
                self.destructive,
                move |_, window, cx| {
                    let p = match forms::absolute(&text(&path, cx)) {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = me.update(cx, |t, cx| {
                                t.error = Some(e.into());
                                cx.notify();
                            });
                            return;
                        }
                    };
                    match build(&p) {
                        Ok(req) => {
                            let then = then.clone();
                            sheets::submit(
                                &studio,
                                "Working",
                                req,
                                ok.clone(),
                                move |s, v, w, cx| then(s, v, w, cx),
                                window,
                                cx,
                            )
                        }
                        Err(e) => {
                            let _ = me.update(cx, |t, cx| {
                                t.error = Some(e.into());
                                cx.notify();
                            });
                        }
                    }
                },
            ))
    }
}
