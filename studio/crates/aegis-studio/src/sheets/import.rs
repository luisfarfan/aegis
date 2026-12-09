//! Import keys of one indexed dotenv file into the vault (P-14): preview, choose keys,
//! confirm. The file is not modified.

use crate::app::Studio;
use crate::sheets::{self, input, text};
use crate::ui::{sp, stack};
use aegis_studio_core::forms;
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Backend, Req, send};
use prism_ui::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement, Render, SharedString, Styled,
    Subscription, WeakEntity, Window, div, px,
};
use prism_ui::kit::{InputEvent, InputState};
use prism_ui::prelude::*;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

pub struct ImportSheet {
    studio: WeakEntity<Studio>,
    backend: Arc<dyn Backend>,
    file: String,
    only: Option<String>,
    namespace: Entity<InputState>,
    environment: Entity<InputState>,
    plan: Option<Result<Vec<(String, String)>, String>>,
    picked: BTreeSet<String>,
    generation: u64,
    _subs: Vec<Subscription>,
}

pub fn open(
    s: &mut Studio,
    file: String,
    project: Option<String>,
    only: Option<String>,
    window: &mut Window,
    cx: &mut Context<Studio>,
) {
    let studio = cx.entity().downgrade();
    let backend = s.backend.clone();
    let view = cx.new(|cx| {
        let namespace = input(
            "namespace",
            &forms::namespace_for(project.as_deref()),
            window,
            cx,
        );
        let environment = input("environment", &forms::environment_for(&file), window, cx);
        let subs = [&namespace, &environment]
            .into_iter()
            .map(|i| {
                cx.subscribe_in(
                    i,
                    window,
                    |this: &mut ImportSheet, _, ev: &InputEvent, _, cx| {
                        if matches!(ev, InputEvent::Change) {
                            this.preview(cx);
                        }
                    },
                )
            })
            .collect();
        let mut v = ImportSheet {
            studio,
            backend,
            file,
            only,
            namespace,
            environment,
            plan: None,
            picked: BTreeSet::new(),
            generation: 0,
            _subs: subs,
        };
        v.preview(cx);
        v
    });
    sheets::show("Import into the vault", 640., view, window, cx);
}

impl ImportSheet {
    /// Ask for the plan 250 ms after the last edit (as 2.1.0 did).
    fn preview(&mut self, cx: &mut Context<Self>) {
        self.generation += 1;
        let generation = self.generation;
        self.plan = None;
        let req = Req::ImportPreview {
            file: self.file.clone(),
            namespace: text(&self.namespace, cx),
            environment: text(&self.environment, cx),
            keys: None,
        };
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(250))
                .await;
            if this
                .update(cx, |t, _| t.generation != generation)
                .unwrap_or(true)
            {
                return;
            }
            let r = cx
                .background_spawn(async move { send(&*backend, req) })
                .await;
            let _ = this.update(cx, |t, cx| {
                if t.generation != generation {
                    return;
                }
                t.plan =
                    Some(r.map(|v| items(&v).iter().map(|i| (i.s("key"), i.s("ref"))).collect()));
                if let Some(Ok(plan)) = &t.plan {
                    t.picked = plan
                        .iter()
                        .filter(|(k, _)| t.only.as_ref().is_none_or(|o| o == k))
                        .map(|(k, _)| k.clone())
                        .collect();
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for ImportSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sp = sp(cx);
        let plan = match &self.plan {
            None => stack(sp.xs)
                .child(Spinner::new())
                .child(Text::caption("Reading key names…"))
                .into_any_element(),
            Some(Err(e)) => Banner::new(Status::Danger, "Cannot import this file")
                .message(e.clone())
                .into_any_element(),
            Some(Ok(plan)) => stack(sp.xs)
                .children(plan.iter().map(|(k, r)| {
                    let key = k.clone();
                    let this = cx.entity().downgrade();
                    div()
                        .flex()
                        .items_center()
                        .gap(px(sp.md))
                        .child(
                            Checkbox::new(SharedString::from(format!("imp-{k}")))
                                .checked(self.picked.contains(k))
                                .accessibility_label(format!("Import {k}"))
                                .on_change(move |on, _, cx| {
                                    let _ = this.update(cx, |t, cx| {
                                        if on {
                                            t.picked.insert(key.clone());
                                        } else {
                                            t.picked.remove(&key);
                                        }
                                        cx.notify();
                                    });
                                }),
                        )
                        .child(
                            div()
                                .w(px(sp.xxxl * 4.))
                                .child(Text::new(k.clone()).truncate()),
                        )
                        .child(Text::mono(r.clone()).tone(Tone::Secondary).truncate())
                }))
                .into_any_element(),
        };
        let n = self.picked.len();
        let ready = matches!(self.plan, Some(Ok(_))) && n > 0;
        let (studio, file, keys) = (
            self.studio.clone(),
            self.file.clone(),
            self.picked.iter().cloned().collect::<Vec<_>>(),
        );
        let (ns, env) = (self.namespace.clone(), self.environment.clone());
        stack(sp.md)
            .child(Text::secondary(format!(
                "From {}. The file is not modified: remove it yourself once its projects use `aegis run`.",
                forms::short_path(&self.file)
            )))
            .child(
                div()
                    .flex()
                    .gap(px(sp.md))
                    .child(div().flex_1().child(Field::new("Namespace", prism_ui::kit::Input::new(&self.namespace)).description("Usually the project that owns these secrets.")))
                    .child(div().flex_1().child(Field::new("Environment", prism_ui::kit::Input::new(&self.environment)))),
            )
            .child(plan)
            .child(sheets::footer("imp-go", format!("Import {n} {}", if n == 1 { "key" } else { "keys" }), ready, false, move |_, window, cx| {
                let req = Req::Import { file: file.clone(), namespace: text(&ns, cx), environment: text(&env, cx), keys: Some(keys.clone()) };
                let k = keys.len();
                sheets::submit(&studio, "Importing", req, format!("Imported {k} {} into the vault.", if k == 1 { "key" } else { "keys" }), |_, _, _, _| {}, window, cx);
            }))
    }
}
