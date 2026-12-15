//! Bind a project's variable to a reference (P-16): AEGIS writes `KEY: { ref: … }` into the
//! project's `aegis.yaml` in the chosen worktree. The value is never written to the file.

use crate::app::Studio;
use crate::sheets::{self, input, text};
use crate::ui::{sp, stack};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Backend, Req, forms, send};
use prism_ui::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement, Render, SharedString,
    Subscription, WeakEntity, Window,
};
use prism_ui::kit::{InputEvent, InputState};
use prism_ui::prelude::*;
use std::sync::Arc;

pub struct BindSheet {
    studio: WeakEntity<Studio>,
    backend: Arc<dyn Backend>,
    project: String,
    key: Entity<InputState>,
    reference: Entity<InputState>,
    environments: Vec<String>,
    environment: usize,
    worktrees: Vec<(String, String)>,
    worktree: usize,
    suggest: Vec<String>,
    _subs: Vec<Subscription>,
}

/// The requirement a binding is for.
pub struct BindTarget {
    pub project: String,
    pub name: String,
    pub variable: String,
    pub environments: Vec<String>,
    pub worktrees: Vec<(String, String)>,
}

pub fn open(s: &mut Studio, target: BindTarget, window: &mut Window, cx: &mut Context<Studio>) {
    let BindTarget {
        project,
        name,
        variable,
        environments,
        worktrees,
    } = target;
    let studio = cx.entity().downgrade();
    let backend = s.backend.clone();
    let view = cx.new(|cx| {
        let key = input("VARIABLE_NAME", &variable, window, cx);
        let reference = input("aegis://namespace/environment/name", "", window, cx);
        let sub = cx.subscribe_in(
            &reference,
            window,
            |this: &mut BindSheet, st, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::Change) {
                    let typed = st.read(cx).value().to_string();
                    this.lookup(typed, cx);
                }
            },
        );
        BindSheet {
            studio,
            backend,
            project,
            key,
            reference,
            environments,
            environment: 0,
            worktrees,
            worktree: 0,
            suggest: vec![],
            _subs: vec![sub],
        }
    });
    sheets::show(format!("Bind a variable of {name}"), 560., view, window, cx);
}

impl BindSheet {
    fn lookup(&mut self, typed: String, cx: &mut Context<Self>) {
        let Some(q) = forms::ref_query(&typed) else {
            self.suggest.clear();
            return;
        };
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let r = cx
                .background_spawn(async move {
                    send(
                        &*backend,
                        Req::Search {
                            query: q,
                            kind: Some("secret".into()),
                        },
                    )
                })
                .await;
            let _ = this.update(cx, |t, cx| {
                t.suggest = r
                    .map(|v| items(&v).iter().take(6).map(|h| h.s("id")).collect())
                    .unwrap_or_default();
                cx.notify();
            });
        })
        .detach();
    }
}

impl Render for BindSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sp = sp(cx);
        let this = cx.entity().downgrade();
        let mut env_opts = vec!["Every environment".to_string()];
        env_opts.extend(self.environments.iter().cloned());
        let suggestions =
            crate::ui::row(sp.xs).children(self.suggest.iter().enumerate().map(|(i, r)| {
                let (r2, this) = (r.clone(), this.clone());
                Chip::new(SharedString::from(format!("sug-{i}")), r.clone())
                    .icon(IconName::KeyRound)
                    .on_click(move |_, window, cx| {
                        let _ = this.update(cx, |t, cx| {
                            t.reference
                                .update(cx, |st, cx| st.set_value(r2.clone(), window, cx));
                            t.suggest.clear();
                            cx.notify();
                        });
                    })
            }));
        let mut body = stack(sp.md)
            .child(Text::secondary("AEGIS writes the reference into the project's aegis.yaml. The value is injected by aegis run; it is never written to the file."))
            .child(Field::new("Variable", prism_ui::kit::Input::new(&self.key)))
            .child(Field::new("Reference", prism_ui::kit::Input::new(&self.reference)).description("A reference already in the vault or linked from a provider. Start typing to search."))
            .children((!self.suggest.is_empty()).then_some(suggestions));
        let environment = Picker::new("bind-env", "Environment")
            .value_only()
            .options(env_opts)
            .selected(self.environment)
            .on_select({
                let this = this.clone();
                move |ix, _, cx| {
                    let _ = this.update(cx, |t, cx| {
                        t.environment = ix;
                        cx.notify();
                    });
                }
            });
        let mut places = crate::ui::row(sp.xl).child(Field::new(
            "Environment",
            crate::ui::row(0.).child(environment),
        ));
        if self.worktrees.len() > 1 {
            let worktree = Picker::new("bind-wt", "Worktree")
                .value_only()
                .options(self.worktrees.iter().map(|(_, l)| l.clone()))
                .selected(self.worktree)
                .on_select({
                    let this = this.clone();
                    move |ix, _, cx| {
                        let _ = this.update(cx, |t, cx| {
                            t.worktree = ix;
                            cx.notify();
                        });
                    }
                });
            places = places.child(Field::new("Worktree", crate::ui::row(0.).child(worktree)));
        }
        body = body.child(places);
        let ready = !text(&self.key, cx).is_empty() && !text(&self.reference, cx).is_empty();
        let (studio, project, key, reference) = (
            self.studio.clone(),
            self.project.clone(),
            self.key.clone(),
            self.reference.clone(),
        );
        let environment = self
            .environment
            .checked_sub(1)
            .and_then(|i| self.environments.get(i).cloned());
        let worktree = if self.worktrees.len() > 1 {
            self.worktrees.get(self.worktree).map(|(p, _)| p.clone())
        } else {
            None
        };
        body.child(sheets::footer(
            "bind-go",
            "Bind",
            ready,
            false,
            move |_, window, cx| {
                let (k, r) = (text(&key, cx), text(&reference, cx));
                let ok = format!("{k} now comes from {r}.");
                let req = Req::Bind {
                    project: project.clone(),
                    worktree: worktree.clone(),
                    key: k,
                    reference: r,
                    environment: environment.clone(),
                };
                sheets::submit(&studio, "Binding", req, ok, |_, _, _, _| {}, window, cx);
            },
        ))
    }
}
