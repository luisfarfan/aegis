//! Link a reference to an item a provider holds (P-19). Nothing is copied: the value stays in
//! the provider and `aegis run` fetches it when a process starts.

use crate::app::Studio;
use crate::sheets::{self, Choice, input, text};
use crate::ui::{sp, stack};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Backend, Req, send};
use prism_ui::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement, Render, SharedString,
    Subscription, WeakEntity, Window,
};
use prism_ui::kit::InputState;
use prism_ui::prelude::*;
use serde_json::Value;
use std::sync::Arc;

pub struct LinkSheet {
    studio: WeakEntity<Studio>,
    backend: Arc<dyn Backend>,
    providers: Vec<Value>,
    provider: Entity<Choice>,
    item: Entity<InputState>,
    reference: Entity<InputState>,
    known: Vec<(String, String)>,
    loaded_for: Option<String>,
    _subs: Vec<Subscription>,
}

pub fn open(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) {
    let studio = cx.entity().downgrade();
    let backend = s.backend.clone();
    let providers: Vec<Value> = s
        .cached(&Req::Providers {})
        .map(|v| {
            items(&v)
                .iter()
                .filter(|p| p.s("kind") != "aegis-vault")
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let view = cx.new(|cx| {
        let labels = providers.iter().map(option).collect();
        LinkSheet {
            studio,
            backend,
            provider: sheets::select(labels, None, window, cx),
            providers,
            item: input("path#field", "", window, cx),
            reference: input("aegis://payments/production/stripe-key", "", window, cx),
            known: vec![],
            loaded_for: None,
            _subs: vec![],
        }
    });
    sheets::show("Link a provider item", 620., view, window, cx);
}

/// A provider as the select shows it.
fn option(p: &Value) -> String {
    let kind = p.s("kind");
    format!("{} ({})", p.s("name"), sheets::provider::kind_label(&kind))
}

impl LinkSheet {
    fn chosen(&self, cx: &prism_ui::gpui::App) -> Option<Value> {
        let label = sheets::chosen(&self.provider, cx)?;
        self.providers.iter().find(|p| option(p) == label).cloned()
    }
}

impl Render for LinkSheet {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sp = sp(cx);
        let chosen = self.chosen(cx);
        let name = chosen.as_ref().map(|p| p.s("name"));
        if name != self.loaded_for {
            self.loaded_for = name.clone();
            self.known.clear();
            if let Some(n) = name.clone() {
                let b = self.backend.clone();
                cx.spawn(async move |this, cx| {
                    let r = cx
                        .background_spawn(
                            async move { send(&*b, Req::Secrets { provider: Some(n) }) },
                        )
                        .await;
                    let _ = this.update(cx, |t: &mut LinkSheet, cx| {
                        t.known = r
                            .map(|v| {
                                items(&v)
                                    .iter()
                                    .filter_map(|i| {
                                        i.opt("external_id").map(|e| (e, i.s("environment")))
                                    })
                                    .take(12)
                                    .collect()
                            })
                            .unwrap_or_default();
                        cx.notify();
                    });
                })
                .detach();
            }
        }
        let readable = chosen
            .as_ref()
            .map(|p| p["capabilities"]["capabilities"].b("read"))
            .unwrap_or(true);
        let kind = chosen.as_ref().map(|p| p.s("kind")).unwrap_or_default();
        let kind_name = sheets::provider::kind_label(&kind).to_string();
        let this = cx.entity().downgrade();
        let known =
            crate::ui::row(sp.xs).children(self.known.iter().enumerate().map(|(i, (id, env))| {
                let (id2, this) = (id.clone(), this.clone());
                Chip::new(
                    SharedString::from(format!("item-{i}")),
                    if env.is_empty() {
                        id.clone()
                    } else {
                        format!("{id}, {env}")
                    },
                )
                .on_click(move |_, window, cx| {
                    let _ = this.update(cx, |t, cx| {
                        t.item
                            .update(cx, |st, cx| st.set_value(id2.clone(), window, cx))
                    });
                })
            }));
        let _ = window;
        let ready = chosen.is_some()
            && !text(&self.item, cx).is_empty()
            && !text(&self.reference, cx).is_empty();
        let (studio, item, reference) = (
            self.studio.clone(),
            self.item.clone(),
            self.reference.clone(),
        );
        let pname = name.unwrap_or_default();
        stack(sp.md)
            .child(Text::secondary("The value stays in the provider; aegis run fetches it when a process starts. GitHub and Cloudflare secrets cannot be linked, because their APIs never return values."))
            .child(Field::new("Provider", prism_ui::select(&self.provider, ControlSize::Medium, cx).placeholder("Choose a provider")))
            .children((!readable).then(|| Banner::new(Status::Warning, format!("{kind_name} values cannot be read")).message(format!("Keep the source value in the vault or in a readable provider, and treat {kind_name} as a deployment target."))))
            .child(Field::new("Item", prism_ui::kit::Input::new(&self.item)).description(if kind == "openbao" { "path#field, or lease:<engine path>#<field> for dynamic credentials" } else { "As listed by the provider" }))
            .children((!self.known.is_empty()).then_some(known))
            .child(Field::new("Reference", prism_ui::kit::Input::new(&self.reference)).description("aegis://namespace/environment/name. The environment must match the item's."))
            .child(sheets::footer("link-go", "Link", ready && readable, false, move |_, window, cx| {
                let (i, r) = (text(&item, cx), text(&reference, cx));
                let ok = format!("{r} now resolves through {pname}.");
                sheets::submit(&studio, "Linking", Req::Link { reference: r, provider: pname.clone(), external_id: i }, ok, |_, _, _, _| {}, window, cx);
            }))
    }
}
