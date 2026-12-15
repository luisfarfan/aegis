//! Add a destination for a reference (P-23): a store AEGIS deploys the value to when asked.

use crate::app::Studio;
use crate::sheets::provider::kind_label;
use crate::sheets::{self, Choice, input, text};
use crate::ui::{sp, stack};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement, Render, WeakEntity, Window,
};
use prism_ui::kit::InputState;
use prism_ui::prelude::*;

pub struct DestSheet {
    studio: WeakEntity<Studio>,
    reference: String,
    environment: String,
    names: Vec<String>,
    kinds: Vec<String>,
    provider: Entity<Choice>,
    item: Entity<InputState>,
}

pub fn open(
    s: &mut Studio,
    reference: String,
    environment: String,
    window: &mut Window,
    cx: &mut Context<Studio>,
) {
    let studio = cx.entity().downgrade();
    let writable: Vec<(String, String)> = s
        .cached(&Req::Providers {})
        .map(|v| {
            items(&v)
                .iter()
                .filter(|p| forms::WRITABLE_KINDS.contains(&p.s("kind").as_str()))
                .map(|p| (p.s("name"), p.s("kind")))
                .collect()
        })
        .unwrap_or_default();
    let view = cx.new(|cx| DestSheet {
        studio,
        reference,
        environment,
        names: writable.iter().map(|(n, _)| n.clone()).collect(),
        kinds: writable.iter().map(|(_, k)| k.clone()).collect(),
        provider: sheets::select(
            writable
                .iter()
                .map(|(n, k)| format!("{n} ({})", kind_label(k)))
                .collect(),
            None,
            window,
            cx,
        ),
        item: input("/path/name", "", window, cx),
    });
    sheets::show("Add a destination", 560., view, window, cx);
}

impl Render for DestSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let chosen = sheets::chosen(&self.provider, cx).and_then(|l| {
            self.names
                .iter()
                .find(|n| l.starts_with(&format!("{n} (")))
                .cloned()
        });
        let ready = chosen.is_some() && !text(&self.item, cx).is_empty();
        let (studio, reference, item) = (
            self.studio.clone(),
            self.reference.clone(),
            self.item.clone(),
        );
        let provider = chosen.unwrap_or_default();
        let kind = self
            .names
            .iter()
            .position(|n| *n == provider)
            .and_then(|i| self.kinds.get(i).cloned())
            .unwrap_or_default();
        stack(sp(cx).md)
            .child(Text::secondary(format!("A store AEGIS can deploy this value to. Only items of the {} environment, and nothing is written until you check and push.", self.environment)))
            .child(Field::new("Provider", prism_ui::select(&self.provider, ControlSize::Medium, cx).placeholder("Choose a provider")))
            .child(Field::new("Item", prism_ui::kit::Input::new(&self.item)).description(item_hint(&kind)))
            .child(sheets::footer("dest-go", "Add", ready, false, move |_, window, cx| {
                let i = text(&item, cx);
                let ok = format!("{reference} will be deployed to {provider}:{i}.");
                sheets::submit(&studio, "Adding", Req::DestAdd { reference: reference.clone(), provider: provider.clone(), item: i }, ok, |s, _, _, _| s.view.sync_plan = None, window, cx);
            }))
    }
}

/// How the provider names an item.
fn item_hint(kind: &str) -> &'static str {
    match kind {
        "aws-ssm" => "A parameter, such as /checkout/production/stripe-key",
        "aws-secrets-manager" => "The name of the secret",
        "github" => "actions/secrets/NAME or environments/ENV/secrets/NAME",
        "cloudflare" => "SCRIPT/secrets/NAME",
        _ => "Where the provider keeps it",
    }
}
