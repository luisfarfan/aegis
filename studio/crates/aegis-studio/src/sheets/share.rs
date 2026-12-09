//! Share a namespace with a project (P-18).

use crate::app::Studio;
use crate::sheets::{self, input, text};
use crate::ui::{sp, stack};
use aegis_studio_core::Req;
use prism_ui::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement, Render, WeakEntity, Window,
};
use prism_ui::kit::InputState;
use prism_ui::prelude::*;

pub struct ShareSheet {
    studio: WeakEntity<Studio>,
    namespace: Entity<InputState>,
    project: Entity<InputState>,
}

pub fn open(window: &mut Window, cx: &mut Context<Studio>) {
    let studio = cx.entity().downgrade();
    let view = cx.new(|cx| ShareSheet {
        studio,
        namespace: input("namespace", "", window, cx),
        project: input("project", "", window, cx),
    });
    sheets::show("Share a namespace", 520., view, window, cx);
}

impl Render for ShareSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (studio, ns, p) = (
            self.studio.clone(),
            self.namespace.clone(),
            self.project.clone(),
        );
        let ready = !text(&ns, cx).is_empty() && !text(&p, cx).is_empty();
        stack(sp(cx).md)
            .child(Text::secondary("The project's manifests and approved profiles may then receive every reference of the namespace. Share only what the project needs."))
            .child(Field::new("Namespace", prism_ui::kit::Input::new(&self.namespace)))
            .child(Field::new("With project", prism_ui::kit::Input::new(&self.project)))
            .child(sheets::footer("share-go", "Share", ready, false, move |_, window, cx| {
                let (n, pr) = (text(&ns, cx), text(&p, cx));
                let ok = format!("{pr} may now use references of {n}.");
                sheets::submit(&studio, "Sharing", Req::Share { namespace: n, project: pr }, ok, |_, _, _, _| {}, window, cx);
            }))
    }
}
