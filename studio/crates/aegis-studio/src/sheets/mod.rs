//! Sheets: the forms Studio opens over a view, each its own small view entity. A sheet
//! closes only when its write succeeds; on failure it stays open and the error is shown.

pub mod bind;
pub mod dest;
pub mod import;
pub mod link;
pub mod path;
pub mod profile;
pub mod provider;
pub mod put;
pub mod reveal;
pub mod setup;
pub mod share;

use crate::app::Studio;
use aegis_studio_core::Req;
use prism_ui::gpui::{
    App, AppContext as _, Context, Entity, IntoElement, Render, SharedString, WeakEntity, Window,
    px,
};
use prism_ui::kit::{InputState, WindowExt as _};
use prism_ui::prelude::*;
use serde_json::Value;

/// Open `view` in a dialog.
pub fn show<V: Render + 'static>(
    title: impl Into<SharedString>,
    width: f32,
    view: Entity<V>,
    window: &mut Window,
    cx: &mut App,
) {
    let title: SharedString = title.into();
    window.open_dialog(cx, move |d, _, _| {
        d.title(Text::headline(title.clone()))
            .width(px(width))
            .overlay_closable(true)
            .child(view.clone())
    });
}

/// Open `view` in a dialog and empty `secret` however the dialog closes (Store, Cancel, the
/// close button, Escape or a click outside), so a typed value does not outlive the sheet.
pub fn show_clearing<V: Render + 'static>(
    title: impl Into<SharedString>,
    width: f32,
    view: Entity<V>,
    secret: Entity<InputState>,
    window: &mut Window,
    cx: &mut App,
) {
    let title: SharedString = title.into();
    window.open_dialog(cx, move |d, _, _| {
        let secret = secret.clone();
        d.title(Text::headline(title.clone()))
            .width(px(width))
            .overlay_closable(true)
            .on_close(move |_, window, cx| {
                secret.update(cx, |st, cx| st.set_value("", window, cx));
            })
            .child(view.clone())
    });
}

/// A text input with a placeholder and an initial value.
pub fn input<T: 'static>(
    placeholder: &str,
    value: &str,
    window: &mut Window,
    cx: &mut Context<T>,
) -> Entity<InputState> {
    let (p, v) = (placeholder.to_string(), value.to_string());
    cx.new(|cx| {
        let mut st = InputState::new(window, cx).placeholder(p);
        if !v.is_empty() {
            st.set_value(v, window, cx);
        }
        st
    })
}

pub fn text(i: &Entity<InputState>, cx: &App) -> String {
    i.read(cx).value().trim().to_string()
}

/// Run `req` through Studio's write path; close the dialog on success, then `then`.
pub fn submit(
    studio: &WeakEntity<Studio>,
    label: &str,
    req: Req,
    ok: impl Into<SharedString>,
    then: impl FnOnce(&mut Studio, Value, &mut Window, &mut Context<Studio>) + 'static,
    window: &mut Window,
    cx: &mut App,
) {
    let ok: SharedString = ok.into();
    let label = label.to_string();
    let _ = studio.update(cx, |s, cx| {
        s.act(
            label,
            req,
            ok,
            move |s, v, window, cx| {
                window.close_dialog(cx);
                then(s, v, window, cx);
            },
            window,
            cx,
        )
    });
}

/// Footer with Cancel and a primary action.
pub fn footer(
    id: &'static str,
    label: impl Into<SharedString>,
    enabled: bool,
    destructive: bool,
    on: impl Fn(&prism_ui::gpui::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let mut primary = Button::new(id, label).disabled(!enabled).on_click(on);
    primary = if destructive {
        primary.destructive()
    } else {
        primary.primary()
    };
    crate::ui::row(8.)
        .justify_end()
        .child(
            Button::new("sheet-cancel", "Cancel")
                .ghost()
                .on_click(|_, window, cx| window.close_dialog(cx)),
        )
        .child(primary)
}

pub type Choice = prism_ui::kit::SelectState<prism_ui::kit::SearchableVec<SharedString>>;

/// A select over plain labels.
pub fn select<T: 'static>(
    labels: Vec<String>,
    selected: Option<usize>,
    window: &mut Window,
    cx: &mut Context<T>,
) -> Entity<Choice> {
    let items: Vec<SharedString> = labels.into_iter().map(Into::into).collect();
    let ix = selected.map(|i| prism_ui::kit::IndexPath::default().row(i));
    cx.new(|cx| Choice::new(prism_ui::kit::SearchableVec::new(items), ix, window, cx))
}

pub fn chosen(c: &Entity<Choice>, cx: &App) -> Option<String> {
    c.read(cx).selected_value().map(|s| s.to_string())
}
