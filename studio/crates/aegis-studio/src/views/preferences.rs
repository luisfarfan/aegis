use crate::app::Studio;
use prism_ui::gpui::{AnyElement, Context, Window};

pub fn render(_s: &mut Studio, _w: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    crate::ui::page("preferences", None, vec![], cx)
}
