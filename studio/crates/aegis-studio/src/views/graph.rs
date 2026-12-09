use crate::app::Studio;
use prism_ui::gpui::{AnyElement, Context, Window};

#[derive(Default)]
pub struct GraphView {}

pub fn render(
    _s: &mut Studio,
    _p: Option<&str>,
    _w: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    crate::ui::page("Dependency graph", None, vec![], cx)
}
