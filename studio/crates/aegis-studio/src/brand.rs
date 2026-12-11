//! The AEGIS symbol, drawn from the vector masters in the repository's `brand/` folder (their one owner).
//! Each variant is decoded once; GPUI caches the rendered image by the bytes' hash.

use std::sync::{Arc, LazyLock};

use gpui_kit::{App, Image, ImageFormat, IntoElement, Styled as _, img, px};
use prism_ui::prelude::ActivePrism as _;

static LIGHT: LazyLock<Arc<Image>> = LazyLock::new(|| {
    Arc::new(Image::from_bytes(
        ImageFormat::Svg,
        include_bytes!("../../../../brand/logo/aegis-symbol.svg").to_vec(),
    ))
});
static DARK: LazyLock<Arc<Image>> = LazyLock::new(|| {
    Arc::new(Image::from_bytes(
        ImageFormat::Svg,
        include_bytes!("../../../../brand/logo/aegis-symbol-dark.svg").to_vec(),
    ))
});
static SMALL: LazyLock<Arc<Image>> = LazyLock::new(|| {
    Arc::new(Image::from_bytes(
        ImageFormat::Svg,
        include_bytes!("../../../../brand/logo/aegis-symbol-small.svg").to_vec(),
    ))
});
static SMALL_DARK: LazyLock<Arc<Image>> = LazyLock::new(|| {
    Arc::new(Image::from_bytes(
        ImageFormat::Svg,
        include_bytes!("../../../../brand/logo/aegis-symbol-small-dark.svg").to_vec(),
    ))
});

/// The meander at `size` points, bronze on light and light bronze on dark; under 24 points, the one-and-a-half-turn cut.
pub fn mark(size: f32, cx: &App) -> impl IntoElement {
    let source = match (size < 24., cx.prism().is_dark()) {
        (true, false) => SMALL.clone(),
        (true, true) => SMALL_DARK.clone(),
        (false, false) => LIGHT.clone(),
        (false, true) => DARK.clone(),
    };
    img(source).size(px(size)).flex_shrink_0()
}
