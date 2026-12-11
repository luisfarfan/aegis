//! AEGIS Studio, native: GPUI Kit + PRISM UI, no WebView, no JavaScript.
//!
//! ```text
//! aegis-studio [--route <route>] [--language <slug>] [--mode system|light|dark] [--bench]
//! ```
//!
//! `--route` opens a page directly (`secrets/aegis://…`, `graph/name:X`); `--bench` prints one
//! JSON line with startup timings and quits (lab/bench.py).

mod app;
mod bench;
mod brand;
mod graph;
mod settings;
mod sheets;
mod ui;
#[cfg(test)]
mod ui_tests;
mod views;

use aegis_studio_core::{Live, Route};
use prism_ui::gpui::{AppContext as _, size};
use prism_ui::prelude::*;
use std::sync::Arc;

fn main() {
    bench::started();
    aegis_core::paths::set_no_core_dumps();
    let mut route = Route::Overview;
    let mut bench = false;
    let prefs = settings::Prefs::load();
    let mut s = prefs.apply(PrismSettings::default());
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--route" => route = Route::parse(&it.next().unwrap_or_default()),
            "--language" => {
                if let Some(l) = it.next().and_then(|v| VisualLanguage::from_slug(&v)) {
                    s.language = l;
                }
            }
            "--mode" => {
                s.color_mode = match it.next().as_deref() {
                    Some("light") => ColorMode::Light,
                    Some("dark") => ColorMode::Dark,
                    _ => ColorMode::System,
                }
            }
            "--bench" => bench = true,
            "--help" | "-h" => {
                println!(
                    "aegis-studio [--route <route>] [--language <slug>] [--mode system|light|dark] [--bench]"
                );
                return;
            }
            _ => {}
        }
    }
    prism_ui::run(s, move |cx| {
        app::bind_keys(cx);
        prism_ui::open_window("AEGIS Studio", size(1280., 840.), cx, move |window, cx| {
            let backend = Arc::new(Live::default());
            let view = cx.new(|cx| app::Studio::new(backend, route, window, cx));
            if bench {
                bench::attach(&view, window, cx);
            }
            view
        });
        cx.activate(true);
    });
}
