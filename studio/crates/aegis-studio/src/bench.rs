//! `--bench`: time from process start to the first painted frame and to the overview being
//! ready, then one JSON line on stdout and exit (lab/bench.py reads it). No vault data.

use crate::app::Studio;
use prism_ui::gpui::{Context, Entity, Window};
use std::sync::OnceLock;
use std::time::Instant;

static STARTED: OnceLock<Instant> = OnceLock::new();

pub fn started() -> Instant {
    *STARTED.get_or_init(Instant::now)
}

pub fn attach(view: &Entity<Studio>, window: &mut Window, cx: &mut prism_ui::gpui::App) {
    let first = std::rc::Rc::new(std::cell::Cell::new(None::<f64>));
    let f = first.clone();
    window.on_next_frame(move |_, _| f.set(Some(started().elapsed().as_secs_f64() * 1e3)));
    let view = view.clone();
    cx.spawn(async move |cx| {
        loop {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(5))
                .await;
            let ready = view.update(cx, |s: &mut Studio, _: &mut Context<Studio>| {
                s.overview_ready()
            });
            if ready && first.get().is_some() {
                break;
            }
        }
        let ready_ms = started().elapsed().as_secs_f64() * 1e3;
        println!(
            "{{\"first_frame_ms\":{:.1},\"overview_ready_ms\":{:.1}}}",
            first.get().unwrap_or(0.0),
            ready_ms
        );
        let _ = cx.update(|cx| cx.quit());
    })
    .detach();
}
