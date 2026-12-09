//! Reveal (P-22): a value the owner asked to see, shown in its page for 30 s, then dropped
//! and zeroized. Hidden too on Hide, on navigation and when the window closes. Copy goes
//! from the core to the clipboard (concealed, cleared) and never into a view.

use crate::app::Studio;
use aegis_studio_core::values::{self, REVEAL_SECS, Revealed};
use prism_ui::gpui::{Context, Window};
use prism_ui::prelude::*;
use std::time::{Duration, Instant};

pub struct Shown {
    pub reference: String,
    pub version: Option<u32>,
    pub value: Result<Revealed, String>,
    pub until: Instant,
}

impl Shown {
    pub fn left(&self) -> u64 {
        self.until
            .saturating_duration_since(Instant::now())
            .as_secs()
    }
}

/// Ask, then fetch on a background thread (Touch ID on the owner plane), then show.
pub fn ask(
    s: &mut Studio,
    reference: String,
    version: Option<u32>,
    window: &mut Window,
    cx: &mut Context<Studio>,
) {
    let _ = s;
    let this = cx.entity().downgrade();
    let what = match version {
        Some(v) => format!("version {v} of {reference}"),
        None => reference.clone(),
    };
    confirm(
        window,
        cx,
        "Show this value?",
        format!(
            "Showing {what} records secret.reveal in the audit log and, in separate-user mode, asks for Touch ID. Make sure nobody is looking at or recording your screen. It hides itself after {REVEAL_SECS} s."
        ),
        "Show",
        false,
        move |window, cx| {
            let reference = reference.clone();
            let _ = this.update(cx, |s, cx| {
                let backend = s.backend.clone();
                s.busy = Some("Waiting for the value".into());
                cx.spawn_in(window, async move |this, cx| {
                    let r2 = reference.clone();
                    let value = cx
                        .background_spawn(async move { values::reveal(&*backend, &r2, version) })
                        .await;
                    let _ = this.update(cx, |s, cx| {
                        s.busy = None;
                        s.mode = s.backend.mode();
                        s.reveal = Some(Shown {
                            reference,
                            version,
                            value,
                            until: Instant::now() + Duration::from_secs(REVEAL_SECS),
                        });
                        cx.notify();
                    });
                    // Tick the countdown, then drop the value.
                    loop {
                        cx.background_executor().timer(Duration::from_secs(1)).await;
                        let alive = this
                            .update(cx, |s, cx| {
                                let expired = s.reveal.as_ref().is_some_and(|r| r.left() == 0);
                                if expired {
                                    s.reveal = None;
                                }
                                cx.notify();
                                s.reveal.is_some()
                            })
                            .unwrap_or(false);
                        if !alive {
                            break;
                        }
                    }
                })
                .detach();
            });
        },
    );
}

/// Copy a version's value to the clipboard on a background thread.
pub fn copy(
    s: &mut Studio,
    reference: String,
    version: Option<u32>,
    window: &mut Window,
    cx: &mut Context<Studio>,
) {
    let backend = s.backend.clone();
    let secs = s.prefs.clear_after();
    s.busy = Some("Copying".into());
    cx.spawn_in(window, async move |this, cx| {
        let r = cx
            .background_spawn(async move { values::copy(&*backend, &reference, version, secs) })
            .await;
        let _ = this.update_in(cx, |s, window, cx| {
            s.busy = None;
            s.mode = s.backend.mode();
            match r {
                Ok(secs) => toast(
                    window,
                    cx,
                    Status::Success,
                    "Copied",
                    Some(format!("Hidden from clipboard history; cleared in {secs} s.").into()),
                ),
                Err(e) => toast(window, cx, Status::Danger, "Not copied", Some(e.into())),
            }
            cx.notify();
        });
    })
    .detach();
    cx.notify();
}
