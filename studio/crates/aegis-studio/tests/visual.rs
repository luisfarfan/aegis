//! Every view and the main sheets, rendered offscreen on demo data and audited (clipped or
//! overlapping text, cut or unnamed controls, contrast). Captures and report.json go to
//! `target/prism-visual/aegis-studio/`. `AEGIS_VIEW=secrets` checks one view while working on it.

mod support;

use aegis_studio::app::{Ask, Studio};
use aegis_studio::{sheets, views};
use aegis_studio_core::{Req, Route};
use gpui_kit::base::Root;
use gpui_kit::{
    App, AppContext as _, Context, Entity, MouseButton, MouseDownEvent, MouseUpEvent,
    PlatformInput, Window, point, px,
};
use prism_ui::prelude::*;
use prism_visual::audit::{Severity, audit};
use prism_visual::{Scene, Shot, Stage, Suite, supported};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use support::{Demo, Vault};

const SECRET: &str = "aegis://checkout/production/stripe-secret-key";

/// What is done to the window before the capture.
type Act = fn(&mut Studio, &mut Window, &mut Context<Studio>);

/// (name, vault, route, act)
fn cases() -> Vec<(&'static str, Vault, String, Act)> {
    use Vault::*;
    let none: Act = |_, _, _| {};
    let r = str::to_string;
    vec![
        ("overview", Busy, r("overview"), none),
        ("overview-empty", Empty, r("overview"), none),
        ("search", Busy, r("search/stripe"), none),
        ("search-empty", Busy, r("search"), none),
        ("discovery", Busy, r("discovery"), none),
        ("discovery-selected", Busy, r("discovery"), none),
        ("discovery-empty", Empty, r("discovery"), none),
        ("projects", Busy, r("projects"), none),
        ("project", Busy, r("projects/1"), none),
        ("project-validated", Busy, r("projects/1"), |s, _, _| {
            s.view.validation = s
                .backend
                .call(Req::Validate {
                    project: "1".into(),
                    environment: None,
                })
                .ok();
        }),
        ("secrets", Busy, r("secrets"), none),
        ("secrets-empty", Empty, r("secrets"), none),
        ("secrets-error", Broken, r("secrets"), none),
        ("secret", Busy, format!("secrets/{SECRET}"), none),
        (
            "secret-revealed",
            Busy,
            format!("secrets/{SECRET}"),
            |s, _, _| {
                let value = aegis_studio_core::values::reveal(&*s.backend, SECRET, None);
                s.reveal = Some(sheets::reveal::show(SECRET.into(), None, value));
                let rows = s
                    .backend
                    .call(Req::SyncPlan {
                        reference: None,
                        provider: None,
                    })
                    .unwrap();
                s.view.sync_plan = Some(serde_json::json!({ "for": SECRET, "rows": rows }));
            },
        ),
        ("variable", Busy, r("secrets/var:STRIPE_SECRET_KEY"), none),
        ("graph", Busy, r("graph"), none),
        ("agents", Busy, r("agents"), none),
        ("agents-empty", Empty, r("agents"), none),
        ("policy", Busy, r("policy"), none),
        ("providers", Busy, r("providers"), none),
        ("machines", Busy, r("machines"), none),
        ("security", Busy, r("security"), none),
        ("backup", Busy, r("backup"), |s, _, _| {
            s.view.backup_result = Some(
                serde_json::json!({ "path": "/Volumes/Backup/aegis-2026-12-14.age", "manifest": { "secrets": 46, "secret_versions": 103, "format": "full" } }),
            );
        }),
        ("health", Busy, r("health"), none),
        ("health-local", Empty, r("health"), none),
        ("preferences", Busy, r("preferences"), none),
        ("onboarding", Missing, r("overview"), none),
        ("onboarding-folders", Missing, r("overview"), |s, _, _| {
            s.view.onboarding_step = 1
        }),
        ("sheet-new-secret", Busy, r("secrets"), |s, w, cx| {
            sheets::put::open(s, None, w, cx)
        }),
        ("sheet-link", Busy, r("secrets"), |s, w, cx| {
            sheets::link::open(s, w, cx)
        }),
        ("sheet-share", Busy, r("secrets"), |_, w, cx| {
            sheets::share::open(w, cx)
        }),
        (
            "sheet-destination",
            Busy,
            format!("secrets/{SECRET}"),
            |s, w, cx| sheets::dest::open(s, SECRET.into(), "production".into(), w, cx),
        ),
        ("sheet-bind", Busy, r("projects/1"), |s, w, cx| {
            let target = sheets::bind::BindTarget {
                project: "1".into(),
                name: "checkout".into(),
                variable: "SENDGRID_API_KEY".into(),
                environments: ["development", "staging", "production"]
                    .map(String::from)
                    .to_vec(),
                worktrees: vec![
                    ("/a".into(), "main (main)".into()),
                    ("/b".into(), "feature/partial-refunds".into()),
                    ("/c".into(), "hotfix/3ds-timeout".into()),
                ],
            };
            sheets::bind::open(s, target, w, cx)
        }),
        ("sheet-import", Busy, r("projects/1"), |s, w, cx| {
            sheets::import::open(
                s,
                "/srv/code/checkout/.env.production".into(),
                Some("checkout".into()),
                None,
                w,
                cx,
            )
        }),
        ("sheet-profile", Busy, r("projects/1"), |s, w, cx| {
            sheets::profile::open(s, "1".into(), "dev".into(), None, w, cx)
        }),
        ("sheet-setup", Busy, r("projects"), |s, w, cx| {
            sheets::setup::open(s, None, w, cx)
        }),
        ("sheet-setup-ready", Busy, r("projects"), |s, w, cx| {
            sheets::setup::open(s, Some(support::projects_folder()), w, cx)
        }),
        ("sheet-provider", Busy, r("providers"), |s, w, cx| {
            sheets::provider::open(s, w, cx)
        }),
        ("sheet-folder", Busy, r("discovery"), |_, w, cx| {
            views::discovery::add_root(w, cx)
        }),
        ("sheet-confirm", Busy, r("agents"), |s, w, cx| {
            let ask = Ask {
                title: "Approve this request?".into(),
                consequence: "claude-checkout will be able to call payments.create_refund (POST) in staging for 1 hour. The agent still never receives a credential.".into(),
                button: "Approve".into(),
                destructive: false,
            };
            s.confirm_act(ask, Req::Scan {}, "", |_, _, _, _| {}, w, cx)
        }),
        ("palette", Busy, r("secrets"), |s, w, cx| {
            s.open_palette_with("stripe".into(), w, cx)
        }),
    ]
}

/// The window after `act`, and the frame before it.
fn stage(scene: Scene, vault: Vault, route: &str, act: Act) -> (Stage, Shot) {
    let studio: Rc<RefCell<Option<Entity<Studio>>>> = Rc::default();
    let (slot, route) = (studio.clone(), Route::parse(route));
    let mut stage = Stage::open(scene, move |window, cx| {
        aegis_studio::app::bind_keys(cx);
        let view = cx.new(|cx| Studio::new(Arc::new(Demo(vault)), route, window, cx));
        *slot.borrow_mut() = Some(view.clone());
        cx.new(|cx| Root::new(view, window, cx))
    })
    .expect("the stage opens");
    let studio = studio.borrow().clone().unwrap();
    let before = stage.shot().expect("a capture");
    stage
        .update(|window, cx| {
            studio.update(cx, |s, cx| {
                act(s, window, cx);
                cx.notify();
            })
        })
        .unwrap();
    // Debounced previews and entrances: their timers run outside any update.
    let timers = stage
        .update(|_, cx| cx.background_executor().clone())
        .unwrap();
    timers.advance_clock(Duration::from_millis(400));
    stage.update(|_, _| {}).unwrap();
    (stage, before)
}

fn click(window: &mut Window, cx: &mut App, x: f32, y: f32) {
    let position = point(px(x), px(y));
    for event in [
        PlatformInput::MouseDown(MouseDownEvent {
            button: MouseButton::Left,
            position,
            click_count: 1,
            ..Default::default()
        }),
        PlatformInput::MouseUp(MouseUpEvent {
            button: MouseButton::Left,
            position,
            click_count: 1,
            ..Default::default()
        }),
    ] {
        window.dispatch_event(event, cx);
    }
}

/// The frame without what a sheet covers. The audit does not know that a dialog is modal and
/// would report everything under it as overlapping or too faint.
fn above(covered: &Shot, mut shot: Shot) -> Shot {
    let under: Vec<_> = covered
        .texts
        .iter()
        .map(|t| (t.text.clone(), t.bounds))
        .collect();
    shot.texts
        .retain(|t| !under.contains(&(t.text.clone(), t.bounds)));
    let under: Vec<_> = covered
        .elements
        .iter()
        .map(|e| (e.path().to_vec(), e.bounds()))
        .collect();
    shot.elements
        .retain(|e| !under.contains(&(e.path().to_vec(), e.bounds())));
    shot
}

/// [`Suite::check_stage`] for a sheet: the sheet alone is audited. Returns its defects.
fn check_sheet(suite: &Suite, name: &str, covered: &Shot, stage: &mut Stage) -> usize {
    let name = format!("{name}-{}", stage.scene().name());
    let shot = stage.shot().unwrap();
    shot.image
        .save(suite.out_dir().join(format!("{name}.png")))
        .unwrap();
    let findings = audit(&above(covered, shot));
    let defects = findings.iter().filter(|f| f.severity() == Severity::Defect);
    defects
        .map(|f| println!("aegis-studio: {name}: {f}"))
        .count()
}

fn main() {
    // Studio reads and writes a settings file. Give it one of its own, never the person's.
    if std::env::var_os("AEGIS_STUDIO_CONFIG").is_none() {
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(std::env::args_os().skip(1))
            .env("AEGIS_STUDIO_CONFIG", dir.path().join("settings.toml"))
            .status()
            .unwrap();
        std::process::exit(status.code().unwrap_or(1));
    }
    if !supported() {
        println!("aegis-studio: skipped, captures need the macOS renderer");
        return;
    }
    use {ColorMode::*, VisualLanguage::*};
    let only = std::env::var("AEGIS_VIEW").ok();
    let mut suite = Suite::new("aegis-studio");
    let mut sheets = 0;
    for (name, vault, route, act) in cases() {
        if only.as_ref().is_some_and(|o| !name.starts_with(o.as_str())) {
            continue;
        }
        let mut scenes = vec![
            Scene::new(LiquidGlass, Light).size(1280., 820.),
            Scene::new(LiquidGlass, Dark).size(1280., 820.),
            Scene::new(LiquidGlass, Dark).size(720., 480.),
        ];
        if ["overview", "secrets", "secret", "project", "agents"].contains(&name) {
            scenes.push(Scene::new(Professional, Dark).size(1280., 820.));
            scenes.push(Scene::new(VisualLanguage::MaterialExpressive, Light).size(1280., 820.));
        }
        // The whole of the pages that scroll.
        if ["secret-revealed", "project", "security", "machines"].contains(&name) {
            scenes.push(Scene::new(LiquidGlass, Dark).size(1280., 1900.));
        }
        for scene in scenes {
            let (mut stage, covered) = stage(scene, vault, &route, act);
            if name == "discovery-selected" {
                stage
                    .update(|window, cx| click(window, cx, 400., 325.))
                    .unwrap();
            }
            if name.starts_with("sheet-") || name == "palette" {
                sheets += check_sheet(&suite, name, &covered, &mut stage);
            } else {
                suite.check_stage(name, &mut stage);
            }
        }
    }
    suite.finish();
    if sheets > 0 {
        println!("aegis-studio: {sheets} defects in sheets");
        std::process::exit(1);
    }
}
