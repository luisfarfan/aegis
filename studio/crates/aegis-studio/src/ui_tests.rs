//! Headless UI tests: the real Studio in a GPUI test window, on a throwaway vault. Every route
//! renders in every visual language and both modes, which also runs the debug-build checks
//! (duplicate accessibility ids, element state) that a release build would skip.

use crate::app::Studio;
use aegis_core::admin::Via;
use aegis_core::owner_api::{Req, dispatch};
use aegis_core::paths::AegisHome;
use aegis_studio_core::Route;
use aegis_studio_core::backend::{Backend, ModeInfo, R};
use gpui_kit::test::TestWindowExt;
use gpui_kit::{AppContext as _, Context, TestAppContext, base::Root, px, size};
use prism_ui::prelude::*;
use std::sync::Arc;

struct Vault(AegisHome);

impl Backend for Vault {
    fn call(&self, req: Req) -> R {
        dispatch(&self.0, req, Via::Studio)
    }
    fn mode(&self) -> ModeInfo {
        ModeInfo::Local
    }
}

/// A synthetic canary: if it appears in the accessibility tree, a value reached the screen.
const CANARY: &str = "aegis-canary-ui-5d1e8a40-not-a-secret";

/// Two fictitious projects that share one canary value, so duplicates, findings and the
/// graph all have something to show.
fn lab(dir: &std::path::Path, b: &dyn Backend) -> std::path::PathBuf {
    let code = dir.join("code");
    for p in ["alpha", "beta"] {
        let d = code.join(p);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join(".env"),
            format!("API_TOKEN={CANARY}\nDATABASE_URL=postgres://lab@localhost/{p}\n"),
        )
        .unwrap();
        std::fs::write(
            d.join("main.py"),
            "import os\nprint(os.environ['API_TOKEN'])\n",
        )
        .unwrap();
    }
    b.call(Req::Init {
        backend: Some("file".into()),
    })
    .expect("init");
    // Authorizing a folder and storing a value are refused in an agent environment; CI runs
    // without one and covers them. The walk below runs either way.
    let _ = b.call(Req::RootAdd {
        path: code.display().to_string(),
    });
    let _ = b.call(Req::Scan {});
    let _ = aegis_studio_core::values::NewValue::from_text(CANARY)
        .unwrap()
        .put(
            b,
            "aegis://lab/development/api-token",
            Some("api_key".into()),
            None,
        );
    code
}

const ROUTES: &[&str] = &[
    "overview",
    "search/token",
    "discovery",
    "projects",
    "projects/lab",
    "secrets",
    "secrets/aegis://lab/development/api-token",
    "secrets/aegis://lab/development/missing",
    "projects/alpha",
    "graph/name:API_TOKEN",
    "secrets/var:API_TOKEN",
    "graph",
    "agents",
    "policy",
    "providers",
    "security",
    "backup",
    "health",
    "machines",
    "preferences",
];

#[gpui_kit::test]
fn every_route_renders(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    // Studio's settings file is off under `cfg(test)` (settings::path), so nothing here
    // touches the user's preferences.
    let home = AegisHome::resolve(Some(&dir.path().join("home"))).unwrap();
    let backend: Arc<dyn Backend> = Arc::new(Vault(home));

    let mut initialized = false;
    for (language, mode) in VisualLanguage::ALL
        .into_iter()
        .zip([ColorMode::Light, ColorMode::Dark].into_iter().cycle())
    {
        cx.update(|cx| {
            prism_ui::init(
                PrismSettings::default().language(language).color_mode(mode),
                cx,
            );
            crate::app::bind_keys(cx);
        });
        // Onboarding first (no vault yet), then initialize and walk every page.
        let mut studio = None;
        let b = backend.clone();
        let window = cx.open_window(
            size(px(1280.), px(840.)),
            |window, cx: &mut Context<Root>| {
                let v = cx.new(|cx| Studio::new(b, Route::Overview, window, cx));
                studio = Some(v.clone());
                Root::new(v, window, cx)
            },
        );
        let studio = studio.unwrap();
        // As if VoiceOver (or Computer Use) were connected: build the accessibility tree.
        gpui_kit::VisualTestContext::from_window(window.into(), cx)
            .simulate_accessibility_activation();
        cx.run_until_parked();
        cx.update_window(window.into(), |_, w, cx| w.render_frame(cx))
            .unwrap();

        if !initialized {
            lab(dir.path(), &*backend);
            initialized = true;
        }
        cx.update(|cx| studio.update(cx, |s, cx| s.invalidate(cx)));
        for route in ROUTES {
            cx.update(|cx| studio.update(cx, |s, cx| s.go(Route::parse(route), cx)));
            cx.run_until_parked();
            cx.update_window(window.into(), |_, w, cx| w.render_frame(cx))
                .unwrap();
            cx.run_until_parked();
            let tree = cx
                .update_window(window.into(), |_, w, cx| {
                    w.render_frame(cx);
                    w.debug_a11y_tree_json()
                })
                .unwrap_or_else(|e| panic!("{route} in {language:?}: {e}"))
                .expect("accessibility tree");
            assert!(
                !tree.contains(CANARY),
                "{route} shows a value in {language:?}"
            );
            if *route == "secrets/var:API_TOKEN"
                && aegis_core::runtime::agent_markers_present().is_empty()
            {
                // Control: the sweep reads what the page exposes (the matching reference is a
                // labelled control). Static text is not in GPUI's accessibility tree yet.
                assert!(
                    tree.contains("aegis://lab/development/api-token"),
                    "{route} did not render its content"
                );
            }
        }
    }
}
