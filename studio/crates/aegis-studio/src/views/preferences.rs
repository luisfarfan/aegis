//! Preferences (P-08): PRISM visual language, appearance, density, performance policy, and
//! how long a copied value stays on the clipboard. Saved in Studio's own settings file.

use crate::app::Studio;
use crate::ui::{self, sp, stack};
use aegis_studio_core::values::CLEAR_AFTER_RANGE;
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Window};
use prism_ui::prelude::*;

const CLEAR_CHOICES: &[u64] = &[10, 30, 60, 120, 300];

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
    let st = *cx.prism().settings();
    let lang = VisualLanguage::ALL
        .iter()
        .position(|l| *l == st.language)
        .unwrap_or(0);
    let mode = match st.color_mode {
        ColorMode::Light => 0,
        ColorMode::Dark => 1,
        ColorMode::System => 2,
    };
    let density = Density::ALL
        .iter()
        .position(|d| *d == st.density)
        .unwrap_or(1);
    let policy = PerformancePolicy::ALL
        .iter()
        .position(|p| *p == st.performance_policy)
        .unwrap_or(0);
    let clear = s.prefs.clear_after();
    let clear_ix = CLEAR_CHOICES.iter().position(|c| *c == clear);
    let backend = if cfg!(feature = "gpui-fast") {
        "gpui-fast"
    } else {
        "gpui-pre"
    };
    let budget = match st.performance_policy.window_budget() {
        Some(0) => "no native materials inside the window".to_string(),
        Some(n) => format!("up to {n} native materials per window"),
        None => "native materials wherever the language uses them".to_string(),
    };
    let appearance = stack(sp.md)
        .child(Field::new(
            "Visual language",
            SegmentedControl::new("pref-lang")
                .options(
                    VisualLanguage::ALL
                        .iter()
                        .map(|l| l.name())
                        .collect::<Vec<_>>(),
                )
                .selected(lang)
                .on_select(|ix: usize, _, cx| {
                    Prism::update(cx, |s| s.language = VisualLanguage::ALL[ix])
                }),
        ))
        .child(Field::new(
            "Appearance",
            SegmentedControl::new("pref-mode")
                .options(vec!["Light", "Dark", "System"])
                .selected(mode)
                .on_select(|ix: usize, _, cx| {
                    Prism::update(cx, |s| {
                        s.color_mode = [ColorMode::Light, ColorMode::Dark, ColorMode::System][ix];
                    })
                }),
        ))
        .child(Field::new(
            "Density",
            SegmentedControl::new("pref-density")
                .options(Density::ALL.iter().map(|d| d.name()).collect::<Vec<_>>())
                .selected(density)
                .on_select(|ix: usize, _, cx| Prism::update(cx, |s| s.density = Density::ALL[ix])),
        ));
    let performance = stack(sp.md)
        .child(
            Field::new(
                "Performance policy",
                SegmentedControl::new("pref-policy")
                    .options(PerformancePolicy::ALL.iter().map(|p| p.name()).collect::<Vec<_>>())
                    .selected(policy)
                    .on_select(|ix: usize, _, cx| Prism::update(cx, |s| s.performance_policy = PerformancePolicy::ALL[ix])),
            )
            .description("Balanced keeps Liquid Glass on navigation and overlays and plain surfaces on tables. Performance draws everything with GPU fills."),
        )
        .child(ui::kv("Materials", Text::new(budget), cx))
        .child(ui::kv("Renderer", Text::mono(backend), cx));
    let mut clear_opts: Vec<String> = CLEAR_CHOICES.iter().map(|c| format!("{c} s")).collect();
    if clear_ix.is_none() {
        clear_opts.push(format!("{clear} s"));
    }
    let privacy = stack(sp.md).child(
        Field::new(
            "Clear a copied value after",
            SegmentedControl::new("pref-clear").options(clear_opts).selected(clear_ix.unwrap_or(CLEAR_CHOICES.len())).on_select(Studio::on(cx, |s, ix: usize, _, _| {
                if let Some(c) = CLEAR_CHOICES.get(ix) {
                    s.prefs.clear_after = Some((*c).clamp(CLEAR_AFTER_RANGE.0, CLEAR_AFTER_RANGE.1));
                    s.prefs.save();
                }
            })),
        )
        .description("Copies are hidden from clipboard history and cleared only if they are still there. A shown value hides after 30 s."),
    );
    ui::page(
        "Preferences",
        Some("How Studio looks and behaves on this Mac. Saved in Studio's own settings; nothing here touches the vault.".into()),
        vec![
            Card::new("pref-appearance").title("Appearance").child(appearance).into_any_element(),
            Card::new("pref-performance").title("Performance").child(performance).into_any_element(),
            Card::new("pref-privacy").title("Values").child(privacy).into_any_element(),
        ],
        cx,
    )
}
