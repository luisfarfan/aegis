//! Preferences (P-08): PRISM visual language, appearance, density, performance policy, and
//! how long a copied value stays on the clipboard. Saved in Studio's own settings file.

use crate::app::Studio;
use crate::ui;
use aegis_studio_core::values::CLEAR_AFTER_RANGE;
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, Window};
use prism_ui::prelude::*;

const CLEAR_CHOICES: &[u64] = &[10, 30, 60, 120, 300];

pub fn render(s: &mut Studio, _window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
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
    let budget = match st.performance_policy.window_budget() {
        Some(0) => "Only the window itself uses native materials.".to_string(),
        Some(n) => format!("Up to {n} native materials in each window."),
        None => "Native materials wherever the visual language uses them.".to_string(),
    };
    let appearance = SettingsGroup::new("pref-appearance", "Appearance")
        .row(SettingsRow::new(
            "Theme",
            SegmentedControl::new("pref-mode")
                .options(["Light", "Dark", "System"])
                .selected(mode)
                .on_select(|ix: usize, _, cx| {
                    Prism::update(cx, |s| {
                        s.color_mode = [ColorMode::Light, ColorMode::Dark, ColorMode::System][ix];
                    })
                }),
        ))
        .row(SettingsRow::new(
            "Visual language",
            Picker::new("pref-lang", "Visual language")
                .value_only()
                .options(VisualLanguage::ALL.iter().map(|l| l.name()))
                .selected(lang)
                .on_select(|ix: usize, _, cx| {
                    Prism::update(cx, |s| s.language = VisualLanguage::ALL[ix])
                }),
        ))
        .row(SettingsRow::new(
            "Density",
            SegmentedControl::new("pref-density")
                .options(Density::ALL.iter().map(|d| d.name()))
                .selected(density)
                .on_select(|ix: usize, _, cx| Prism::update(cx, |s| s.density = Density::ALL[ix])),
        ));
    let mut clear_opts: Vec<String> = CLEAR_CHOICES.iter().map(|c| seconds(*c)).collect();
    if clear_ix.is_none() {
        clear_opts.push(seconds(clear));
    }
    let privacy = SettingsGroup::new("pref-privacy", "Copied values").row(
        SettingsRow::new(
            "Clear the clipboard after",
            Picker::new("pref-clear", "Clear the clipboard after")
                .value_only()
                .options(clear_opts)
                .selected(clear_ix.unwrap_or(CLEAR_CHOICES.len()))
                .on_select(Studio::on(cx, |s, ix: usize, _, _| {
                    if let Some(c) = CLEAR_CHOICES.get(ix) {
                        s.prefs.clear_after =
                            Some((*c).clamp(CLEAR_AFTER_RANGE.0, CLEAR_AFTER_RANGE.1));
                        s.prefs.save();
                    }
                })),
        )
        .description("Only if the value is still there. It stays out of clipboard history."),
    );
    let performance = SettingsGroup::new("pref-performance", "Performance").row(
        SettingsRow::new(
            "Window materials",
            SegmentedControl::new("pref-policy")
                .options(PerformancePolicy::ALL.iter().map(|p| p.name()))
                .selected(policy)
                .on_select(|ix: usize, _, cx| {
                    Prism::update(cx, |s| s.performance_policy = PerformancePolicy::ALL[ix])
                }),
        )
        .description(budget),
    );
    ui::page(s, "Preferences")
        .description("Saved on this Mac. Nothing here touches the vault.")
        .child(appearance)
        .child(privacy)
        .child(performance)
        .into_any_element()
}

/// `30 seconds`, `2 minutes`.
fn seconds(s: u64) -> String {
    if s >= 60 && s.is_multiple_of(60) {
        ui::plural((s / 60) as usize, "minute")
    } else {
        ui::plural(s as usize, "second")
    }
}
