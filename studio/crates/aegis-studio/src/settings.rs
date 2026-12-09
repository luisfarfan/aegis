//! Studio's own preferences: PRISM's theming and performance policy. The file holds no vault
//! data, and nothing in it is derived from one.

use prism_ui::prelude::*;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Prefs {
    pub language: Option<String>,
    pub color_mode: Option<String>,
    pub density: Option<String>,
    pub performance_policy: Option<String>,
    /// Seconds a copied value stays on the clipboard (1–300).
    pub clear_after: Option<u64>,
}

/// `AEGIS_STUDIO_CONFIG`, else the platform's configuration folder. Unit tests never
/// read or write one.
pub fn path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    if let Some(p) = std::env::var_os("AEGIS_STUDIO_CONFIG").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let dir = if cfg!(target_os = "macos") {
        home.join("Library/Application Support/dev.aegis.studio")
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"))
            .join("aegis-studio")
    };
    Some(dir.join("settings.toml"))
}

impl Prefs {
    pub fn load() -> Prefs {
        path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(p) = path() else { return };
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(s) = toml::to_string(self) {
            let tmp = p.with_extension("toml.tmp");
            if std::fs::write(&tmp, s).is_ok() {
                let _ = std::fs::rename(tmp, p);
            }
        }
    }

    pub fn apply(&self, mut s: PrismSettings) -> PrismSettings {
        if let Some(l) = self.language.as_deref().and_then(VisualLanguage::from_slug) {
            s.language = l;
        }
        s.color_mode = match self.color_mode.as_deref() {
            Some("light") => ColorMode::Light,
            Some("dark") => ColorMode::Dark,
            _ => ColorMode::System,
        };
        if let Some(d) = Density::ALL
            .iter()
            .find(|d| Some(d.name()) == self.density.as_deref())
        {
            s.density = *d;
        }
        if let Some(p) = PerformancePolicy::ALL
            .iter()
            .find(|p| Some(p.name()) == self.performance_policy.as_deref())
        {
            s.performance_policy = *p;
        }
        s
    }

    pub fn capture(&mut self, s: &PrismSettings) {
        self.language = Some(s.language.slug().to_string());
        self.color_mode = Some(
            match s.color_mode {
                ColorMode::Light => "light",
                ColorMode::Dark => "dark",
                ColorMode::System => "system",
            }
            .into(),
        );
        self.density = Some(s.density.name().to_string());
        self.performance_policy = Some(s.performance_policy.name().to_string());
    }

    pub fn clear_after(&self) -> u64 {
        self.clear_after
            .unwrap_or(aegis_studio_core::values::CLEAR_AFTER_SECS)
            .clamp(1, 300)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_through_prism_settings() {
        let s = PrismSettings::default()
            .language(VisualLanguage::Minimal)
            .color_mode(ColorMode::Dark)
            .performance_policy(PerformancePolicy::Performance);
        let mut p = Prefs::default();
        p.capture(&s);
        let back = p.apply(PrismSettings::default());
        assert_eq!(back.language, VisualLanguage::Minimal);
        assert_eq!(back.color_mode, ColorMode::Dark);
        assert_eq!(back.performance_policy, PerformancePolicy::Performance);
        let text = toml::to_string(&p).unwrap();
        assert_eq!(toml::from_str::<Prefs>(&text).unwrap(), p);
    }

    #[test]
    fn defaults_are_prism_defaults() {
        let s = Prefs::default().apply(PrismSettings::default());
        assert_eq!(s.language, PrismSettings::default().language);
        assert_eq!(s.color_mode, ColorMode::System);
        assert_eq!(s.performance_policy, PerformancePolicy::Balanced);
    }
}
