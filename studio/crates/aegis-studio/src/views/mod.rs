//! One module per route. Each exposes `render(&mut Studio, &mut Window, &mut Context<Studio>)`.

pub mod agents;
pub mod backup;
pub mod discovery;
pub mod graph;
pub mod health;
pub mod machines;
pub mod onboarding;
pub mod overview;
pub mod policy;
pub mod preferences;
pub mod projects;
pub mod providers;
pub mod search;
pub mod secrets;
pub mod security;

use crate::app::Studio;
use aegis_studio_core::Route;
use prism_ui::gpui::{AnyElement, Context, Window};
use prism_ui::prelude::*;

/// UI state of views that is not data.
#[derive(Default)]
pub struct ViewState {
    pub findings_tab: usize,
    pub search_kind: usize,
    pub search_page: Option<prism_ui::gpui::Entity<prism_ui::kit::InputState>>,
    pub secrets_filter: Option<prism_ui::gpui::Entity<prism_ui::kit::InputState>>,
    pub project_env: Option<String>,
    pub validation: Option<serde_json::Value>,
    pub sync_plan: Option<serde_json::Value>,
    pub audit_action: Option<String>,
    pub graph: graph::GraphView,
    pub backup_result: Option<serde_json::Value>,
    pub backup_check: Option<serde_json::Value>,
    pub onboarding_step: usize,
    /// 0: system keychain, 1: identity file.
    pub onboarding_backend: usize,
    /// The approval length picked for each pending request (index into `forms::TTLS`).
    pub ttl: std::collections::HashMap<String, usize>,
}

pub fn icon_for(id: &str) -> IconName {
    match id {
        "overview" => IconName::LayoutDashboard,
        "search" => IconName::Search,
        "discovery" => IconName::ScanSearch,
        "projects" => IconName::FolderGit2,
        "secrets" => IconName::KeyRound,
        "graph" => IconName::Network,
        "agents" => IconName::Bot,
        "policy" => IconName::ScrollText,
        "providers" => IconName::Plug,
        "machines" => IconName::Server,
        "security" => IconName::ShieldAlert,
        "backup" => IconName::DatabaseBackup,
        "health" => IconName::HeartPulse,
        "preferences" => IconName::Settings,
        _ => IconName::Circle,
    }
}

pub fn render(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    match s.route.clone() {
        Route::Overview => overview::render(s, window, cx),
        Route::Search(q) => search::render(s, &q, window, cx),
        Route::Discovery => discovery::render(s, window, cx),
        Route::Projects(p) => projects::render(s, p.as_deref(), window, cx),
        Route::Secrets(p) => secrets::render(s, p.as_deref(), window, cx),
        Route::Graph(f) => graph::render(s, f.as_deref(), window, cx),
        Route::Agents => agents::render(s, window, cx),
        Route::Policy => policy::render(s, window, cx),
        Route::Providers => providers::render(s, window, cx),
        Route::Security => security::render(s, window, cx),
        Route::Backup => backup::render(s, window, cx),
        Route::Health => health::render(s, window, cx),
        Route::Machines => machines::render(s, window, cx),
        Route::Preferences => preferences::render(s, window, cx),
    }
}
