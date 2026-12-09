//! Studio's routes. A route is also a string (`secrets/aegis://ns/env/name`) so that links
//! between views, history and the command palette share one format with Studio 2.1.0.

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Route {
    Overview,
    Search(String),
    Discovery,
    Projects(Option<String>),
    /// No parameter: the list. `var:NAME`: a variable. Anything else: a secret reference.
    Secrets(Option<String>),
    Graph(Option<String>),
    Agents,
    Policy,
    Providers,
    Security,
    Backup,
    Health,
    /// Identities, devices and `.env` export: CLI-only operations, shown as guidance.
    Machines,
    Preferences,
}

/// The sidebar, in order: (section, [(route id, label)]).
pub const SECTIONS: &[(&str, &[(&str, &str)])] = &[
    (
        "Inventory",
        &[
            ("overview", "Overview"),
            ("search", "Search"),
            ("discovery", "Discovery"),
            ("projects", "Projects"),
            ("secrets", "Secrets"),
            ("graph", "Dependency graph"),
        ],
    ),
    (
        "Access",
        &[
            ("agents", "Agents"),
            ("policy", "Policy"),
            ("providers", "Providers"),
            ("machines", "Machines & devices"),
        ],
    ),
    (
        "Safety",
        &[
            ("security", "Security audit"),
            ("backup", "Backup & recovery"),
            ("health", "Isolation & health"),
            ("preferences", "Preferences"),
        ],
    ),
];

fn param(rest: &str) -> Option<String> {
    (!rest.is_empty()).then(|| rest.to_string())
}

impl Route {
    /// Parse `route/param…`. Old names land where 2.1.0 sent them; unknown ones on Overview.
    pub fn parse(s: &str) -> Route {
        let s = s.trim_start_matches('#').trim_start_matches('/');
        let (head, rest) = s.split_once('/').unwrap_or((s, ""));
        match head {
            "search" => Route::Search(rest.to_string()),
            "discovery" => Route::Discovery,
            "projects" => Route::Projects(param(rest)),
            "secrets" => Route::Secrets(param(rest)),
            "graph" => Route::Graph(param(rest)),
            "agents" | "sessions" => Route::Agents,
            "policy" => Route::Policy,
            "providers" => Route::Providers,
            "security" => Route::Security,
            "backup" => Route::Backup,
            "health" | "settings" => Route::Health,
            "machines" | "identities" | "devices" => Route::Machines,
            "preferences" => Route::Preferences,
            _ => Route::Overview,
        }
    }

    pub fn id(&self) -> &'static str {
        match self {
            Route::Overview => "overview",
            Route::Search(_) => "search",
            Route::Discovery => "discovery",
            Route::Projects(_) => "projects",
            Route::Secrets(_) => "secrets",
            Route::Graph(_) => "graph",
            Route::Agents => "agents",
            Route::Policy => "policy",
            Route::Providers => "providers",
            Route::Security => "security",
            Route::Backup => "backup",
            Route::Health => "health",
            Route::Machines => "machines",
            Route::Preferences => "preferences",
        }
    }

    pub fn title(&self) -> String {
        match self {
            Route::Secrets(Some(p)) => match p.strip_prefix("var:") {
                Some(name) => name.to_string(),
                None => p.clone(),
            },
            r => SECTIONS
                .iter()
                .flat_map(|(_, items)| items.iter())
                .find(|(id, _)| *id == r.id())
                .map(|(_, l)| l.to_string())
                .unwrap_or_default(),
        }
    }

    /// The route as a string; `Route::parse(r.to_string()) == r`.
    pub fn to_path(&self) -> String {
        let p = match self {
            Route::Search(q) if !q.is_empty() => Some(q.as_str()),
            Route::Projects(Some(p)) | Route::Secrets(Some(p)) | Route::Graph(Some(p)) => {
                Some(p.as_str())
            }
            _ => None,
        };
        match p {
            Some(p) => format!("{}/{p}", self.id()),
            None => self.id().to_string(),
        }
    }
}

/// Back/forward history of routes, like a browser's.
#[derive(Debug, Default)]
pub struct History {
    back: Vec<Route>,
    forward: Vec<Route>,
}

impl History {
    /// Record `from` before navigating away from it.
    pub fn push(&mut self, from: Route) {
        self.back.push(from);
        self.forward.clear();
        if self.back.len() > 100 {
            self.back.remove(0);
        }
    }
    pub fn back(&mut self, current: Route) -> Option<Route> {
        let r = self.back.pop()?;
        self.forward.push(current);
        Some(r)
    }
    pub fn forward(&mut self, current: Route) -> Option<Route> {
        let r = self.forward.pop()?;
        self.back.push(current);
        Some(r)
    }
    pub fn can_back(&self) -> bool {
        !self.back.is_empty()
    }
    pub fn can_forward(&self) -> bool {
        !self.forward.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_keeps_slashes_in_refs_and_aliases() {
        assert_eq!(
            Route::parse("#/secrets/aegis://proxima/production/stripe/secret-key"),
            Route::Secrets(Some("aegis://proxima/production/stripe/secret-key".into()))
        );
        assert_eq!(Route::parse("sessions"), Route::Agents);
        assert_eq!(Route::parse("settings"), Route::Health);
        assert_eq!(Route::parse("nope/x"), Route::Overview);
        assert_eq!(Route::parse("projects"), Route::Projects(None));
        assert_eq!(
            Route::parse("graph/name:STRIPE_SECRET_KEY"),
            Route::Graph(Some("name:STRIPE_SECRET_KEY".into()))
        );
    }

    #[test]
    fn round_trip() {
        for r in [
            Route::Overview,
            Route::Search("stripe key".into()),
            Route::Projects(Some("3".into())),
            Route::Secrets(Some("var:API_KEY".into())),
            Route::Graph(None),
            Route::Machines,
            Route::Preferences,
        ] {
            assert_eq!(Route::parse(&r.to_path()), r);
        }
    }

    #[test]
    fn every_sidebar_entry_parses_to_itself() {
        for (_, items) in SECTIONS {
            for (id, label) in items.iter() {
                let r = Route::parse(id);
                assert_eq!(r.id(), *id);
                assert_eq!(r.title(), *label);
            }
        }
    }

    #[test]
    fn history() {
        let mut h = History::default();
        h.push(Route::Overview);
        h.push(Route::Agents);
        assert_eq!(h.back(Route::Policy), Some(Route::Agents));
        assert_eq!(h.forward(Route::Agents), Some(Route::Policy));
        h.push(Route::Policy);
        assert!(!h.can_forward());
    }
}
