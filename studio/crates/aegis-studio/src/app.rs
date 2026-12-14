//! The Studio window: shell (sidebar, toolbar, status bar), routing with history, the data
//! cache and the write path. Views live in `views/`; sheets (forms) in `sheets/`.
//!
//! Data: a view asks for `self.data(req)`. The first ask starts the request on a background
//! thread and returns `Slot::Loading`; the answer is cached by request until a write
//! succeeds, which clears the cache (every view then reloads what it shows). No polling,
//! except `scan_progress` while a scan runs.

use crate::settings::Prefs;
use crate::ui::{self, Rows, sp};
use aegis_studio_core::route::{History, SECTIONS};
use aegis_studio_core::{Backend, ModeInfo, Req, Route, send};
use gpui_kit::component::table::TableEvent;
use gpui_kit::{KeyBinding, actions};
use prism_ui::gpui::{
    AnyElement, App, AppContext as _, ClickEvent, Context, Entity, FocusHandle, Focusable,
    InteractiveElement, IntoElement, ParentElement, Render, ScrollHandle, SharedString, Styled,
    Subscription, Window, div, px,
};
use prism_ui::kit::{CommandGroup, CommandItem, InputEvent, InputState, TableState};
use prism_ui::prelude::*;
use serde_json::Value;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

actions!(
    aegis_studio,
    [
        OpenPalette,
        FocusSearch,
        GoBack,
        GoForward,
        Reload,
        HideValue,
        OpenSelected
    ]
);

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("cmd-k", OpenPalette, None),
        KeyBinding::new("ctrl-k", OpenPalette, None),
        KeyBinding::new("cmd-f", FocusSearch, None),
        KeyBinding::new("cmd-[", GoBack, None),
        KeyBinding::new("cmd-]", GoForward, None),
        KeyBinding::new("cmd-r", Reload, None),
        KeyBinding::new("escape", HideValue, Some("Studio")),
        KeyBinding::new("enter", OpenSelected, Some("Studio")),
    ]);
}

/// The state of one request in the cache.
#[derive(Clone)]
pub enum Slot {
    Loading,
    Ready(Rc<Value>),
    Failed(SharedString),
}

/// Live scan progress (Discovery and onboarding).
#[derive(Default, Clone)]
pub struct ScanState {
    pub running: bool,
    pub progress: Option<Value>,
    pub result: Option<Value>,
    pub error: Option<SharedString>,
}

/// What a confirmation says before a write runs.
#[derive(Clone)]
pub struct Ask {
    pub title: SharedString,
    pub consequence: SharedString,
    pub button: SharedString,
    /// Danger tone, for writes that cannot be undone.
    pub destructive: bool,
}

pub struct Studio {
    pub backend: Arc<dyn Backend>,
    pub route: Route,
    history: History,
    cache: HashMap<String, Slot>,
    /// Bumped on every successful write; requests answered for an older epoch are dropped.
    epoch: u64,
    pub busy: Option<SharedString>,
    pub mode: ModeInfo,
    pub prefs: Prefs,
    pub search: Entity<InputState>,
    pub scroll: ScrollHandle,
    pub focus: FocusHandle,
    tables: HashMap<&'static str, (u64, Entity<TableState<Rows>>)>,
    pub scan: ScanState,
    /// Per-view UI state that is not data (tabs, filters, selections).
    pub view: crate::views::ViewState,
    pub reveal: Option<crate::sheets::reveal::Shown>,
    /// Where the selected table row leads; Return opens it.
    pub selected: Option<String>,
    _subs: Vec<Subscription>,
}

impl Studio {
    pub fn new(
        backend: Arc<dyn Backend>,
        route: Route,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search names"));
        let subs = vec![
            // A value shown on screen goes away when the window is no longer in front.
            cx.observe_window_activation(window, |this, window, cx| {
                if !window.is_window_active() && this.reveal.take().is_some() {
                    cx.notify();
                }
            }),
            cx.subscribe_in(
                &search,
                window,
                |this, state, ev: &InputEvent, window, cx| {
                    if let InputEvent::PressEnter { .. } = ev {
                        let q = state.read(cx).value().trim().to_string();
                        if !q.is_empty() {
                            this.open_palette_with(q, window, cx);
                        }
                    }
                },
            ),
            // Keep the preferences file in step with PRISM (language, mode, density, policy).
            cx.observe_global::<prism_ui::Prism>(|this, cx| {
                let s = *cx.prism().settings();
                let mut p = this.prefs.clone();
                p.capture(&s);
                if p != this.prefs {
                    this.prefs = p;
                    this.prefs.save();
                }
            }),
        ];
        let mode = backend.mode();
        Self {
            backend,
            route,
            history: History::default(),
            cache: HashMap::new(),
            epoch: 0,
            busy: None,
            mode,
            prefs: Prefs::load(),
            search,
            scroll: ScrollHandle::new(),
            focus: cx.focus_handle(),
            tables: HashMap::new(),
            scan: ScanState::default(),
            view: Default::default(),
            reveal: None,
            selected: None,
            _subs: subs,
        }
    }

    /// The overview has been answered (bench and tests).
    pub fn overview_ready(&self) -> bool {
        matches!(
            self.cache.get(&Self::key(&Req::Overview {})),
            Some(Slot::Ready(_) | Slot::Failed(_))
        )
    }

    // ------------------------------------------------------------ navigation

    pub fn go(&mut self, route: Route, cx: &mut Context<Self>) {
        if route == self.route {
            return;
        }
        let from = std::mem::replace(&mut self.route, route);
        self.history.push(from);
        self.after_navigate(cx);
    }

    /// A click handler that navigates to `path`.
    pub fn link(
        cx: &Context<Self>,
        path: impl Into<String>,
    ) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
        let this = cx.entity().downgrade();
        let path = path.into();
        move |_, _, cx| {
            let _ = this.update(cx, |s, cx| s.go(Route::parse(&path), cx));
        }
    }

    /// A click handler that mutates Studio.
    pub fn click(
        cx: &Context<Self>,
        f: impl Fn(&mut Studio, &mut Window, &mut Context<Studio>) + 'static,
    ) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
        let this = cx.entity().downgrade();
        move |_, window, cx| {
            let _ = this.update(cx, |s, cx| {
                f(s, window, cx);
                cx.notify();
            });
        }
    }

    /// A value callback that mutates Studio.
    pub fn on<T: 'static>(
        cx: &Context<Self>,
        f: impl Fn(&mut Studio, T, &mut Window, &mut Context<Studio>) + 'static,
    ) -> impl Fn(T, &mut Window, &mut App) + 'static {
        let this = cx.entity().downgrade();
        move |v, window, cx| {
            let _ = this.update(cx, |s, cx| {
                f(s, v, window, cx);
                cx.notify();
            });
        }
    }

    fn after_navigate(&mut self, cx: &mut Context<Self>) {
        // Leaving a secret hides any value shown for it.
        self.reveal = None;
        self.selected = None;
        self.view.sync_plan = None;
        self.scroll.set_offset(Default::default());
        if self.cache.len() > 256 {
            self.cache.clear();
        }
        cx.notify();
    }

    fn back(&mut self, _: &GoBack, w: &mut Window, cx: &mut Context<Self>) {
        self.back_now(w, cx);
    }

    pub fn back_now(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(r) = self.history.back(self.route.clone()) {
            self.route = r;
            self.after_navigate(cx);
        }
    }

    fn forward(&mut self, _: &GoForward, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(r) = self.history.forward(self.route.clone()) {
            self.route = r;
            self.after_navigate(cx);
        }
    }

    fn reload(&mut self, _: &Reload, _: &mut Window, cx: &mut Context<Self>) {
        self.invalidate(cx);
    }

    // ------------------------------------------------------------ data

    fn key(req: &Req) -> String {
        serde_json::to_string(req).unwrap_or_default()
    }

    /// The cached answer to `req`, starting it if needed.
    pub fn data(&mut self, req: Req, cx: &mut Context<Self>) -> Slot {
        let key = Self::key(&req);
        if let Some(s) = self.cache.get(&key) {
            return s.clone();
        }
        self.cache.insert(key.clone(), Slot::Loading);
        let backend = self.backend.clone();
        let epoch = self.epoch;
        cx.spawn(async move |this, cx| {
            let r = cx
                .background_spawn(async move { send(&*backend, req) })
                .await;
            let _ = this.update(cx, |s, cx| {
                if s.epoch != epoch {
                    return;
                }
                let slot = match r {
                    Ok(v) => Slot::Ready(Rc::new(v)),
                    Err(e) => Slot::Failed(e.into()),
                };
                s.cache.insert(key, slot);
                s.mode = s.backend.mode();
                cx.notify();
            });
        })
        .detach();
        Slot::Loading
    }

    /// Like [`data`], rendered: loading and error states are handled, `f` gets the value.
    pub fn with(
        &mut self,
        req: Req,
        cx: &mut Context<Self>,
        f: impl FnOnce(&mut Studio, &Value, &mut Context<Studio>) -> AnyElement,
    ) -> AnyElement {
        match self.data(req, cx) {
            Slot::Loading => ui::loading(cx),
            Slot::Failed(e) => ui::failed(&e, cx),
            Slot::Ready(v) => f(self, &v, cx),
        }
    }

    /// The cached answer to `req` if it is already there (never starts a request).
    pub fn cached(&self, req: &Req) -> Option<Rc<Value>> {
        match self.cache.get(&Self::key(req)) {
            Some(Slot::Ready(v)) => Some(v.clone()),
            _ => None,
        }
    }

    pub fn invalidate(&mut self, cx: &mut Context<Self>) {
        self.epoch += 1;
        self.cache.clear();
        cx.notify();
    }

    /// Run a write. On success: a toast, the cache cleared, then `then`. On failure: the
    /// error as a toast and `or_else` (sheets stay open with the error).
    pub fn act(
        &mut self,
        label: impl Into<SharedString>,
        req: Req,
        ok: impl Into<SharedString>,
        then: impl FnOnce(&mut Studio, Value, &mut Window, &mut Context<Studio>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(label.into());
        cx.notify();
        let backend = self.backend.clone();
        let ok: SharedString = ok.into();
        cx.spawn_in(window, async move |this, cx| {
            let r = cx
                .background_spawn(async move { send(&*backend, req) })
                .await;
            let _ = this.update_in(cx, |s, window, cx| {
                s.busy = None;
                s.mode = s.backend.mode();
                match r {
                    Ok(v) => {
                        s.invalidate(cx);
                        if !ok.is_empty() {
                            toast(window, cx, Status::Success, ok, None);
                        }
                        then(s, v, window, cx);
                    }
                    Err(e) => {
                        toast(
                            window,
                            cx,
                            Status::Danger,
                            "That did not work",
                            Some(e.into()),
                        );
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Run a write after a confirmation (danger tone for destructive ones).
    pub fn confirm_act(
        &mut self,
        ask: Ask,
        req: Req,
        ok: impl Into<SharedString>,
        then: impl Fn(&mut Studio, Value, &mut Window, &mut Context<Studio>) + Clone + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let this = cx.entity().downgrade();
        let Ask {
            title,
            consequence,
            button,
            destructive,
        } = ask;
        let ok: SharedString = ok.into();
        confirm(
            window,
            cx,
            title.clone(),
            consequence,
            button,
            destructive,
            move |window, cx| {
                let (req, ok, then, title) = (req.clone(), ok.clone(), then.clone(), title.clone());
                let _ = this.update(cx, |s, cx| s.act(title, req, ok, then, window, cx));
            },
        );
    }

    // ------------------------------------------------------------ tables

    /// A table for `key`, rebuilt only when `sig` changes. Double-click or Enter on a row
    /// opens its target route.
    pub fn table(
        &mut self,
        key: &'static str,
        sig: u64,
        build: impl FnOnce() -> Rows,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<TableState<Rows>> {
        if let Some((s, t)) = self.tables.get(key)
            && *s == sig
        {
            return t.clone();
        }
        let rows = build();
        let state = cx.new(|cx| TableState::new(rows, window, cx).row_selectable(true));
        cx.subscribe(&state, |this, table, ev: &TableEvent, cx| {
            match ev {
                TableEvent::DoubleClickedRow(ix) => {
                    if let Some(t) = table.read(cx).delegate().target(*ix) {
                        this.go(Route::parse(&t), cx);
                    }
                }
                // Return opens the selected row (keyboard and assistive technologies).
                TableEvent::SelectRow(ix) => this.selected = table.read(cx).delegate().target(*ix),
                _ => {}
            }
        })
        .detach();
        self.tables.insert(key, (sig, state.clone()));
        state
    }

    // ------------------------------------------------------------ palette

    fn open_palette(&mut self, _: &OpenPalette, window: &mut Window, cx: &mut Context<Self>) {
        let q = self.search.read(cx).value().trim().to_string();
        self.open_palette_with(q, window, cx);
    }

    fn focus_search(&mut self, _: &FocusSearch, window: &mut Window, cx: &mut Context<Self>) {
        let h = self.search.read(cx).focus_handle(cx);
        window.focus(&h, cx);
    }

    /// The command palette: search hits for the typed text, then places and commands.
    /// Open the palette for `query`. Matches are fetched off the UI thread first.
    pub fn open_palette_with(
        &mut self,
        query: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if query.chars().count() < 2 {
            self.show_palette(query, vec![], window, cx);
            return;
        }
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let q = query.clone();
            let hits: Vec<Value> = cx
                .background_spawn(async move {
                    send(
                        &*backend,
                        Req::Search {
                            query: q,
                            kind: None,
                        },
                    )
                    .ok()
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default()
                    .into_iter()
                    .take(8)
                    .collect()
                })
                .await;
            let _ = this.update_in(cx, |s, window, cx| s.show_palette(query, hits, window, cx));
        })
        .detach();
    }

    fn show_palette(
        &mut self,
        query: String,
        hits: Vec<Value>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut groups = vec![];
        let mut targets: Vec<Vec<Target>> = vec![];
        if !hits.is_empty() {
            let mut g = CommandGroup::new().label(format!("Results for “{query}”"));
            let mut t = vec![];
            for h in &hits {
                let (label, route) = crate::views::search::hit_label_and_route(h);
                g = g.item(
                    CommandItem::new()
                        .label(label)
                        .icon(crate::views::search::hit_icon(h)),
                );
                t.push(Target::Go(route));
            }
            g = g.item(
                CommandItem::new()
                    .label(format!("All results for “{query}”"))
                    .icon(IconName::Search),
            );
            t.push(Target::Go(format!("search/{query}")));
            groups.push(g);
            targets.push(t);
        }
        for (title, items) in SECTIONS {
            let mut g = CommandGroup::new().label(*title);
            let mut t = vec![];
            for (id, label) in items.iter() {
                g = g.item(
                    CommandItem::new()
                        .label(*label)
                        .icon(crate::views::icon_for(id))
                        .keywords([*id]),
                );
                t.push(Target::Go(id.to_string()));
            }
            groups.push(g);
            targets.push(t);
        }
        let commands: [(&str, IconName, Target); 6] = [
            (
                "Scan authorized directories",
                IconName::ScanSearch,
                Target::Scan,
            ),
            ("New secret…", IconName::Plus, Target::NewSecret),
            ("Add a provider…", IconName::Plug, Target::AddProvider),
            (
                "Use light appearance",
                IconName::Sun,
                Target::Mode(ColorMode::Light),
            ),
            (
                "Use dark appearance",
                IconName::Moon,
                Target::Mode(ColorMode::Dark),
            ),
            (
                "Follow the system appearance",
                IconName::Monitor,
                Target::Mode(ColorMode::System),
            ),
        ];
        let mut g = CommandGroup::new().label("Commands");
        let mut t = vec![];
        for (label, icon, target) in commands {
            g = g.item(CommandItem::new().label(label).icon(icon));
            t.push(target);
        }
        groups.push(g);
        targets.push(t);
        let this = cx.entity().downgrade();
        open_command_palette_with(window, cx, query, groups, move |gi, ii, window, cx| {
            let Some(target) = targets.get(gi).and_then(|g| g.get(ii)).cloned() else {
                return;
            };
            let _ = this.update(cx, |s, cx| s.run_target(target, window, cx));
        });
    }

    fn run_target(&mut self, t: Target, window: &mut Window, cx: &mut Context<Self>) {
        match t {
            Target::Go(p) => self.go(Route::parse(&p), cx),
            Target::Scan => {
                self.go(Route::Discovery, cx);
                crate::views::discovery::start_scan(self, window, cx);
            }
            Target::NewSecret => crate::sheets::put::open(self, None, window, cx),
            Target::AddProvider => crate::sheets::provider::open(self, window, cx),
            Target::Mode(m) => Prism::update(cx, |s| s.color_mode = m),
        }
    }

    // ------------------------------------------------------------ shell

    /// The navigation; an icon rail in a narrow window.
    fn sidebar(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let s = sp(cx);
        let pending = self.badges(cx);
        let mut bar = Sidebar::new("nav")
            .width(220.)
            .collapsed(narrow(window))
            .header(
                ui::row(s.sm)
                    .child(crate::brand::mark(20., cx))
                    .child(Text::headline("AEGIS Studio")),
            );
        for (title, items) in SECTIONS {
            let mut sec = SidebarSection::new(*title);
            for (id, label) in items.iter() {
                let mut item = SidebarItem::new(
                    SharedString::from(format!("nav-{id}")),
                    *label,
                    crate::views::icon_for(id),
                )
                .selected(self.route.id() == *id)
                .on_click(Self::link(cx, *id));
                if let Some(n) = pending.get(id) {
                    item = item.badge(n.clone());
                }
                sec = sec.item(item);
            }
            bar = bar.section(sec);
        }
        bar.into_any_element()
    }

    /// Counts shown next to sidebar items, from the overview (already cached).
    fn badges(&self, _cx: &App) -> HashMap<&'static str, SharedString> {
        let mut m = HashMap::new();
        if let Some(Slot::Ready(v)) = self.cache.get(&Self::key(&Req::Overview {})) {
            let n = v["attention"]["pending_requests"].as_i64().unwrap_or(0);
            if n > 0 {
                m.insert("agents", SharedString::from(n.to_string()));
            }
            let f = v["attention"]["findings_high"].as_i64().unwrap_or(0);
            if f > 0 {
                m.insert("discovery", SharedString::from(f.to_string()));
            }
        }
        m
    }

    /// Where the window is: the place, or the way back to its list from one item.
    fn location(&self, cx: &mut Context<Self>) -> AnyElement {
        let (list, item) = match &self.route {
            Route::Secrets(Some(r)) => (
                "secrets",
                match r.strip_prefix("var:") {
                    Some(name) => name.to_string(),
                    None => r.rsplit('/').next().unwrap_or(r).to_string(),
                },
            ),
            Route::Projects(Some(id)) => (
                "projects",
                self.cached(&Req::Project {
                    project: id.clone(),
                    environment: self.view.project_env.clone(),
                })
                .and_then(|v| v["project"]["name"].as_str().map(str::to_string))
                .unwrap_or_else(|| "Project".into()),
            ),
            route => return Text::headline(route.title()).truncate().into_any_element(),
        };
        let open = Self::on(cx, move |s, _: usize, _, cx| s.go(Route::parse(list), cx));
        Breadcrumbs::new("location")
            .crumb(Route::parse(list).title())
            .crumb(item)
            .on_select(open)
            .into_any_element()
    }

    fn toolbar(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let narrow = narrow(window);
        Toolbar::new("toolbar")
            // The rail is narrower than the window controls above it.
            .reserve_window_controls(false)
            .leading(
                ToolbarGroup::new("history")
                    .child(
                        IconButton::new("back", IconName::ChevronLeft, "Back")
                            .shortcut("⌘[")
                            .small()
                            .disabled(!self.history.can_back())
                            .on_click(Self::click(cx, |s, w, cx| s.back(&GoBack, w, cx))),
                    )
                    .child(
                        IconButton::new("forward", IconName::ChevronRight, "Forward")
                            .shortcut("⌘]")
                            .small()
                            .disabled(!self.history.can_forward())
                            .on_click(Self::click(cx, |s, w, cx| s.forward(&GoForward, w, cx))),
                    ),
            )
            .title(self.location(cx))
            .trailing(
                div().w(px(if narrow { 200. } else { 300. })).child(
                    prism_ui::kit::Input::new(&self.search)
                        .prefix(Icon::new(IconName::Search).tone(Tone::Tertiary))
                        .suffix(Kbd::new("⌘K"))
                        .cleanable(true),
                ),
            )
            .trailing(
                ToolbarGroup::new("tools").child(
                    IconButton::new("reload", IconName::RefreshCw, "Reload")
                        .shortcut("⌘R")
                        .small()
                        .on_click(Self::click(cx, |s, _, cx| s.invalidate(cx))),
                ),
            )
            .into_any_element()
    }

    fn status_bar(&self, cx: &mut Context<Self>) -> AnyElement {
        let s = sp(cx);
        let quiet = |icon, text| {
            ui::row(s.xs)
                .child(Icon::new(icon).size(13.).tone(Tone::Secondary))
                .child(Text::caption(text))
        };
        let mode = match &self.mode {
            ModeInfo::Local => quiet(IconName::LockKeyhole, "Local vault"),
            ModeInfo::Owner { session: false, .. } => {
                quiet(IconName::LockKeyhole, "Owner plane, locked")
            }
            ModeInfo::Owner { .. } => quiet(IconName::LockKeyholeOpen, "Owner session open").child(
                Button::new("end-session", "End session")
                    .link()
                    .small()
                    .tooltip("The next protected action asks for Touch ID again")
                    .on_click(Self::click(cx, |s, _, _| {
                        s.backend.end_session();
                        s.mode = s.backend.mode();
                    })),
            ),
        };
        let mut bar = StatusBar::new().child(mode);
        if self.scan.running {
            let phase = self
                .scan
                .progress
                .as_ref()
                .and_then(|p| p["phase"].as_str())
                .unwrap_or("starting");
            bar = bar.child(
                ui::row(s.xs)
                    .child(Spinner::new().size(12.))
                    .child(Text::caption(format!("Scanning · {phase}"))),
            );
        }
        if let Some(b) = &self.busy {
            bar = bar.child(
                ui::row(s.xs)
                    .child(Spinner::new().size(12.))
                    .child(Text::caption(b.clone())),
            );
        }
        bar.child(div().flex_1())
            .child(Text::caption("Showing or copying a value is audited"))
            .child(Text::caption(concat!("v", env!("CARGO_PKG_VERSION"))))
            .into_any_element()
    }
}

/// Whether the window is too narrow for the sidebar's labels.
fn narrow(window: &Window) -> bool {
    window.viewport_size().width < px(900.)
}

/// A cheap signature of a response, to know when a table must be rebuilt.
pub fn sig(v: &Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.to_string().hash(&mut h);
    h.finish()
}

#[derive(Clone)]
enum Target {
    Go(String),
    Scan,
    NewSecret,
    AddProvider,
    Mode(ColorMode),
}

impl Focusable for Studio {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for Studio {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Before the vault exists there is only onboarding.
        let overview = self.data(Req::Overview {}, cx);
        let initialized = match &overview {
            Slot::Ready(v) => v["initialized"].as_bool() != Some(false),
            _ => true,
        };
        let root = div()
            .id("studio")
            .key_context("Studio")
            .track_focus(&self.focus)
            .on_action(cx.listener(Self::open_palette))
            .on_action(cx.listener(Self::focus_search))
            .on_action(cx.listener(Self::back))
            .on_action(cx.listener(Self::forward))
            .on_action(cx.listener(Self::reload))
            .on_action(
                cx.listener(|s, _: &OpenSelected, _, cx| match s.selected.clone() {
                    Some(t) => s.go(Route::parse(&t), cx),
                    None => cx.propagate(),
                }),
            )
            .on_action(cx.listener(|s, _: &HideValue, _, cx| {
                if s.reveal.take().is_some() {
                    cx.notify();
                } else {
                    cx.propagate();
                }
            }))
            .size_full();
        if matches!(overview, Slot::Loading) && self.cache.len() <= 1 {
            return root
                .flex()
                .items_center()
                .justify_center()
                .child(
                    ui::row(sp(cx).sm)
                        .child(Spinner::new())
                        .child(Text::secondary("Opening AEGIS…")),
                )
                .into_any_element();
        }
        if !initialized || (1..=2).contains(&self.view.onboarding_step) {
            return root
                .child(crate::views::onboarding::render(self, window, cx))
                .into_any_element();
        }
        let content = div()
            .size_full()
            .min_w_0()
            .child(crate::views::render(self, window, cx));
        root.child(
            AppShell::new()
                .sidebar(self.sidebar(window, cx))
                .toolbar(self.toolbar(window, cx))
                .content(content)
                .status_bar(self.status_bar(cx)),
        )
        .into_any_element()
    }
}
