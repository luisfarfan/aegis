//! Dependency graph (P-14): projects, variable names, stored references, services, files and
//! providers, laid out by [`crate::graph`] on a background thread and painted with PRISM
//! tokens on a GPU canvas. Pan by dragging the background, zoom with the wheel or pinch,
//! drag nodes, hover for neighbours; the arrow keys move between nodes, Enter opens
//! one, + and − zoom, 0 fits. Values never appear: value groups are hidden by default and
//! carry no label beyond their group mark.

use crate::app::Studio;
use crate::graph::{self, Layout};
use crate::ui::{self, sp, stack};
use aegis_studio_core::json::Read;
use aegis_studio_core::{Req, Route};
use prism_ui::gpui::{
    AnyElement, App, AppContext as _, BorderStyle, Bounds, Context, Entity, FocusHandle, Focusable,
    Hsla, InteractiveElement, IntoElement, KeyDownEvent, MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, ParentElement, PathBuilder, Pixels, Render, ScrollEvent,
    SharedString, Styled, TextAlign, TextRun, WeakEntity, Window, canvas, div, point, px, quad,
    size,
};
use prism_ui::prelude::*;
use serde_json::Value;
use std::cell::Cell;
use std::collections::HashSet;
use std::rc::Rc;

/// Graph state kept across renders: which kinds are hidden, and the canvas.
pub struct GraphView {
    pub hidden: Vec<String>,
    pub canvas: Option<Entity<GraphCanvas>>,
}

impl Default for GraphView {
    fn default() -> Self {
        GraphView {
            hidden: vec!["value".into()],
            canvas: None,
        }
    }
}

fn kind_label(k: &str) -> String {
    match k {
        "project" => "Projects",
        "name" => "Variable names",
        "secret" => "References",
        "service" => "Services",
        "value" => "Value groups",
        "file" => "Files",
        "provider" => "Providers",
        o => o,
    }
    .to_string()
}

pub fn render(
    s: &mut Studio,
    focus: Option<&str>,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let focus = focus.map(str::to_string);
    let body = s.with(Req::Graph { focus: focus.clone() }, cx, |s, v, cx| {
        if v.list("nodes").is_empty() {
            return ui::empty(IconName::Waypoints, "Nothing to draw yet", "Scan a directory first.")
                .into_any_element();
        }
        let hidden = s.view.graph.hidden.clone();
        let canvas = match &s.view.graph.canvas {
            Some(c) => c.clone(),
            None => {
                let studio = cx.entity().downgrade();
                let c = cx.new(|cx| GraphCanvas::new(studio, cx));
                s.view.graph.canvas = Some(c.clone());
                c
            }
        };
        let mut h = std::hash::DefaultHasher::new();
        std::hash::Hash::hash(&(crate::app::sig(v), &hidden), &mut h);
        let key = std::hash::Hasher::finish(&h);
        let data = v.clone();
        canvas.update(cx, |c, cx| c.set_data(key, data, hidden.clone(), cx));
        // The key of the graph: each kind with its colour. Choosing one shows or hides it.
        let colors = *cx.prism().colors();
        let legend = ui::row(sp.md).children(Layout::kinds(v).into_iter().map(|k| {
            let shown = !hidden.contains(&k);
            let k2 = k.clone();
            let dot = div()
                .size(px(8.))
                .rounded_full()
                .bg(node_color(&k, &colors).opacity(if shown { 1. } else { 0.3 }));
            ui::row(sp.xs).child(dot).child(
                Chip::new(SharedString::from(format!("kind-{k}")), kind_label(&k))
                    .selected(shown)
                    .on_click(Studio::click(cx, move |s, _, cx| {
                        let h = &mut s.view.graph.hidden;
                        if let Some(i) = h.iter().position(|x| *x == k2) {
                            h.remove(i);
                        } else {
                            h.push(k2.clone());
                        }
                        cx.notify();
                    })),
            )
        }));
        let n = v.list("nodes").len();
        stack(sp.sm)
            .flex_1()
            .min_h_0()
            .children(v.b("truncated").then(|| {
                Banner::new(Status::Info, format!("Showing the first {n} nodes"))
                    .message("Open a project or a secret to see only what it touches.")
            }))
            .child(legend)
            .child(div().flex_1().min_h(px(160.)).w_full().child(canvas))
            .child(
                Text::caption("Drag to pan, scroll to zoom, arrow keys to move between nodes, Return to open.")
                    .truncate(),
            )
            .into_any_element()
    });
    let _ = window;
    // A canvas fills the window instead of scrolling with a page.
    stack(sp.lg)
        .size_full()
        .px(px(sp.xl))
        .pt(px(sp.md))
        .pb(px(sp.md))
        .child(
            div()
                .flex()
                .flex_shrink_0()
                .items_start()
                .justify_between()
                .gap(px(sp.xl))
                .child(
                    stack(sp.xs)
                        .child(
                            Text::new("Dependency graph")
                                .role(TextRole::Title1)
                                .heading("graph-title", 1),
                        )
                        .child(Text::secondary(
                            "What uses what. Dashed lines are inferred from code.",
                        )),
                )
                .children(focus.is_some().then(|| {
                    Button::new("graph-all", "Show everything")
                        .outline()
                        .on_click(Studio::link(cx, "graph"))
                })),
        )
        .child(body)
        .into_any_element()
}

enum Drag {
    Pan { from: (f32, f32), pan0: (f32, f32) },
    Node { ix: usize, moved: bool },
}

pub struct GraphCanvas {
    studio: WeakEntity<Studio>,
    key: u64,
    layout: Option<Rc<Layout>>,
    computing: bool,
    zoom: f32,
    pan: (f32, f32),
    fitted: bool,
    hover: Option<usize>,
    focused: Option<usize>,
    drag: Option<Drag>,
    bounds: Rc<Cell<Bounds<Pixels>>>,
    focus: FocusHandle,
}

impl GraphCanvas {
    fn new(studio: WeakEntity<Studio>, cx: &mut Context<Self>) -> Self {
        GraphCanvas {
            studio,
            key: 0,
            layout: None,
            computing: false,
            zoom: 1.0,
            pan: (0.0, 0.0),
            fitted: false,
            hover: None,
            focused: None,
            drag: None,
            bounds: Rc::new(Cell::new(Bounds::default())),
            focus: cx.focus_handle(),
        }
    }

    /// New data or new hidden kinds: lay out again off the UI thread.
    fn set_data(&mut self, key: u64, v: Value, hidden: Vec<String>, cx: &mut Context<Self>) {
        if key == self.key {
            return;
        }
        self.key = key;
        self.computing = true;
        cx.spawn(async move |this, cx| {
            let layout = cx
                .background_spawn(async move {
                    let mut l = Layout::from_graph(&v, &hidden);
                    l.settle();
                    l
                })
                .await;
            let _ = this.update(cx, |c, cx| {
                if c.key == key {
                    c.layout = Some(Rc::new(layout));
                    c.computing = false;
                    c.fitted = false;
                    c.hover = None;
                    c.focused = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Zoom and pan that fit the whole graph in `b`.
    fn fit(layout: &Layout, b: Bounds<Pixels>) -> (f32, (f32, f32)) {
        let (x0, y0, x1, y1) = layout.bounds();
        let (w, h) = (
            f32::from(b.size.width).max(1.0),
            f32::from(b.size.height).max(1.0),
        );
        let zoom = ((w - 80.0) / (x1 - x0 + 40.0))
            .min((h - 80.0) / (y1 - y0 + 40.0))
            .clamp(0.1, 3.0);
        (zoom, (-(x0 + x1) / 2.0 * zoom, -(y0 + y1) / 2.0 * zoom))
    }

    fn transform(&self) -> (f32, (f32, f32)) {
        match (&self.layout, self.fitted) {
            (Some(l), false) => Self::fit(l, self.bounds.get()),
            _ => (self.zoom, self.pan),
        }
    }

    /// Fix the current view so interaction starts from what is on screen.
    fn materialize(&mut self) {
        if !self.fitted {
            (self.zoom, self.pan) = self.transform();
            self.fitted = true;
        }
    }

    fn to_world(&self, p: (f32, f32)) -> (f32, f32) {
        let b = self.bounds.get();
        let (zoom, pan) = self.transform();
        let cx = f32::from(b.origin.x) + f32::from(b.size.width) / 2.0;
        let cy = f32::from(b.origin.y) + f32::from(b.size.height) / 2.0;
        ((p.0 - cx - pan.0) / zoom, (p.1 - cy - pan.1) / zoom)
    }

    fn hit(&self, p: (f32, f32)) -> Option<usize> {
        let l = self.layout.as_ref()?;
        let (zoom, _) = self.transform();
        let w = self.to_world(p);
        l.hit(w.0, w.1, 12.0 / zoom.max(0.2))
    }

    fn open(&self, ix: usize, cx: &mut App) {
        let Some(l) = &self.layout else { return };
        let target = graph::open_target(&l.nodes[ix]);
        let _ = self
            .studio
            .update(cx, |s, cx| s.go(Route::parse(&target), cx));
    }

    fn zoom_by(&mut self, f: f32) {
        self.materialize();
        let z = (self.zoom * f).clamp(0.1, 6.0);
        let k = z / self.zoom;
        self.pan = (self.pan.0 * k, self.pan.1 * k);
        self.zoom = z;
    }

    fn on_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let Some(l) = self.layout.clone() else { return };
        let n = l.nodes.len();
        if n == 0 {
            return;
        }
        let key = ev.keystroke.key.as_str();
        match key {
            "right" | "down" => {
                let back = ev.keystroke.modifiers.shift;
                self.focused = Some(match (self.focused, back) {
                    (None, _) => 0,
                    (Some(i), false) => (i + 1) % n,
                    (Some(i), true) => (i + n - 1) % n,
                });
            }
            "left" | "up" => {
                self.focused = Some(self.focused.map(|i| (i + n - 1) % n).unwrap_or(n - 1))
            }
            "enter" => {
                if let Some(i) = self.focused {
                    self.open(i, cx);
                }
            }
            "=" | "+" => self.zoom_by(1.25),
            "-" => self.zoom_by(0.8),
            "0" => self.fitted = false,
            "escape" => {
                if self.focused.take().is_none() {
                    cx.propagate();
                }
            }
            _ => {
                cx.propagate();
                return;
            }
        }
        // Keep the focused node on screen.
        if let (Some(i), true) = (self.focused, key != "0") {
            self.materialize();
            let p = l.pos[i];
            let b = self.bounds.get();
            let (hw, hh) = (
                f32::from(b.size.width) / 2.0 - 40.0,
                f32::from(b.size.height) / 2.0 - 40.0,
            );
            let (sx, sy) = (p.0 * self.zoom + self.pan.0, p.1 * self.zoom + self.pan.1);
            if sx.abs() > hw || sy.abs() > hh {
                self.pan = (-p.0 * self.zoom, -p.1 * self.zoom);
            }
        }
        let _ = window;
        cx.notify();
    }
}

impl Focusable for GraphCanvas {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

/// A node's fill: one token per kind.
fn node_color(kind: &str, c: &prism_ui::tokens::SemanticColors) -> Hsla {
    match kind {
        "project" => c.accent.hsla(),
        "secret" => c.success.base.hsla(),
        "service" => c.warning.base.hsla(),
        "name" => c.text_secondary.hsla(),
        // A hue of its own: `text` would match a name's grey, and blue is a project's.
        "provider" => prism_ui::tokens::TonalPalette::new(300., 0.12)
            .tone(58.)
            .hsla(),
        _ => c.text_tertiary.hsla(),
    }
}

impl Render for GraphCanvas {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(layout) = self.layout.clone() else {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    ui::row(8.)
                        .child(Spinner::new())
                        .child(Text::secondary("Laying out the graph…")),
                )
                .into_any_element();
        };
        let colors = *cx.prism().colors();
        let (zoom, pan) = self.transform();
        let fitted = self.fitted;
        let hover = self.hover.or(self.focused);
        let focused = self.focused;
        let neighbours: Option<HashSet<usize>> = hover.map(|h| {
            std::iter::once(h)
                .chain(layout.adj[h].iter().copied())
                .collect()
        });
        let bounds_cell = self.bounds.clone();
        let font = window.text_style().font();
        let focus_visible = self.focus.is_focused(window);
        let label = if self.computing {
            "Updating…".to_string()
        } else {
            format!(
                "{}, {}",
                ui::plural(layout.nodes.len(), "node"),
                ui::plural(layout.edges.len(), "link")
            )
        };
        let radius = cx.prism().tokens().geometry.radius_md;
        let scene = Scene {
            radius,
            layout,
            colors,
            neighbours,
            hover,
            focused,
            font,
        };
        let painter = canvas(
            move |b, _, _| {
                bounds_cell.set(b);
                b
            },
            move |b, _, window, cx| {
                let (zoom, pan) = if fitted {
                    (zoom, pan)
                } else {
                    GraphCanvas::fit(&scene.layout, b)
                };
                scene.paint(b, zoom, pan, focus_visible, window, cx);
            },
        )
        .size_full();
        div()
            .id("graph-canvas")
            .track_focus(&self.focus)
            .key_context("Graph")
            .size_full()
            .relative()
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_down))
            .on_mouse_move(cx.listener(Self::on_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_up))
            .on_scroll(cx.listener(Self::on_wheel))
            .child(painter)
            .child(
                div()
                    .absolute()
                    .bottom(px(8.))
                    .left(px(12.))
                    .child(Text::caption(label)),
            )
            .child(Self::controls(cx))
            .into_any_element()
    }
}

impl GraphCanvas {
    fn on_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
        self.materialize();
        let p = (f32::from(ev.position.x), f32::from(ev.position.y));
        self.drag = Some(match self.hit(p) {
            Some(ix) => Drag::Node { ix, moved: false },
            None => Drag::Pan {
                from: p,
                pan0: self.pan,
            },
        });
        cx.notify();
    }

    fn on_move(&mut self, ev: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        let p = (f32::from(ev.position.x), f32::from(ev.position.y));
        match &mut self.drag {
            Some(Drag::Pan { from, pan0 }) if ev.dragging() => {
                self.pan = (pan0.0 + p.0 - from.0, pan0.1 + p.1 - from.1);
                cx.notify();
            }
            Some(Drag::Node { ix, moved }) if ev.dragging() => {
                *moved = true;
                let ix = *ix;
                let w = self.to_world(p);
                if let Some(l) = self.layout.as_mut() {
                    Rc::make_mut(l).pos[ix] = w;
                }
                cx.notify();
            }
            _ => {
                let h = self.hit(p);
                if h != self.hover {
                    self.hover = h;
                    cx.notify();
                }
            }
        }
    }

    fn on_up(&mut self, _: &MouseUpEvent, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(Drag::Node { ix, moved: false }) = self.drag.take() {
            self.focused = Some(ix);
            self.open(ix, cx);
        }
        cx.notify();
    }

    fn on_wheel(&mut self, ev: &ScrollEvent, _: &mut Window, cx: &mut Context<Self>) {
        let d = f32::from(ev.delta.pixel_delta(px(16.)).y);
        if d != 0.0 {
            self.zoom_by((1.0 + d / 400.0).clamp(0.5, 1.5));
            cx.notify();
        }
    }

    /// Zoom in, zoom out and fit, top right.
    fn controls(cx: &mut Context<Self>) -> impl IntoElement {
        let zoom = |id: &'static str,
                    icon: IconName,
                    label: &'static str,
                    f: f32,
                    cx: &mut Context<Self>| {
            IconButton::new(id, icon, label)
                .small()
                .on_click(cx.listener(move |c, _, _, cx| {
                    c.zoom_by(f);
                    cx.notify();
                }))
        };
        div()
            .absolute()
            .top(px(8.))
            .right(px(8.))
            .flex()
            .gap(px(4.))
            .child(zoom("g-in", IconName::ZoomIn, "Zoom in", 1.25, cx))
            .child(zoom("g-out", IconName::ZoomOut, "Zoom out", 0.8, cx))
            .child(
                IconButton::new("g-fit", IconName::Maximize, "Fit")
                    .small()
                    .on_click(cx.listener(|c, _, _, cx| {
                        c.fitted = false;
                        cx.notify();
                    })),
            )
    }
}

/// What one frame of the graph paints, captured from the canvas state.
struct Scene {
    layout: Rc<Layout>,
    /// The corner of the canvas.
    radius: f32,
    colors: prism_ui::tokens::SemanticColors,
    /// The hovered or focused node and its neighbours; everything else is dimmed.
    neighbours: Option<HashSet<usize>>,
    hover: Option<usize>,
    focused: Option<usize>,
    font: prism_ui::gpui::Font,
}

/// Screen position of a world point.
#[derive(Clone, Copy)]
struct View {
    cx: f32,
    cy: f32,
    zoom: f32,
}

impl View {
    fn at(&self, p: (f32, f32)) -> prism_ui::gpui::Point<Pixels> {
        point(px(self.cx + p.0 * self.zoom), px(self.cy + p.1 * self.zoom))
    }
}

impl Scene {
    fn paint(
        &self,
        b: Bounds<Pixels>,
        zoom: f32,
        pan: (f32, f32),
        focus_visible: bool,
        window: &mut Window,
        cx: &mut App,
    ) {
        let v = View {
            cx: f32::from(b.origin.x) + f32::from(b.size.width) / 2.0 + pan.0,
            cy: f32::from(b.origin.y) + f32::from(b.size.height) / 2.0 + pan.1,
            zoom,
        };
        let c = &self.colors;
        window.paint_quad(quad(
            b,
            px(self.radius),
            c.surface_sunken.hsla(),
            px(if focus_visible { 2. } else { 1. }),
            if focus_visible {
                c.focus_ring.hsla()
            } else {
                c.border.hsla()
            },
            BorderStyle::Solid,
        ));
        window.with_content_mask(Some(prism_ui::gpui::ContentMask { bounds: b }), |window| {
            self.edges(v, window);
            self.nodes(v, window);
            self.labels(v, b, window, cx);
        });
    }

    fn dimmed(&self, i: usize) -> bool {
        self.neighbours.as_ref().is_some_and(|n| !n.contains(&i))
    }

    /// Four batches: solid/dashed × normal/dimmed.
    fn edges(&self, v: View, window: &mut Window) {
        let l = &self.layout;
        let edge = self.colors.border_strong.hsla();
        for (inferred, dim) in [(false, true), (true, true), (false, false), (true, false)] {
            let mut pb = PathBuilder::stroke(px(1.2));
            if inferred {
                pb = pb.dash_array(&[px(4.), px(3.)]);
            }
            let mut any = false;
            for e in l.edges.iter().filter(|e| e.inferred == inferred) {
                if (self.dimmed(e.a) || self.dimmed(e.b)) != dim {
                    continue;
                }
                pb.move_to(v.at(l.pos[e.a]));
                pb.line_to(v.at(l.pos[e.b]));
                any = true;
            }
            if any && let Ok(path) = pb.build() {
                window.paint_path(path, edge.opacity(if dim { 0.15 } else { 0.7 }));
            }
        }
    }

    fn nodes(&self, v: View, window: &mut Window) {
        let c = &self.colors;
        for (i, n) in self.layout.nodes.iter().enumerate() {
            let r = if n.kind == "project" { 9. } else { 6. } * v.zoom.clamp(0.6, 1.6);
            let p = v.at(self.layout.pos[i]);
            let fill = node_color(&n.kind, c);
            let ring = Some(i) == self.focused || Some(i) == self.hover;
            window.paint_quad(quad(
                Bounds::new(
                    point(p.x - px(r), p.y - px(r)),
                    size(px(2. * r), px(2. * r)),
                ),
                px(r),
                if self.dimmed(i) {
                    fill.opacity(0.25)
                } else {
                    fill
                },
                px(if ring { 2.5 } else { 1. }),
                if ring {
                    c.focus_ring.hsla()
                } else {
                    c.surface.hsla()
                },
                BorderStyle::Solid,
            ));
        }
    }

    /// Whether node `i` gets a label at this zoom: projects, references, services, names and
    /// providers by zoom, plus
    /// the hovered or focused node's neighbourhood (and only it, while there is one).
    fn labelled(&self, i: usize, zoom: f32) -> bool {
        let n = &self.layout.nodes[i];
        if n.label.is_empty() {
            return false;
        }
        match &self.neighbours {
            Some(near) => near.contains(&i),
            // Names and providers once there is room; overlapping labels give way.
            None => match n.kind.as_str() {
                "project" => true,
                "secret" | "service" => zoom > 0.25,
                "name" | "provider" => zoom > 0.5,
                _ => false,
            },
        }
    }

    /// Greedy: a label that would overlap one already drawn is skipped, except the hovered
    /// or focused node's own, which are placed first.
    fn labels(&self, v: View, b: Bounds<Pixels>, window: &mut Window, cx: &mut App) {
        let l = &self.layout;
        let mut order: Vec<usize> = (0..l.nodes.len()).collect();
        order.sort_by_key(|i| {
            (
                Some(*i) != self.hover,
                Some(*i) != self.focused,
                l.nodes[*i].kind != "project",
            )
        });
        // Every dot is taken first, so a label never covers another node.
        let mut taken: Vec<(f32, f32, f32, f32)> = (0..l.nodes.len())
            .map(|i| {
                let r = if l.nodes[i].kind == "project" { 9. } else { 6. } * v.zoom.clamp(0.6, 1.6);
                let p = v.at(l.pos[i]);
                let (x, y) = (f32::from(p.x), f32::from(p.y));
                (x - r, y - r, x + r, y + r)
            })
            .collect();
        for i in order.into_iter().filter(|i| self.labelled(*i, v.zoom)) {
            let text: SharedString = l.nodes[i].label.clone().into();
            let color = if Some(i) == self.hover {
                self.colors.text.hsla()
            } else {
                self.colors.text_secondary.hsla()
            };
            let run = TextRun {
                len: text.len(),
                font: self.font.clone(),
                color,
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            let line = window.text_system().shape_line(text, px(11.), &[run], None);
            let p = v.at(l.pos[i]);
            let width = f32::from(line.width);
            // On the left of its node where the right edge would cut it.
            let x = if f32::from(p.x) + 16. + width > f32::from(b.right()) {
                f32::from(p.x) - 12. - width
            } else {
                f32::from(p.x) + 12.
            };
            let y = f32::from(p.y) - 7.;
            let rect = (x, y, x + width, y + 14.);
            let must = Some(i) == self.hover || Some(i) == self.focused;
            let overlaps = |t: &(f32, f32, f32, f32)| {
                rect.0 < t.2 && t.0 < rect.2 && rect.1 < t.3 && t.1 < rect.3
            };
            if !must && taken.iter().any(overlaps) {
                continue;
            }
            taken.push(rect);
            let _ = line.paint(
                point(px(x), px(y)),
                px(14.),
                TextAlign::Left,
                None,
                window,
                cx,
            );
        }
    }
}
