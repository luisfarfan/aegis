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
        "project" => "projects",
        "name" => "variable names",
        "secret" => "stored references",
        "service" => "services",
        "value" => "value groups",
        "file" => "files",
        "provider" => "providers",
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
    let mut actions = ui::row(sp.sm);
    if focus.is_some() {
        actions = actions.child(
            Button::new("graph-all", "Show everything")
                .ghost()
                .icon(IconName::Maximize2)
                .on_click(Studio::link(cx, "graph")),
        );
    }
    let body = s.with(Req::Graph { focus: focus.clone() }, cx, |s, v, cx| {
        if v.list("nodes").is_empty() {
            return ui::empty(IconName::Waypoints, "Nothing to draw yet", "Scan a directory first.");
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
        let legend = ui::row(sp.xs).children(Layout::kinds(v).into_iter().map(|k| {
            let shown = !hidden.contains(&k);
            let k2 = k.clone();
            Chip::new(SharedString::from(format!("kind-{k}")), kind_label(&k)).selected(shown).on_click(Studio::click(cx, move |s, _, cx| {
                let h = &mut s.view.graph.hidden;
                if let Some(i) = h.iter().position(|x| *x == k2) {
                    h.remove(i);
                } else {
                    h.push(k2.clone());
                }
                cx.notify();
            }))
        }));
        let n = v.list("nodes").len();
        stack(sp.sm)
            .child(legend)
            .child(div().h(px(sp.xxxl * 12.)).w_full().child(canvas))
            .child(Text::caption("Drag to pan · scroll or pinch to zoom · arrow keys move between nodes · Return opens · + − zoom · 0 fits."))
            .children(v.b("truncated").then(|| Banner::new(Status::Info, format!("Showing the first {n} nodes.")).message("Pick a project or reference to focus on.")))
            .into_any_element()
    });
    let _ = window;
    ui::page(
        "Dependency graph",
        Some("How projects, variable names, stored references and services connect. Dashed lines are inferred from code; solid lines are confirmed by files or manifests.".into()),
        vec![actions.into_any_element(), body],
        cx,
    )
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
        "provider" => c.danger.base.hsla(),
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
        let colors = cx.prism().colors().clone();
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
                "Graph with {} nodes and {} links",
                layout.nodes.len(),
                layout.edges.len()
            )
        };
        let l2 = layout.clone();
        let painter = canvas(
            move |b, _, _| {
                bounds_cell.set(b);
                b
            },
            move |b, _, window, cx| {
                let (zoom, pan) = if fitted {
                    (zoom, pan)
                } else {
                    GraphCanvas::fit(&l2, b)
                };
                let cxp = f32::from(b.origin.x) + f32::from(b.size.width) / 2.0 + pan.0;
                let cyp = f32::from(b.origin.y) + f32::from(b.size.height) / 2.0 + pan.1;
                let at = |p: (f32, f32)| point(px(cxp + p.0 * zoom), px(cyp + p.1 * zoom));
                window.paint_quad(quad(
                    b,
                    px(12.),
                    colors.surface_sunken.hsla(),
                    px(if focus_visible { 2. } else { 1. }),
                    if focus_visible {
                        colors.focus_ring.hsla()
                    } else {
                        colors.border.hsla()
                    },
                    BorderStyle::Solid,
                ));
                window.with_content_mask(
                    Some(prism_ui::gpui::ContentMask { bounds: b }),
                    |window| {
                        // Edges: four batches (solid/dashed × normal/dimmed).
                        let edge = colors.border_strong.hsla();
                        for (inferred, dim) in
                            [(false, true), (true, true), (false, false), (true, false)]
                        {
                            let mut pb = PathBuilder::stroke(px(1.2));
                            if inferred {
                                pb = pb.dash_array(&[px(4.), px(3.)]);
                            }
                            let mut any = false;
                            for e in l2.edges.iter().filter(|e| e.inferred == inferred) {
                                let is_dim = neighbours
                                    .as_ref()
                                    .is_some_and(|n| !(n.contains(&e.a) && n.contains(&e.b)));
                                if is_dim != dim {
                                    continue;
                                }
                                pb.move_to(at(l2.pos[e.a]));
                                pb.line_to(at(l2.pos[e.b]));
                                any = true;
                            }
                            if any && let Ok(path) = pb.build() {
                                window.paint_path(
                                    path,
                                    if dim {
                                        edge.opacity(0.15)
                                    } else {
                                        edge.opacity(0.7)
                                    },
                                );
                            }
                        }
                        // Nodes.
                        for (i, n) in l2.nodes.iter().enumerate() {
                            let r =
                                if n.kind == "project" { 9. } else { 6. } * zoom.clamp(0.6, 1.6);
                            let dim = neighbours.as_ref().is_some_and(|s| !s.contains(&i));
                            let p = at(l2.pos[i]);
                            let fill = node_color(&n.kind, &colors);
                            let ring = Some(i) == focused || Some(i) == hover;
                            window.paint_quad(quad(
                                Bounds::new(
                                    point(p.x - px(r), p.y - px(r)),
                                    size(px(2. * r), px(2. * r)),
                                ),
                                px(r),
                                if dim { fill.opacity(0.25) } else { fill },
                                px(if ring { 2.5 } else { 1. }),
                                if ring {
                                    colors.focus_ring.hsla()
                                } else {
                                    colors.surface.hsla()
                                },
                                BorderStyle::Solid,
                            ));
                        }
                        // Labels: projects, references and services, plus the hovered or
                        // focused node's neighbourhood. Greedy: a label that would overlap one
                        // already drawn is skipped, except the hovered/focused node's own.
                        let mut order: Vec<usize> = (0..l2.nodes.len()).collect();
                        order.sort_by_key(|i| {
                            (
                                Some(*i) != hover,
                                Some(*i) != focused,
                                l2.nodes[*i].kind != "project",
                            )
                        });
                        let mut taken: Vec<(f32, f32, f32, f32)> = vec![];
                        for i in order {
                            let n = &l2.nodes[i];
                            let near = neighbours.as_ref().is_some_and(|s| s.contains(&i));
                            let always =
                                matches!(n.kind.as_str(), "project" | "secret" | "service")
                                    && (zoom > 0.25 || n.kind == "project");
                            if !(always || near)
                                || n.label.is_empty()
                                || (neighbours.is_some() && !near)
                            {
                                continue;
                            }
                            let text: SharedString = n.label.clone().into();
                            let color = if Some(i) == hover {
                                colors.text.hsla()
                            } else {
                                colors.text_secondary.hsla()
                            };
                            let run = TextRun {
                                len: text.len(),
                                font: font.clone(),
                                color,
                                background_color: None,
                                underline: None,
                                strikethrough: None,
                            };
                            let line = window.text_system().shape_line(text, px(11.), &[run], None);
                            let p = at(l2.pos[i]);
                            let (x, y) = (f32::from(p.x) + 12., f32::from(p.y) - 7.);
                            let rect = (x, y, x + f32::from(line.width), y + 14.);
                            let must = Some(i) == hover || Some(i) == focused;
                            if !must
                                && taken.iter().any(|t| {
                                    rect.0 < t.2 && t.0 < rect.2 && rect.1 < t.3 && t.1 < rect.3
                                })
                            {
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
                    },
                );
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
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|c, ev: &MouseDownEvent, window, cx| {
                    window.focus(&c.focus, cx);
                    c.materialize();
                    let p = (f32::from(ev.position.x), f32::from(ev.position.y));
                    c.drag = Some(match c.hit(p) {
                        Some(ix) => Drag::Node { ix, moved: false },
                        None => Drag::Pan {
                            from: p,
                            pan0: c.pan,
                        },
                    });
                    cx.notify();
                }),
            )
            .on_mouse_move(cx.listener(|c, ev: &MouseMoveEvent, _, cx| {
                let p = (f32::from(ev.position.x), f32::from(ev.position.y));
                match &mut c.drag {
                    Some(Drag::Pan { from, pan0 }) if ev.dragging() => {
                        c.pan = (pan0.0 + p.0 - from.0, pan0.1 + p.1 - from.1);
                        cx.notify();
                    }
                    Some(Drag::Node { ix, moved }) if ev.dragging() => {
                        *moved = true;
                        let ix = *ix;
                        let w = c.to_world(p);
                        if let Some(l) = c.layout.as_mut() {
                            Rc::make_mut(l).pos[ix] = w;
                        }
                        cx.notify();
                    }
                    _ => {
                        let h = c.hit(p);
                        if h != c.hover {
                            c.hover = h;
                            cx.notify();
                        }
                    }
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|c, _: &MouseUpEvent, _, cx| {
                    if let Some(Drag::Node { ix, moved: false }) = c.drag.take() {
                        c.focused = Some(ix);
                        c.open(ix, cx);
                    }
                    cx.notify();
                }),
            )
            .on_scroll(cx.listener(|c, ev: &ScrollEvent, _, cx| {
                let d = f32::from(ev.delta.pixel_delta(px(16.)).y);
                if d != 0.0 {
                    c.zoom_by((1.0 + d / 400.0).clamp(0.5, 1.5));
                    cx.notify();
                }
            }))
            .child(painter)
            .child(
                div()
                    .absolute()
                    .bottom(px(8.))
                    .left(px(12.))
                    .child(Text::caption(label)),
            )
            .child(
                div()
                    .absolute()
                    .top(px(8.))
                    .right(px(8.))
                    .flex()
                    .gap(px(4.))
                    .child(
                        IconButton::new("g-in", IconName::ZoomIn, "Zoom in").on_click(cx.listener(
                            |c, _, _, cx| {
                                c.zoom_by(1.25);
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        IconButton::new("g-out", IconName::ZoomOut, "Zoom out").on_click(
                            cx.listener(|c, _, _, cx| {
                                c.zoom_by(0.8);
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        IconButton::new("g-fit", IconName::Maximize, "Fit").on_click(cx.listener(
                            |c, _, _, cx| {
                                c.fitted = false;
                                cx.notify();
                            },
                        )),
                    ),
            )
            .into_any_element()
    }
}
