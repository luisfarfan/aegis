//! Layout helpers and the one table Studio uses everywhere. Every size and color comes from
//! PRISM tokens (`cx.prism()`); nothing here is a new component, only composition.

use prism_ui::gpui::{
    AnyElement, App, Context, Div, IntoElement, ParentElement, SharedString, Styled, Window, div,
    px,
};
use prism_ui::kit::{Column, ColumnSort, TableDelegate, TableState};
use prism_ui::prelude::*;
use std::rc::Rc;

/// Spacing tokens of the current density.
pub fn sp(cx: &App) -> prism_ui::tokens::Spacing {
    cx.prism().tokens().spacing
}

/// A vertical stack with a token gap.
pub fn stack(gap: f32) -> Div {
    div().flex().flex_col().gap(px(gap))
}

/// A wrapping row with a token gap.
pub fn row(gap: f32) -> Div {
    div().flex().flex_wrap().items_center().gap(px(gap))
}

/// A page: large title, lede, then sections.
pub fn page(
    title: impl Into<SharedString>,
    lede: Option<SharedString>,
    children: Vec<AnyElement>,
    cx: &App,
) -> AnyElement {
    let s = sp(cx);
    div()
        .w_full()
        .px(px(s.xxl))
        .pt(px(s.md))
        .pb(px(s.xxxl))
        .flex()
        .flex_col()
        .gap(px(s.xl))
        .child(
            stack(s.xs)
                .child(Text::large_title(title.into()))
                .children(lede.map(Text::secondary)),
        )
        .children(children)
        .into_any_element()
}

/// A section heading with optional trailing actions.
pub fn section(
    title: impl Into<SharedString>,
    actions: Option<AnyElement>,
    cx: &App,
) -> AnyElement {
    let s = sp(cx);
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(s.md))
        .pt(px(s.sm))
        .child(Text::new(title.into()).role(TextRole::Title3))
        .children(actions)
        .into_any_element()
}

/// A key/value line.
pub fn kv(key: impl Into<SharedString>, value: impl IntoElement, cx: &App) -> AnyElement {
    let s = sp(cx);
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(s.lg))
        .py(px(s.xs))
        .child(Text::secondary(key.into()))
        .child(value)
        .into_any_element()
}

/// The glyph shown wherever a value would be: values stay sealed.
pub fn sealed() -> impl IntoElement {
    Text::mono("•••••••• sealed").tone(Tone::Tertiary)
}

/// Loading, error and empty states of a block of data.
pub fn loading(cx: &App) -> AnyElement {
    let s = sp(cx);
    stack(s.sm)
        .child(Skeleton::line(320.))
        .child(Skeleton::line(260.))
        .child(Skeleton::line(300.))
        .into_any_element()
}

pub fn failed(msg: &str) -> AnyElement {
    Banner::new(Status::Danger, "Could not load this")
        .message(msg.to_string())
        .into_any_element()
}

pub fn empty(icon: IconName, title: &str, msg: &str) -> AnyElement {
    EmptyState::new(icon, title.to_string())
        .message(msg.to_string())
        .into_any_element()
}

/// Status tone for the words the core uses.
pub fn tone(word: &str) -> Status {
    match word {
        "ok" | "active" | "bound" | "in_sync" | "valid" | "confirmed" | "approved" | "intact"
        | "success" | "allow" | "connected" | "healthy" => Status::Success,
        "high" | "critical" | "error" | "missing" | "broken" | "conflict" | "deny" | "denied"
        | "failed" | "failure" | "revoked" | "production" => Status::Danger,
        "medium" | "warn" | "warning" | "drift" | "unresolved" | "pending" | "expired"
        | "inferred" | "staging" | "incomplete" => Status::Warning,
        "low" | "info" | "development" | "defined_locally" | "optional" => Status::Info,
        _ => Status::Neutral,
    }
}

pub fn badge(word: impl Into<SharedString>) -> Badge {
    let w: SharedString = word.into();
    Badge::new(w.clone()).status(tone(&w))
}

// ---------------------------------------------------------------- table

/// One cell of a [`Rows`] table.
#[derive(Clone)]
pub enum Cell {
    Text(SharedString),
    Strong(SharedString),
    Mono(SharedString),
    Dim(SharedString),
    Badge(SharedString),
    Sealed,
}

impl Cell {
    fn text(&self) -> &str {
        match self {
            Cell::Text(s) | Cell::Strong(s) | Cell::Mono(s) | Cell::Dim(s) | Cell::Badge(s) => s,
            Cell::Sealed => "",
        }
    }
}

pub fn t(s: impl Into<SharedString>) -> Cell {
    Cell::Text(s.into())
}
pub fn strong(s: impl Into<SharedString>) -> Cell {
    Cell::Strong(s.into())
}
pub fn mono(s: impl Into<SharedString>) -> Cell {
    Cell::Mono(s.into())
}
pub fn dim(s: impl Into<SharedString>) -> Cell {
    Cell::Dim(s.into())
}
pub fn bdg(s: impl Into<SharedString>) -> Cell {
    Cell::Badge(s.into())
}

/// A virtualized, sortable table of text cells (Kit `DataTable`, styled by PRISM).
pub struct Rows {
    columns: Vec<Column>,
    rows: Vec<Vec<Cell>>,
    order: Vec<usize>,
    /// What the row at a given *original* index opens, if anything.
    pub targets: Rc<Vec<Option<String>>>,
}

impl Rows {
    pub fn new(columns: &[(&str, f32)], rows: Vec<(Vec<Cell>, Option<String>)>) -> Self {
        let columns = columns
            .iter()
            .map(|(name, w)| {
                Column::new(name.to_lowercase(), name.to_string())
                    .width(px(*w))
                    .sortable()
            })
            .collect();
        let (rows, targets): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        let order = (0..rows.len()).collect();
        Self {
            columns,
            rows,
            order,
            targets: Rc::new(targets),
        }
    }

    /// The original index of the row shown at `ix`.
    pub fn original(&self, ix: usize) -> Option<usize> {
        self.order.get(ix).copied()
    }

    pub fn target(&self, ix: usize) -> Option<String> {
        self.original(ix)
            .and_then(|o| self.targets.get(o).cloned().flatten())
    }
}

impl TableDelegate for Rows {
    fn columns_count(&self, _: &App) -> usize {
        self.columns.len()
    }
    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }
    fn column(&self, col_ix: usize, _: &App) -> Column {
        self.columns[col_ix].clone()
    }
    fn perform_sort(
        &mut self,
        col_ix: usize,
        sort: ColumnSort,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) {
        self.order = (0..self.rows.len()).collect();
        if matches!(sort, ColumnSort::Default) {
            return;
        }
        let rows = &self.rows;
        let key = |i: &usize| {
            rows[*i]
                .get(col_ix)
                .map(|c| c.text().to_lowercase())
                .unwrap_or_default()
        };
        self.order.sort_by(|a, b| {
            let (ka, kb) = (key(a), key(b));
            match (ka.parse::<f64>(), kb.parse::<f64>()) {
                (Ok(x), Ok(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
                _ => ka.cmp(&kb),
            }
        });
        if matches!(sort, ColumnSort::Descending) {
            self.order.reverse();
        }
    }
    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let Some(cell) = self.original(row_ix).and_then(|o| self.rows[o].get(col_ix)) else {
            return div().into_any_element();
        };
        match cell.clone() {
            Cell::Text(s) => Text::new(s).truncate().into_any_element(),
            Cell::Strong(s) => Text::new(s)
                .weight(prism_ui::tokens::Weight::MEDIUM)
                .truncate()
                .into_any_element(),
            Cell::Mono(s) => Text::mono(s).truncate().into_any_element(),
            Cell::Dim(s) => Text::secondary(s).truncate().into_any_element(),
            Cell::Badge(s) if s.is_empty() => div().into_any_element(),
            Cell::Badge(s) => badge(s).into_any_element(),
            Cell::Sealed => sealed().into_any_element(),
        }
    }
    fn cell_label(&self, row_ix: usize, col_ix: usize, _: &App) -> Option<SharedString> {
        let o = self.original(row_ix)?;
        Some(match &self.rows[o][col_ix] {
            Cell::Sealed => "value sealed".into(),
            c => c.text().to_string().into(),
        })
    }
}

/// A stored RFC 3339 time, shortened for a table ("2026-12-09 14:03 UTC").
pub fn when(ts: &str) -> String {
    if ts.len() < 16 {
        return ts.to_string();
    }
    format!("{} UTC", ts[..16].replace('T', " "))
}

/// A [`Rows`] table sized to its rows (up to `max_rows`, then it scrolls virtually).
pub fn data_table(
    t: &prism_ui::gpui::Entity<TableState<Rows>>,
    max_rows: usize,
    cx: &App,
) -> AnyElement {
    let n = t.read(cx).delegate().rows.len().clamp(1, max_rows);
    let row = cx.prism().tokens().geometry.control_md + 8.0;
    // Each table gets its own id: the Kit table's inner id is fixed, and two tables under one
    // parent would otherwise produce duplicate accessibility nodes.
    div()
        .id(SharedString::from(format!("table-{}", t.entity_id())))
        .h(px((n + 1) as f32 * row + 2.0))
        .child(prism_ui::kit::DataTable::new(t).stripe(true))
        .into_any_element()
}
