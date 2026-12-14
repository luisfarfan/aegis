//! Layout helpers and the one virtualized table Studio uses everywhere. Every size and color
//! comes from PRISM tokens (`cx.prism()`); nothing here is a new component, only composition.

use crate::app::Studio;
use gpui_kit::component::Size;
use gpui_kit::component::tooltip::Tooltip;
use prism_ui::gpui::{
    AnyElement, App, Context, Div, ElementId, InteractiveElement as _, IntoElement, ParentElement,
    SharedString, StatefulInteractiveElement as _, Styled, Window, canvas, div, px,
};
use prism_ui::kit::{Column, ColumnSort, PopupMenuItem, TableDelegate, TableState};
use prism_ui::prelude::*;
use prism_ui::tokens::Weight;
use std::rc::Rc;

/// Spacing tokens of the current density.
pub fn sp(cx: &App) -> prism_ui::tokens::Spacing {
    cx.prism().tokens().spacing
}

/// A vertical stack with a token gap.
pub fn stack(gap: f32) -> Div {
    div().flex().flex_col().min_w_0().gap(px(gap))
}

/// A wrapping row with a token gap. Its children keep their natural width.
pub fn row(gap: f32) -> Div {
    div().flex().flex_wrap().items_center().gap(px(gap))
}

/// The page of a route: it owns the window's scroll position.
pub fn page(s: &Studio, title: impl Into<SharedString>) -> Page {
    Page::new("page", title).track_scroll(&s.scroll)
}

/// The glyph shown wherever a value would be: values stay sealed.
pub fn sealed() -> impl IntoElement {
    Text::mono("••••••••").tone(Tone::Tertiary)
}

/// Text that names something, a little heavier than the facts around it.
pub fn strong_text(s: impl Into<SharedString>) -> Text {
    Text::new(s).weight(Weight::MEDIUM).truncate()
}

/// Loading, error and empty states of a block of data.
pub fn loading(cx: &App) -> AnyElement {
    let s = sp(cx);
    stack(s.md)
        .py(px(s.sm))
        .children([320., 260., 300.].map(Skeleton::line))
        .into_any_element()
}

/// Why a block has no data, and a way to ask again.
pub fn failed(msg: &str, cx: &Context<Studio>) -> AnyElement {
    Banner::new(Status::Danger, "Could not load this")
        .message(sentence(msg))
        .action(
            Button::new("retry", "Try again")
                .outline()
                .small()
                .on_click(Studio::click(cx, |s, _, cx| s.invalidate(cx))),
        )
        .into_any_element()
}

pub fn empty(icon: IconName, title: &str, msg: &str) -> EmptyState {
    EmptyState::new(icon, title.to_string()).message(msg.to_string())
}

/// A quiet line where a list would be.
pub fn none(msg: &'static str) -> AnyElement {
    Text::secondary(msg).into_any_element()
}

/// The first letter in upper case: messages from the core start in lower case.
pub fn sentence(msg: &str) -> String {
    // A path, a reference or a command keeps its own spelling.
    let first = msg.split_whitespace().next().unwrap_or_default();
    if first.contains(['/', '_', '=']) {
        return msg.to_string();
    }
    let mut c = msg.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// `12345` → `12,345`.
pub fn number(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    if n < 0 { format!("-{out}") } else { out }
}

/// `1 project`, `3 projects`.
pub fn plural(n: usize, one: &str) -> String {
    format!(
        "{} {one}{}",
        number(n as i64),
        if n == 1 { "" } else { "s" }
    )
}

/// Status tone for the words the core uses.
pub fn tone(word: &str) -> Status {
    match word {
        "ok" | "active" | "bound" | "in_sync" | "valid" | "confirmed" | "approved" | "intact"
        | "success" | "allow" | "connected" | "healthy" => Status::Success,
        "high" | "critical" | "error" | "missing" | "broken" | "conflict" | "deny" | "denied"
        | "failed" | "failure" | "fail" => Status::Danger,
        "medium" | "warn" | "warning" | "drift" | "unresolved" | "pending" | "inferred"
        | "incomplete" => Status::Warning,
        "low" | "info" | "defined_locally" => Status::Info,
        _ => Status::Neutral,
    }
}

/// A word of the core as a person reads it: `defined_locally` → `Defined locally`.
pub fn label(word: &str) -> String {
    match word {
        "ok" => "Healthy".into(),
        "api_key" => "API key".into(),
        "ci" => "CI job".into(),
        "sops" => "SOPS".into(),
        "service_account_json" => "Service account JSON".into(),
        "deny" => "Denied".into(),
        "allow" => "Allowed".into(),
        "fail" => "Failed".into(),
        "warn" => "Attention".into(),
        w => sentence(&w.replace('_', " ")),
    }
}

/// An operation of the core: `secret.describe` → `Describe secret`.
pub fn operation(op: &str) -> String {
    match op.split_once('.') {
        Some((what, verb)) => format!("{} {}", label(verb), what.replace('_', " ")),
        None => label(op),
    }
}

/// A state. What is normal is plain text, so that what is not stands out.
pub fn state(word: &str, label: impl Into<SharedString>) -> AnyElement {
    match tone(word) {
        Status::Success | Status::Neutral => Text::secondary(label).truncate().into_any_element(),
        status => Badge::new(label).status(status).into_any_element(),
    }
}

/// A name over a quieter fact about it: the first cell of a [`Table`].
pub fn two_lines(title: impl Into<SharedString>, sub: impl Into<SharedString>) -> AnyElement {
    stack(1.)
        .child(strong_text(title))
        .child(
            Text::new(sub)
                .role(TextRole::Subheadline)
                .tone(Tone::Secondary)
                .truncate(),
        )
        .into_any_element()
}

/// `el` with a fact that rarely matters in its tooltip: an id, a hash.
pub fn tip(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    el: impl IntoElement,
) -> AnyElement {
    let text = text.into();
    div()
        .id(id)
        .min_w_0()
        .tooltip(move |window, cx| Tooltip::new(text.clone()).build(window, cx))
        .child(el)
        .into_any_element()
}

/// `path:line`, or only the path.
pub fn at_line(path: &str, line: &serde_json::Value) -> String {
    match line.as_u64() {
        Some(n) if n > 0 => format!("{path}:{n}"),
        _ => path.to_string(),
    }
}

/// The end of a long path, which is the part that tells files apart:
/// `…/release/publish-artifacts.sh:41`.
pub fn tail(path: &str) -> String {
    const MAX: usize = 34;
    if path.chars().count() <= MAX {
        return path.to_string();
    }
    let mut kept = String::new();
    for part in path.rsplit('/') {
        if !kept.is_empty() && kept.chars().count() + part.chars().count() + 3 > MAX {
            break;
        }
        kept = if kept.is_empty() {
            part.to_string()
        } else {
            format!("{part}/{kept}")
        };
    }
    format!("…/{kept}")
}

/// The strings of a list in a response.
pub fn strs(v: &serde_json::Value, key: &str) -> Vec<String> {
    v[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

/// Quiet text of a [`Table`] cell; a dash when there is nothing to say.
pub fn quiet(s: impl Into<SharedString>) -> AnyElement {
    let s: SharedString = s.into();
    if s.is_empty() {
        Text::new("—").tone(Tone::Tertiary).into_any_element()
    } else {
        Text::secondary(s).truncate().into_any_element()
    }
}

/// What a menu item does.
pub type Do = Rc<dyn Fn(&mut Studio, &mut Window, &mut Context<Studio>)>;

/// The secondary actions of a page or a row, behind "…". `None` between items separates them;
/// the last group is for what removes something.
pub fn actions(
    id: impl Into<ElementId>,
    items: Vec<Option<(SharedString, IconName, Do)>>,
    cx: &Context<Studio>,
) -> MenuButton {
    let this = cx.entity().downgrade();
    MenuButton::new(
        id,
        IconButton::new("more", IconName::Ellipsis, "More actions").small(),
        move |mut menu, _, _| {
            for item in &items {
                menu = match item {
                    None => menu.separator(),
                    Some((label, icon, act)) => {
                        let (this, act) = (this.clone(), act.clone());
                        menu.item(PopupMenuItem::new(label.clone()).icon(*icon).on_click(
                            move |_, window, cx| {
                                let _ = this.update(cx, |s, cx| {
                                    act(s, window, cx);
                                    cx.notify();
                                });
                            },
                        ))
                    }
                };
            }
            menu
        },
    )
}

/// One entry of [`actions`].
pub fn action(
    label: impl Into<SharedString>,
    icon: IconName,
    f: impl Fn(&mut Studio, &mut Window, &mut Context<Studio>) + 'static,
) -> Option<(SharedString, IconName, Do)> {
    Some((label.into(), icon, Rc::new(f)))
}

// ---------------------------------------------------------------- time

/// Seconds since 1970 of an RFC 3339 UTC time, or `None` when it is not one.
pub fn epoch(ts: &str) -> Option<i64> {
    let n = |r: std::ops::Range<usize>| ts.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (h, min, s) = (n(11..13)?, n(14..16)?, n(17..19).unwrap_or(0));
    if !(1..=12).contains(&m) {
        return None;
    }
    // Days from a civil date (Howard Hinnant).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + h * 3600 + min * 60 + s)
}

/// `9 Dec 2026`.
fn day(ts: &str) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month: usize = ts.get(5..7)?.parse().ok()?;
    let day: u32 = ts.get(8..10)?.parse().ok()?;
    Some(format!(
        "{day} {} {}",
        MONTHS.get(month.checked_sub(1)?)?,
        ts.get(..4)?
    ))
}

/// `9 Dec 2026, 14:03 UTC`.
pub fn exact(ts: &str) -> String {
    match (day(ts), ts.get(11..16)) {
        (Some(d), Some(t)) => format!("{d}, {t} UTC"),
        _ => ts.to_string(),
    }
}

/// How long ago (or ahead) `ts` is from `now`: `2 min ago`, `in 6 h`, `3 days ago`; a date
/// beyond a month.
fn relative(ts: &str, now: i64) -> String {
    let Some(t) = epoch(ts) else {
        return ts.to_string();
    };
    let s = (now - t).abs();
    let span = match s {
        0..45 => return if t > now { "in a moment" } else { "just now" }.into(),
        45..3600 => format!("{} min", ((s + 30) / 60).max(1)),
        3600..86_400 => format!("{} h", (s + 1800) / 3600),
        86_400..2_592_000 => plural(((s + 43_200) / 86_400) as usize, "day"),
        _ => return day(ts).unwrap_or_else(|| ts.to_string()),
    };
    if t > now {
        format!("in {span}")
    } else {
        format!("{span} ago")
    }
}

/// `ts` relative to now, in words.
pub fn ago(ts: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    relative(ts, now)
}

/// Quiet relative time, with the exact time in its tooltip.
pub fn time(id: impl Into<ElementId>, ts: &str) -> AnyElement {
    if ts.is_empty() {
        return Text::new("—").tone(Tone::Tertiary).into_any_element();
    }
    tip(id, exact(ts), Text::secondary(ago(ts)).truncate())
}

// ---------------------------------------------------------------- table

/// One cell of a [`Rows`] table.
#[derive(Clone)]
pub enum Cell {
    Text(SharedString),
    Strong(SharedString),
    Mono(SharedString),
    Dim(SharedString),
    /// A word of the core and how it reads; see [`state`].
    State(SharedString, SharedString),
    /// Relative time, sorted by the stored one.
    Time(SharedString),
}

impl Cell {
    fn text(&self) -> &str {
        match self {
            Cell::Text(s) | Cell::Strong(s) | Cell::Mono(s) | Cell::Dim(s) | Cell::Time(s) => s,
            Cell::State(_, s) => s,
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
pub fn st(word: impl AsRef<str>) -> Cell {
    let w = word.as_ref();
    Cell::State(w.to_string().into(), label(w).into())
}

/// A column: a fixed width, or a share of what the fixed ones leave.
#[derive(Clone, Copy)]
pub struct Col {
    name: &'static str,
    width: f32,
    grow: f32,
    from: f32,
    trailing: bool,
}

impl Col {
    pub fn fixed(name: &'static str, width: f32) -> Self {
        Self {
            name,
            width,
            grow: 0.,
            from: 0.,
            trailing: false,
        }
    }
    /// At least 140 pt, then `share` of the free width.
    pub fn grow(name: &'static str, share: f32) -> Self {
        Self {
            width: 140.,
            grow: share,
            ..Self::fixed(name, 0.)
        }
    }
    /// Shown only in tables at least this wide: facts that can wait for the detail.
    pub fn from(mut self, table_width: f32) -> Self {
        self.from = table_width;
        self
    }
    /// For numbers.
    pub fn trailing(mut self) -> Self {
        self.trailing = true;
        self
    }
}

/// The columns that fit in `width`, with their widths.
fn fit(cols: &[Col], width: f32) -> Vec<(usize, f32)> {
    let shown: Vec<usize> = (0..cols.len()).filter(|i| width >= cols[*i].from).collect();
    let fixed: f32 = shown.iter().map(|i| cols[*i].width).sum();
    let shares: f32 = shown.iter().map(|i| cols[*i].grow).sum();
    let free = (width - fixed).max(0.);
    shown
        .into_iter()
        .map(|i| {
            let extra = if shares > 0. {
                free * cols[i].grow / shares
            } else {
                0.
            };
            (i, (cols[i].width + extra).floor())
        })
        .collect()
}

/// A virtualized, sortable table of text cells (Kit `DataTable`, styled by PRISM) whose
/// columns fill its width.
pub struct Rows {
    columns: Vec<Col>,
    shown: Vec<(usize, f32)>,
    width: f32,
    rows: Vec<Vec<Cell>>,
    order: Vec<usize>,
    /// What the row at a given *original* index opens, if anything.
    pub targets: Rc<Vec<Option<String>>>,
}

impl Rows {
    pub fn new(
        columns: impl IntoIterator<Item = Col>,
        rows: Vec<(Vec<Cell>, Option<String>)>,
    ) -> Self {
        let columns: Vec<Col> = columns.into_iter().collect();
        let (rows, targets): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        let order = (0..rows.len()).collect();
        // The width of the default window until the first layout measures the real one.
        let width = 992.;
        Self {
            shown: fit(&columns, width),
            columns,
            width,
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

    fn cell(&self, row_ix: usize, col_ix: usize) -> Option<&Cell> {
        let (col, _) = self.shown.get(col_ix)?;
        self.rows.get(self.original(row_ix)?)?.get(*col)
    }
}

impl TableDelegate for Rows {
    fn columns_count(&self, _: &App) -> usize {
        self.shown.len()
    }
    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }
    fn column(&self, col_ix: usize, _: &App) -> Column {
        let (ix, width) = self.shown[col_ix];
        let col = self.columns[ix];
        let column = Column::new(col.name.to_lowercase(), col.name)
            .width(px(width))
            .movable(false)
            .sortable();
        if col.trailing {
            column.text_right()
        } else {
            column
        }
    }
    fn perform_sort(
        &mut self,
        col_ix: usize,
        sort: ColumnSort,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) {
        self.order = (0..self.rows.len()).collect();
        let Some((col, _)) = self.shown.get(col_ix).copied() else {
            return;
        };
        if matches!(sort, ColumnSort::Default) {
            return;
        }
        let rows = &self.rows;
        let key = |i: &usize| {
            rows[*i]
                .get(col)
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
        let Some(cell) = self.cell(row_ix, col_ix) else {
            return div().into_any_element();
        };
        match cell.clone() {
            c if c.text().is_empty() => Text::new("—").tone(Tone::Tertiary).into_any_element(),
            Cell::Text(s) => Text::new(s).truncate().into_any_element(),
            Cell::Strong(s) => strong_text(s).into_any_element(),
            Cell::Mono(s) => Text::mono(s).truncate().into_any_element(),
            Cell::Dim(s) => Text::secondary(s).truncate().into_any_element(),
            Cell::State(word, label) => state(&word, label),
            Cell::Time(ts) => time(("time", row_ix), &ts),
        }
    }
    fn cell_label(&self, row_ix: usize, col_ix: usize, _: &App) -> Option<SharedString> {
        Some(match self.cell(row_ix, col_ix)? {
            Cell::Time(ts) => exact(ts).into(),
            c => c.text().to_string().into(),
        })
    }
}

/// A [`Rows`] table as wide as its container and as tall as its rows (up to `max_rows`, then
/// it scrolls virtually). Double-click or Return opens a row.
pub fn data_table(
    t: &prism_ui::gpui::Entity<TableState<Rows>>,
    name: &'static str,
    max_rows: usize,
    cx: &App,
) -> AnyElement {
    let n = t.read(cx).delegate().rows.len().clamp(1, max_rows);
    let row = Size::Medium.table_row_height();
    let table = t.clone();
    // Each table gets its own id: the Kit table's inner id is fixed, and two tables under one
    // parent would otherwise produce duplicate accessibility nodes.
    div()
        .id(SharedString::from(format!("table-{}", t.entity_id())))
        .relative()
        .w_full()
        .h(row * (n + 1) as f32 + px(1.))
        .child(
            canvas(
                move |bounds, window, cx| {
                    let width = bounds.size.width.as_f32();
                    if (table.read(cx).delegate().width - width).abs() < 1. {
                        return;
                    }
                    // After this frame: its elements were built for the current columns.
                    let table = table.clone();
                    window.defer(cx, move |window, cx| {
                        table.update(cx, |t, cx| {
                            let rows = t.delegate_mut();
                            rows.width = width;
                            // The table keeps a hairline for itself at each edge.
                            rows.shown = fit(&rows.columns, width - 2.);
                            t.refresh(cx);
                        });
                        window.refresh();
                    });
                },
                |_, _, _, _| {},
            )
            .absolute()
            .inset_0(),
        )
        .child(
            prism_ui::kit::DataTable::new(t)
                .accessibility_label(name)
                .bordered(false),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_read_as_words() {
        let now = epoch("2026-12-14T12:00:00Z").unwrap();
        assert_eq!(epoch("1970-01-02T00:00:01Z"), Some(86_401));
        assert_eq!(now, 1_797_249_600);
        for (ts, words) in [
            ("2026-12-14T11:59:50Z", "just now"),
            ("2026-12-14T11:58:00Z", "2 min ago"),
            ("2026-12-14T18:00:00Z", "in 6 h"),
            ("2026-12-13T11:00:00Z", "1 day ago"),
            ("2026-03-02T11:00:00Z", "2 Mar 2026"),
            ("soon", "soon"),
            ("", ""),
        ] {
            assert_eq!(relative(ts, now), words, "{ts}");
        }
        assert_eq!(exact("2026-12-09T14:03:22Z"), "9 Dec 2026, 14:03 UTC");
        assert_eq!(exact("2026-13-09T14:03:22Z"), "2026-13-09T14:03:22Z");
    }

    #[test]
    fn numbers_and_words() {
        assert_eq!(number(18342), "18,342");
        assert_eq!(number(152), "152");
        assert_eq!(plural(1, "file"), "1 file");
        assert_eq!(label("defined_locally"), "Defined locally");
        assert_eq!(label("api_key"), "API key");
        assert_eq!(sentence("aegis://a/b/c is gone"), "aegis://a/b/c is gone");
        assert_eq!(operation("secret.describe"), "Describe secret");
        assert_eq!(tail("~/code/.env:3"), "~/code/.env:3");
        assert_eq!(
            tail("~/code/northwind/platform/scripts/release/publish-artifacts.sh:41"),
            "…/release/publish-artifacts.sh:41"
        );
    }

    #[test]
    fn columns_fill_the_width_and_drop_the_least_needed() {
        let cols = [
            Col::grow("Name", 1.),
            Col::fixed("Kind", 100.),
            Col::fixed("Extra", 100.).from(600.),
        ];
        assert_eq!(fit(&cols, 800.), vec![(0, 600.), (1, 100.), (2, 100.)]);
        assert_eq!(fit(&cols, 500.), vec![(0, 400.), (1, 100.)]);
        // Too narrow: the minimum widths stay and the table scrolls.
        assert_eq!(fit(&cols, 200.), vec![(0, 140.), (1, 100.)]);
    }
}
