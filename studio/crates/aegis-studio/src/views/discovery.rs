//! Discovery (P-12, P-13): authorized directories, the scan with live progress, and the
//! review of findings.

use crate::app::{Slot, Studio};
use crate::sheets;
use crate::ui::{self, Col, dim, mono, sp, stack, t};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, forms, send};
use prism_ui::gpui::{
    AnyElement, Context, Div, IntoElement, ParentElement, SharedString, Styled, Window, div, px,
};
use prism_ui::prelude::*;
use serde_json::Value;
use std::time::Duration;

const TABS: &[(&str, &str)] = &[
    ("open", "To review"),
    ("accepted", "Accepted risk"),
    ("false_positive", "Not a secret"),
    ("all", "All"),
];

/// Start a scan and follow its progress every 200 ms until it ends (the only polling).
pub fn start_scan(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) {
    if s.scan.running {
        return;
    }
    s.scan = crate::app::ScanState {
        running: true,
        ..Default::default()
    };
    let backend = s.backend.clone();
    let b2 = backend.clone();
    cx.spawn_in(window, async move |this, cx| {
        let r = cx
            .background_spawn(async move { send(&*b2, Req::Scan {}) })
            .await;
        let _ = this.update_in(cx, |s, window, cx| {
            s.scan.running = false;
            match r {
                Ok(v) => {
                    toast(
                        window,
                        cx,
                        Status::Success,
                        "Scan finished",
                        Some(
                            format!(
                                "{} files, {} new, {} changed, {} removed.",
                                ui::number(v.n("files_seen")),
                                v.n("new"),
                                v.n("updated"),
                                v.n("deleted")
                            )
                            .into(),
                        ),
                    );
                    s.scan.result = Some(v);
                }
                Err(e) => s.scan.error = Some(e.into()),
            }
            s.invalidate(cx);
        });
    })
    .detach();
    cx.spawn(async move |this, cx| {
        loop {
            cx.background_executor()
                .timer(Duration::from_millis(200))
                .await;
            let b = backend.clone();
            let p = cx
                .background_spawn(async move { send(&*b, Req::ScanProgress {}) })
                .await;
            let go_on = this
                .update(cx, |s, cx| {
                    if let Ok(p) = p {
                        s.scan.progress = Some(p["progress"].clone());
                    }
                    cx.notify();
                    s.scan.running
                })
                .unwrap_or(false);
            if !go_on {
                break;
            }
        }
    })
    .detach();
    cx.notify();
}

fn describe(p: Option<&Value>) -> String {
    let Some(p) = p else {
        return "Starting the scan…".into();
    };
    let phase = p.s("phase");
    let (rt, rd) = (p.n("roots_total"), p.n("roots_done"));
    let root = if rt > 1 {
        format!(" (directory {} of {rt})", (rd + 1).min(rt))
    } else {
        String::new()
    };
    match phase.as_str() {
        "" | "idle" => "Starting the scan…".into(),
        "indexing" => format!(
            "Reading files: {} of {}{root}",
            ui::number(p.n("files_done")),
            ui::number(p.n("files_total"))
        ),
        "walking" => format!("Listing files{root}…"),
        "linking" => format!("Linking projects and references{root}…"),
        _ => format!("Finishing{root}…"),
    }
}

pub fn scan_card(s: &Studio, cx: &Context<Studio>) -> Option<AnyElement> {
    let sp = sp(cx);
    if s.scan.running {
        let p = s.scan.progress.as_ref();
        let bar = match p {
            Some(p) if p.s("phase") == "indexing" && p.n("files_total") > 0 => ProgressBar::new(
                "scan-progress",
                p.n("files_done") as f32 / p.n("files_total") as f32,
            ),
            _ => ProgressBar::indeterminate("scan-progress"),
        };
        return Some(
            Card::new("scan-card")
                .child(stack(sp.sm).child(bar).child(Text::secondary(describe(p))))
                .into_any_element(),
        );
    }
    if let Some(e) = &s.scan.error {
        return Some(
            Banner::new(Status::Danger, "The scan failed")
                .message(e.clone())
                .into_any_element(),
        );
    }
    s.scan.result.as_ref().map(|r| {
        Banner::new(Status::Success, "Scan finished")
            .message(format!(
                "Read {} files in {:.1} s: {} projects, {} variable occurrences, {} findings.",
                ui::number(r.n("files_seen")),
                r.n("duration_ms") as f64 / 1000.0,
                ui::number(r.n("projects")),
                ui::number(r.n("occurrences")),
                ui::number(r.n("findings"))
            ))
            .into_any_element()
    })
}

pub fn add_root(window: &mut Window, cx: &mut Context<Studio>) {
    sheets::path::open(
        sheets::path::Spec {
            title: "Authorize a directory",
            label: "Directory",
            hint: "Your home directory and / are refused. Dependency, build and VCS folders are skipped.".into(),
            button: "Add directory",
            ok: "Directory added. Scan to inventory it.".into(),
            directory: true,
            destructive: false,
        },
        |p| Ok(Req::RootAdd { path: p.to_string() }),
        |_, _, _, _| {},
        window,
        cx,
    );
}

pub fn render(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let has_roots = matches!(s.data(Req::Roots {}, cx), Slot::Ready(v) if !items(&v).is_empty());
    let mut scan = Button::new(
        "scan-now",
        if s.scan.running {
            "Scanning…"
        } else {
            "Scan now"
        },
    )
    .primary()
    .icon(IconName::ScanSearch)
    .loading(s.scan.running)
    .disabled(s.scan.running || !has_roots)
    .on_click(Studio::click(cx, start_scan));
    if !has_roots {
        scan = scan.tooltip("Add a directory first");
    }
    let progress = scan_card(s, cx);
    let roots = s.with(Req::Roots {}, cx, roots);
    let findings = s.with(Req::Findings {}, cx, |s, v, cx| findings(s, v, window, cx));
    ui::page(s, "Discovery")
        .description("What AEGIS may read on this Mac, and what it found there.")
        .action(scan)
        .children(progress)
        .child(Section::new("Findings").child(findings))
        .child(
            Section::new("Authorized directories")
                .action(
                    Button::new("add-root", "Add a directory…")
                        .outline()
                        .small()
                        .on_click(Studio::click(cx, |_, w, cx| add_root(w, cx))),
                )
                .child(roots),
        )
        .into_any_element()
}

fn roots(_: &mut Studio, v: &Value, cx: &mut Context<Studio>) -> AnyElement {
    let list = items(v);
    if list.is_empty() {
        return ui::empty(
            IconName::FolderSearch,
            "No directory is authorized yet",
            "Add the folder that holds your repositories, then scan it.",
        )
        .into_any_element();
    }
    Table::new("roots", "Authorized directories")
        .column(TableColumn::new("Directory").grow(2.))
        .column(TableColumn::new("Also excluded"))
        .column(TableColumn::new("Last scan").width(110.))
        .column(TableColumn::new("").width(84.).trailing())
        .rows(list.iter().map(|r| {
            let (id, path) = (r.n("id"), r.s("path"));
            vec![
                Text::mono(forms::short_path(&path))
                    .truncate()
                    .into_any_element(),
                ui::quiet(ui::strs(r, "excludes").join(", ")),
                ui::time(
                    SharedString::from(format!("scan-{id}")),
                    &r.s("last_scan"),
                ),
                Button::new(SharedString::from(format!("rm-root-{id}")), "Remove")
                    .ghost()
                    .small()
                    .accessibility_label(format!("Remove {}", forms::short_path(&path)))
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        let ask = crate::app::Ask {
                            title: "Stop reading this directory?".into(),
                            consequence: format!("AEGIS will no longer read {}. Its indexed names are purged at the next scan. Nothing on disk changes, and secrets already in the vault stay there.", forms::short_path(&path)).into(),
                            button: "Remove directory".into(),
                            destructive: true,
                        };
                        let req = Req::RootRemove { path: path.clone() };
                        s.confirm_act(ask, req, "Directory removed.", |_, _, _, _| {}, w, cx)
                    }))
                    .into_any_element(),
            ]
        }))
        .into_any_element()
}

fn findings(
    s: &mut Studio,
    v: &Value,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let all = items(v);
    let tab = s.view.findings_tab.min(TABS.len() - 1);
    let state = TABS[tab].0;
    let shown: Vec<Value> = all
        .iter()
        .filter(|f| state == "all" || f.s("status") == state)
        .cloned()
        .collect();
    let mut tabs = Tabs::new("findings-tabs")
        .selected(tab)
        .on_select(Studio::on(cx, |s, ix: usize, _, _| {
            s.view.findings_tab = ix
        }));
    for (id, label) in TABS {
        let n = all
            .iter()
            .filter(|f| *id == "all" || f.s("status") == *id)
            .count();
        tabs = tabs.tab(format!("{label}  {n}"));
    }
    let body = if shown.is_empty() {
        ui::empty(
            IconName::CircleCheck,
            if state == "open" {
                "Nothing left to review"
            } else {
                "No findings in this state"
            },
            if state == "open" {
                "New findings appear here after a scan."
            } else {
                "Findings you decide on are listed here."
            },
        )
        .into_any_element()
    } else {
        let sig = crate::app::sig(v) ^ tab as u64;
        let rows = shown.clone();
        let decided = state != "open";
        let table =
            s.table(
                "findings",
                sig,
                move || {
                    ui::Rows::new(
                        [
                            Col::fixed("Severity", 100.),
                            Col::grow("Finding", 1.),
                            Col::grow("Variable", 0.4).from(640.),
                            Col::grow("Where", 1.),
                            Col::fixed("Decision", if decided { 120. } else { 0. })
                                .from(if decided { 780. } else { f32::INFINITY }),
                        ],
                        rows.iter()
                            .map(|f| {
                                let decision = match f.s("status").as_str() {
                                    "accepted" => "Accepted risk",
                                    "false_positive" => "Not a secret",
                                    _ => "",
                                };
                                (
                                    vec![
                                        ui::st(f.s("severity")),
                                        t(f.s("message")),
                                        mono(f.s("name")),
                                        dim(ui::tail(&ui::at_line(
                                            &forms::short_path(&f.s("file")),
                                            &f["line"],
                                        ))),
                                        dim(decision),
                                    ],
                                    f.opt("name").map(|n| format!("secrets/var:{n}")),
                                )
                            })
                            .collect(),
                    )
                },
                window,
                cx,
            );
        let selected = table
            .read(cx)
            .selected_row()
            .and_then(|ix| table.read(cx).delegate().original(ix))
            .and_then(|o| shown.get(o).cloned());
        stack(0.)
            .child(ui::data_table(&table, "Findings", 10, cx))
            .child(decision_bar(selected.as_ref(), cx))
            .into_any_element()
    };
    stack(sp.md).child(tabs).child(body).into_any_element()
}

/// What can be decided about the selected finding.
fn decision_bar(f: Option<&Value>, cx: &mut Context<Studio>) -> Div {
    let sp = sp(cx);
    // Always there, so that selecting a finding moves nothing.
    let bar = ui::row(sp.sm).h(px(sp.xxxl)).px(px(sp.sm));
    let Some(f) = f else {
        return bar.child(Text::caption(
            "Select a finding to decide on it. Double-click to open its variable.",
        ));
    };
    let id = f.n("id");
    fn triage(
        cx: &Context<Studio>,
        id: i64,
        status: &'static str,
        ok: &'static str,
    ) -> impl Fn(&prism_ui::gpui::ClickEvent, &mut Window, &mut prism_ui::gpui::App) + 'static {
        Studio::click(cx, move |s, w, cx| {
            s.act(
                "Saving",
                Req::FindingTriage {
                    id,
                    status: status.into(),
                },
                ok,
                |_, _, _, _| {},
                w,
                cx,
            )
        })
    }
    let mut bar = bar.child(
        div()
            .flex_1()
            .min_w_0()
            .child(Text::secondary(f.s("message")).truncate()),
    );
    if f.s("status") != "open" {
        return bar.child(
            Button::new("f-reopen", "Reopen")
                .outline()
                .small()
                .on_click(triage(
                    cx,
                    id,
                    "open",
                    "Finding reopened. It reopens if the file changes.",
                )),
        );
    }
    bar = bar
        .child(
            Button::new("f-fp", "Not a secret")
                .outline()
                .small()
                .on_click(triage(
                    cx,
                    id,
                    "false_positive",
                    "Finding marked as not a secret. It reopens if the file changes.",
                )),
        )
        .child(
            Button::new("f-accept", "Accept risk")
                .outline()
                .small()
                .on_click(triage(
                    cx,
                    id,
                    "accepted",
                    "Finding marked as an accepted risk. It reopens if the file changes.",
                )),
        );
    let file = f.s("file");
    if forms::is_dotenv(&file) {
        let (project, name) = (f.opt("project"), f.opt("name"));
        bar = bar.child(Button::new("f-import", "Import…").tonal().small().on_click(
            Studio::click(cx, move |s, w, cx| {
                sheets::import::open(s, file.clone(), project.clone(), name.clone(), w, cx)
            }),
        ));
    }
    bar
}
