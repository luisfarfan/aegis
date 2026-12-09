//! Discovery (P-12, P-13): authorized directories, the scan with live progress, and the
//! review of findings.

use crate::app::{Slot, Studio};
use crate::sheets;
use crate::ui::{self, bdg, dim, mono, sp, stack, t};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, forms, send};
use prism_ui::gpui::{
    AnyElement, Context, IntoElement, ParentElement, SharedString, Styled, Window, div, px,
};
use prism_ui::kit::DataTable;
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
                                v.n("files_seen"),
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
            p.n("files_done"),
            p.n("files_total")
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
        Banner::new(Status::Success, "Last scan")
            .message(format!(
                "Read {} files in {:.1} s: {} projects, {} variable occurrences, {} findings.",
                r.n("files_seen"),
                r.n("duration_ms") as f64 / 1000.0,
                r.n("projects"),
                r.n("occurrences"),
                r.n("findings")
            ))
            .into_any_element()
    })
}

pub fn add_root(window: &mut Window, cx: &mut Context<Studio>) {
    sheets::path::open(
        sheets::path::Spec {
            title: "Authorize a directory",
            label: "Directory to authorize",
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
    let scan_btn = Button::new(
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
    .on_click(Studio::click(cx, |s, w, cx| start_scan(s, w, cx)));
    let mut parts = vec![div().child(scan_btn).into_any_element()];
    parts.extend(scan_card(s, cx));
    parts.push(ui::section(
        "Authorized directories",
        Some(
            Button::new("add-root", "Add a directory")
                .ghost()
                .icon(IconName::FolderPlus)
                .on_click(Studio::click(cx, |_, w, cx| add_root(w, cx)))
                .into_any_element(),
        ),
        cx,
    ));
    parts.push(s.with(Req::Roots {}, cx, |s, v, cx| roots(s, v, cx)));
    parts.push(ui::section("Findings", None, cx));
    parts.push(s.with(Req::Findings {}, cx, |s, v, cx| findings(s, v, window, cx)));
    ui::page("Discovery", Some("The directories AEGIS may read, the scan that inventories them, and what the scan found.".into()), parts, cx)
}

fn roots(_: &mut Studio, v: &Value, cx: &mut Context<Studio>) -> AnyElement {
    let sp = self::sp(cx);
    let list = items(v);
    if list.is_empty() {
        return ui::empty(
            IconName::FolderSearch,
            "No directory is authorized yet",
            "Add the folder that holds your repositories.",
        );
    }
    stack(sp.xs)
        .children(list.iter().map(|r| {
            let path = r.s("path");
            let excludes: Vec<String> = r.list("excludes").iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
            let p2 = path.clone();
            Card::new(SharedString::from(format!("root-{}", r.n("id"))))
                .material(Material::Solid)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(sp.md))
                        .child(Icon::new(IconName::Folder).tone(Tone::Secondary))
                        .child(stack(sp.xxs).flex_1().child(Text::mono(forms::short_path(&path))).child(Text::caption(format!(
                            "Excluded: {} · Last scan: {}",
                            if excludes.is_empty() { "defaults only".into() } else { excludes.join(", ") },
                            r.opt("last_scan").unwrap_or("—".into())
                        ))))
                        .child(Button::new(SharedString::from(format!("rm-root-{}", r.n("id"))), "Remove").ghost().small().on_click(Studio::click(cx, move |s, w, cx| {
                            s.confirm_act(
                                "Stop reading this directory?",
                                format!("AEGIS will no longer read {}. Its indexed names are purged at the next scan. Nothing on disk changes, and secrets already in the vault stay there.", forms::short_path(&p2)),
                                "Remove directory",
                                true,
                                Req::RootRemove { path: p2.clone() },
                                "Directory removed.",
                                |_, _, _, _| {},
                                w,
                                cx,
                            )
                        }))),
                )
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
        tabs = tabs.tab(format!("{label} ({n})"));
    }
    let body = if shown.is_empty() {
        ui::empty(
            IconName::CircleCheck,
            if state == "open" {
                "Nothing left to review"
            } else {
                "No findings in this state"
            },
            "",
        )
    } else {
        let sig = crate::app::sig(v) ^ tab as u64;
        let rows = shown.clone();
        let table = s.table(
            "findings",
            sig,
            move || {
                ui::Rows::new(
                    &[
                        ("Severity", 90.),
                        ("Finding", 320.),
                        ("Variable", 200.),
                        ("Where", 320.),
                        ("Decision", 120.),
                    ],
                    rows.iter()
                        .map(|f| {
                            let line = if f.n("line") > 0 {
                                format!(":{}", f.n("line"))
                            } else {
                                String::new()
                            };
                            let decision = match f.s("status").as_str() {
                                "accepted" => "accepted risk",
                                "false_positive" => "not a secret",
                                _ => "",
                            };
                            (
                                vec![
                                    bdg(f.s("severity")),
                                    t(f.s("message")),
                                    mono(f.s("name")),
                                    dim(format!("{}{line}", forms::short_path(&f.s("file")))),
                                    bdg(decision),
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
        stack(sp.sm)
            .child(
                div()
                    .h(px(sp.xxxl * 8.))
                    .child(DataTable::new(&table).stripe(true)),
            )
            .child(match selected {
                None => Text::caption(
                    "Select a finding to decide on it. Double-click opens its variable.",
                )
                .into_any_element(),
                Some(f) => decision_bar(&f, cx),
            })
            .into_any_element()
    };
    stack(sp.md).child(tabs).child(body).into_any_element()
}

fn decision_bar(f: &Value, cx: &mut Context<Studio>) -> AnyElement {
    let sp = sp(cx);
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
    let mut bar = ui::row(sp.sm).child(Text::secondary(format!(
        "{} · {}",
        f.s("severity"),
        f.s("message")
    )));
    if f.s("status") != "open" {
        bar = bar.child(Button::new("f-reopen", "Reopen").ghost().on_click(triage(
            cx,
            id,
            "open",
            "Finding reopened. It reopens if the file changes.",
        )));
    } else {
        let file = f.s("file");
        if forms::is_dotenv(&file) {
            let (project, name) = (f.opt("project"), f.opt("name"));
            bar = bar.child(
                Button::new("f-import", "Import…")
                    .primary()
                    .on_click(Studio::click(cx, move |s, w, cx| {
                        sheets::import::open(s, file.clone(), project.clone(), name.clone(), w, cx)
                    })),
            );
        }
        bar = bar
            .child(Button::new("f-fp", "Not a secret").ghost().on_click(triage(
                cx,
                id,
                "false_positive",
                "Finding marked as not a secret. It reopens if the file changes.",
            )))
            .child(
                Button::new("f-accept", "Accept risk")
                    .ghost()
                    .on_click(triage(
                        cx,
                        id,
                        "accepted",
                        "Finding marked as an accepted risk. It reopens if the file changes.",
                    )),
            );
    }
    Card::new("finding-decision")
        .material(Material::Translucent)
        .child(bar)
        .into_any_element()
}
