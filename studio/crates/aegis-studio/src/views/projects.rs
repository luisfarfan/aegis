//! Projects (P-15, P-16, P-17): the list, and one project's worktrees, requirements,
//! bindings, run profiles and files.

use crate::app::Studio;
use crate::sheets;
use crate::ui::{self, bdg, dim, sp, stack, strong, t};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{
    AnyElement, Context, IntoElement, ParentElement, SharedString, Styled, Window, div, px,
};
use prism_ui::kit::DataTable;
use prism_ui::prelude::*;
use serde_json::Value;

pub fn render(
    s: &mut Studio,
    p: Option<&str>,
    window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    match p {
        None => list(s, window, cx),
        Some(id) => detail(s, id.to_string(), window, cx),
    }
}

fn list(s: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let body = s.with(Req::Projects {}, cx, |s, v, cx| {
        let ps = items(v).to_vec();
        if ps.is_empty() {
            return EmptyState::new(IconName::FolderGit2, "No projects yet")
                .message("Authorize a directory and scan it from Discovery.")
                .action(
                    Button::new("to-disc", "Open Discovery")
                        .on_click(Studio::link(cx, "discovery")),
                )
                .into_any_element();
        }
        let table = s.table(
            "projects",
            crate::app::sig(v),
            move || {
                ui::Rows::new(
                    &[
                        ("Project", 200.),
                        ("Repository", 240.),
                        ("Variables", 90.),
                        ("Credentials", 100.),
                        ("Unmet", 80.),
                        ("Worktrees", 90.),
                        ("Environments", 200.),
                        ("Manifest", 100.),
                    ],
                    ps.iter()
                        .map(|p| {
                            let rel = p.s("rel_path");
                            let repo = if rel.is_empty() || rel == "." {
                                p.s("repository")
                            } else {
                                format!("{} / {rel}", p.s("repository"))
                            };
                            let envs: Vec<String> = p
                                .list("environments")
                                .iter()
                                .filter_map(|e| e.as_str().map(str::to_string))
                                .collect();
                            (
                                vec![
                                    strong(p.s("name")),
                                    dim(repo),
                                    t(p.n("variables").to_string()),
                                    if p.n("credentials") > 0 {
                                        bdg(format!("{} warn", p.n("credentials")))
                                    } else {
                                        t("0")
                                    },
                                    if p.n("missing") > 0 {
                                        bdg(format!("{} missing", p.n("missing")))
                                    } else {
                                        t("0")
                                    },
                                    t(p.list("worktrees").len().to_string()),
                                    dim(if envs.is_empty() {
                                        "—".into()
                                    } else {
                                        envs.join(", ")
                                    }),
                                    if p.b("has_manifest") {
                                        bdg("aegis.yaml")
                                    } else {
                                        dim("—")
                                    },
                                ],
                                Some(format!("projects/{}", p.n("id"))),
                            )
                        })
                        .collect(),
                )
            },
            window,
            cx,
        );
        stack(sp(cx).sm)
            .child(
                div()
                    .h(px(sp(cx).xxxl * 10.))
                    .child(DataTable::new(&table).stripe(true)),
            )
            .child(Text::caption("Double-click a project to open it."))
            .into_any_element()
    });
    ui::page(
        "Projects",
        Some(
            "Every project found under your authorized directories, merged across git worktrees."
                .into(),
        ),
        vec![body],
        cx,
    )
}

fn status_label(st: &str) -> &str {
    match st {
        "bound" => "bound to a reference",
        "defined_locally" => "plaintext file only",
        "missing" => "missing",
        "unresolved" => "unresolved",
        "optional" => "optional",
        other => other,
    }
}

fn detail(s: &mut Studio, id: String, window: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let env = s.view.project_env.clone();
    let req = Req::Project {
        project: id.clone(),
        environment: env.clone(),
    };
    let mut title = "Project".to_string();
    let mut lede = None;
    if let crate::app::Slot::Ready(v) = s.data(req.clone(), cx) {
        title = v["project"].s("name");
        lede = Some(SharedString::from(format!(
            "{} project in {}",
            v["project"].s("kind"),
            v["project"].s("repository")
        )));
    }
    let body = s.with(req, cx, move |s, v, cx| {
        detail_body(s, &id, env, v, window, cx)
    });
    ui::page(title, lede, vec![body], cx)
}

fn detail_body(
    s: &mut Studio,
    id: &str,
    env: Option<String>,
    v: &Value,
    _window: &mut Window,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let sp = sp(cx);
    let p = &v["project"];
    let envs: Vec<String> = p
        .list("environments")
        .iter()
        .filter_map(|e| e.as_str().map(str::to_string))
        .collect();
    let worktrees: Vec<(String, String, bool)> = p
        .list("worktrees")
        .iter()
        .map(|w| (w.s("path"), w.s("branch"), w.b("is_main")))
        .collect();
    let mut bar = ui::row(sp.sm).child(
        Button::new("all-projects", "All projects")
            .ghost()
            .icon(IconName::ArrowLeft)
            .on_click(Studio::link(cx, "projects")),
    );
    if !envs.is_empty() {
        let mut opts = vec!["Any environment".to_string()];
        opts.extend(envs.iter().cloned());
        let sel = env
            .as_ref()
            .and_then(|e| envs.iter().position(|x| x == e))
            .map(|i| i + 1)
            .unwrap_or(0);
        let envs2 = envs.clone();
        bar = bar.child(
            SegmentedControl::new("proj-env")
                .size(ControlSize::Small)
                .options(opts)
                .selected(sel)
                .on_select(Studio::on(cx, move |s, ix: usize, _, _| {
                    s.view.project_env = if ix == 0 {
                        None
                    } else {
                        envs2.get(ix - 1).cloned()
                    };
                    s.view.validation = None;
                })),
        );
    }
    if v.opt("manifest").is_some() {
        let (id2, env2) = (id.to_string(), env.clone());
        bar = bar.child(
            Button::new("validate", "Validate aegis.yaml")
                .tonal()
                .icon(IconName::ListChecks)
                .on_click(Studio::click(cx, move |s, w, cx| {
                    s.act(
                        "Validating",
                        Req::Validate {
                            project: id2.clone(),
                            environment: env2.clone(),
                        },
                        "",
                        |s, v, _, _| s.view.validation = Some(v),
                        w,
                        cx,
                    );
                })),
        );
    }
    let mut parts = vec![bar.into_any_element()];
    if let Some(val) = &s.view.validation {
        let r = &val["resolved"];
        let ok = val.b("ok");
        let issues = r.list("issues");
        let mut b = Banner::new(
            if ok { Status::Success } else { Status::Danger },
            if ok {
                "aegis.yaml is valid"
            } else {
                "aegis.yaml has problems"
            },
        )
        .message(format!(
            "For {}: {} entries checked against the registry.",
            r.s("environment"),
            r.list("entries").len()
        ));
        if !issues.is_empty() {
            b = b.action(stack(sp.xxs).children(issues.iter().map(|i| {
                Text::caption(format!(
                    "{} · {}{}",
                    i.s("severity"),
                    i.opt("key").map(|k| format!("{k}: ")).unwrap_or_default(),
                    i.s("message")
                ))
            })));
        }
        parts.push(b.into_any_element());
    }
    // Worktrees
    parts.push(ui::section("Worktrees", None, cx));
    parts.push(if worktrees.is_empty() {
        Text::secondary("Not a git repository.").into_any_element()
    } else {
        stack(sp.xs)
            .children(worktrees.iter().map(|(path, branch, main)| {
                ui::row(sp.sm)
                    .child(Icon::new(IconName::GitBranch).tone(Tone::Secondary))
                    .child(Text::mono(forms::short_path(path)))
                    .children((!branch.is_empty()).then(|| Text::secondary(format!("on {branch}"))))
                    .children(main.then(|| Badge::new("main")))
            }))
            .into_any_element()
    });
    // Requirements
    let pid = id.to_string();
    let wt_choices: Vec<(String, String)> = worktrees
        .iter()
        .map(|(p, b, m)| {
            (
                p.clone(),
                if *m {
                    format!("{} (main)", if b.is_empty() { "main" } else { b })
                } else {
                    b.clone()
                },
            )
        })
        .collect();
    let (pid2, envs2, wts2, pname) = (pid.clone(), envs.clone(), wt_choices.clone(), p.s("name"));
    parts.push(ui::section(
        "What this project needs",
        Some(
            Button::new("bind-more", "Bind a variable…")
                .ghost()
                .icon(IconName::Link)
                .on_click(Studio::click(cx, move |s, w, cx| {
                    sheets::bind::open(
                        s,
                        pid2.clone(),
                        pname.clone(),
                        String::new(),
                        envs2.clone(),
                        wts2.clone(),
                        w,
                        cx,
                    )
                }))
                .into_any_element(),
        ),
        cx,
    ));
    parts.push(
        stack(sp.xxs)
            .children(v.list("requirements").iter().map(|r| {
                let name = r.s("name");
                let (pid3, envs3, wts3, pname3, name3) = (
                    pid.clone(),
                    envs.clone(),
                    wt_choices.clone(),
                    p.s("name"),
                    name.clone(),
                );
                let sources: Vec<String> = r
                    .list("sources")
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect();
                div()
                    .flex()
                    .items_center()
                    .gap(px(sp.md))
                    .py(px(sp.xs))
                    .child(
                        div().w(px(sp.xxxl * 5.)).child(
                            Button::new(SharedString::from(format!("req-{name}")), name.clone())
                                .link()
                                .on_click(Studio::link(cx, format!("secrets/var:{name}"))),
                        ),
                    )
                    .child(
                        div().w(px(sp.xxxl * 3.5)).child(
                            Badge::new(status_label(&r.s("status")).to_string())
                                .status(ui::tone(&r.s("status"))),
                        ),
                    )
                    .child(div().flex_1().child(Text::caption(format!(
                        "{} · {}",
                        sources.join(", "),
                        r.s("confidence")
                    ))))
                    .child(match r.opt("bound") {
                        Some(b) => Text::mono(b).tone(Tone::Secondary).into_any_element(),
                        None => Button::new(SharedString::from(format!("bind-{name}")), "Bind…")
                            .ghost()
                            .small()
                            .on_click(Studio::click(cx, move |s, w, cx| {
                                sheets::bind::open(
                                    s,
                                    pid3.clone(),
                                    pname3.clone(),
                                    name3.clone(),
                                    envs3.clone(),
                                    wts3.clone(),
                                    w,
                                    cx,
                                )
                            }))
                            .into_any_element(),
                    })
            }))
            .into_any_element(),
    );
    // Profiles
    let profiles: Vec<String> = v
        .list("profiles")
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    if !profiles.is_empty() {
        parts.push(ui::section("Run profiles", None, cx));
        parts.push(Text::secondary("A profile is a command plus the references it receives. Agents can run a profile only after you approve a snapshot of it.").into_any_element());
        parts.push(
            stack(sp.xs)
                .children(profiles.into_iter().map(|name| {
                    let (pid4, env4, n4) = (pid.clone(), env.clone(), name.clone());
                    ui::row(sp.md)
                        .child(Text::new(name.clone()).weight(prism_ui::tokens::Weight::MEDIUM))
                        .child(
                            Button::new(
                                SharedString::from(format!("review-{name}")),
                                "Review for agents…",
                            )
                            .ghost()
                            .small()
                            .on_click(Studio::click(
                                cx,
                                move |s, w, cx| {
                                    sheets::profile::open(
                                        s,
                                        pid4.clone(),
                                        n4.clone(),
                                        env4.clone(),
                                        w,
                                        cx,
                                    )
                                },
                            )),
                        )
                }))
                .into_any_element(),
        );
    }
    // Files
    parts.push(ui::section("Files", None, cx));
    parts.push(
        stack(sp.xxs)
            .children(v.list("files").iter().map(|f| {
                let path = f.s("path");
                let wt = f.s("worktree");
                let shown = if !wt.is_empty() && path.starts_with(&format!("{wt}/")) {
                    path[wt.len() + 1..].to_string()
                } else {
                    forms::short_path(&path)
                };
                let branch = worktrees
                    .iter()
                    .find(|(p, _, _)| *p == wt)
                    .map(|(_, b, m)| {
                        if b.is_empty() {
                            if *m { "main".to_string() } else { "—".into() }
                        } else {
                            b.clone()
                        }
                    })
                    .unwrap_or("—".into());
                let importable = f.s("kind") == "dotenv" && !f.b("encrypted") && f.n("entries") > 0;
                let (path2, pname5) = (path.clone(), p.s("name"));
                div()
                    .flex()
                    .items_center()
                    .gap(px(sp.md))
                    .py(px(sp.xxs))
                    .child(
                        div().flex_1().min_w_0().child(
                            ui::row(sp.xs).child(Text::mono(shown).truncate()).children(
                                f.b("encrypted")
                                    .then(|| Badge::new("encrypted").status(Status::Success)),
                            ),
                        ),
                    )
                    .child(div().w(px(sp.xxxl * 2.5)).child(Text::secondary(branch)))
                    .child(
                        div()
                            .w(px(sp.xxxl * 2.))
                            .child(Text::secondary(f.s("kind"))),
                    )
                    .child(
                        div()
                            .w(px(sp.xxxl * 2.))
                            .child(Text::secondary(f.opt("environment").unwrap_or("—".into()))),
                    )
                    .child(
                        div()
                            .w(px(sp.xxxl * 1.5))
                            .child(Text::secondary(format!("{} vars", f.n("entries")))),
                    )
                    .child(div().w(px(sp.xxxl * 2.)).child(if f.n("findings") > 0 {
                        ui::badge(format!("{} findings", f.n("findings"))).into_any_element()
                    } else {
                        div().into_any_element()
                    }))
                    .child(div().w(px(sp.xxxl * 2.)).children(importable.then(|| {
                        Button::new(SharedString::from(format!("imp-{path}")), "Import…")
                            .ghost()
                            .small()
                            .on_click(Studio::click(cx, move |s, w, cx| {
                                sheets::import::open(
                                    s,
                                    path2.clone(),
                                    Some(pname5.clone()),
                                    None,
                                    w,
                                    cx,
                                )
                            }))
                    })))
            }))
            .into_any_element(),
    );
    stack(sp.lg).children(parts).into_any_element()
}
