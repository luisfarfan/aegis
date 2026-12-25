//! Projects (P-15, P-16, P-17): the list, and one project's worktrees, requirements,
//! bindings, run profiles and files.

use crate::app::Studio;
use crate::sheets;
use crate::ui::{self, Col, dim, sp, stack, strong, t};
use aegis_studio_core::json::{Read, items};
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{AnyElement, Context, IntoElement, ParentElement, SharedString, Window, div};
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
            return ui::empty(
                IconName::FolderGit2,
                "No projects yet",
                "Authorize a directory and scan it from Discovery.",
            )
            .action(
                Button::new("to-disc", "Open Discovery")
                    .outline()
                    .on_click(Studio::link(cx, "discovery")),
            )
            .into_any_element();
        }
        let columns = [
            Col::grow("Project", 1.),
            Col::grow("Repository", 2.),
            Col::fixed("Variables", 96.).trailing().from(700.),
            Col::fixed("In files", 110.).from(560.),
            Col::fixed("No source", 110.),
            Col::fixed("Worktrees", 104.).trailing().from(900.),
            Col::fixed("Manifest", 100.).from(860.),
        ];
        let rows = move || ui::Rows::new(columns, ps.iter().map(project_row).collect());
        let table = s.table("projects", crate::app::sig(v), rows, window, cx);
        ui::data_table(&table, "Projects", 18, cx)
    });
    ui::page(s, "Projects")
        .description("Found in your authorized directories. Git worktrees count as one project.")
        .action(
            Button::new("setup-all", "Set up projects…")
                .primary()
                .on_click(Studio::click(cx, |s, w, cx| {
                    sheets::setup::open(s, None, w, cx)
                })),
        )
        .child(body)
        .into_any_element()
}

fn project_row(p: &Value) -> (Vec<ui::Cell>, Option<String>) {
    let rel = p.s("rel_path");
    let repo = if rel.is_empty() || rel == "." {
        p.s("repository")
    } else {
        format!("{}/{rel}", p.s("repository"))
    };
    // A count that is a problem is a badge; zero says nothing.
    let count = |key: &str, word: &str| match p.n(key) {
        0 => dim(""),
        n => ui::Cell::State(
            word.to_string().into(),
            match word {
                "warn" => ui::plural(n as usize, "credential").into(),
                _ => format!("{n} missing").into(),
            },
        ),
    };
    (
        vec![
            strong(p.s("name")),
            dim(repo),
            t(p.n("variables").to_string()),
            count("credentials", "warn"),
            count("missing", "missing"),
            t(p.list("worktrees").len().to_string()),
            dim(if p.b("has_manifest") {
                "aegis.yaml"
            } else {
                ""
            }),
        ],
        Some(format!("projects/{}", p.n("id"))),
    )
}

fn status_label(st: &str) -> String {
    match st {
        "bound" => "Bound".into(),
        "defined_locally" => "Only in a file".into(),
        other => ui::label(other),
    }
}

fn detail(s: &mut Studio, id: String, _: &mut Window, cx: &mut Context<Studio>) -> AnyElement {
    let env = s.view.project_env.clone();
    let req = Req::Project {
        project: id.clone(),
        environment: env.clone(),
    };
    let found = match s.data(req.clone(), cx) {
        crate::app::Slot::Ready(v) => Some(v),
        _ => None,
    };
    let body = s.with(req, cx, |s, v, cx| detail_body(s, &id, env.clone(), v, cx));
    let Some(v) = found else {
        return ui::page(s, "Project").child(body).into_any_element();
    };
    let project = &v["project"];
    let mut page = ui::page(s, project.s("name")).description(format!(
        "{} project in {}",
        ui::label(&project.s("kind")),
        project.s("repository")
    ));
    let envs = ui::strs(project, "environments");
    if !envs.is_empty() {
        page = page.action(environment(envs, env.as_deref(), cx));
    }
    if v.opt("manifest").is_some() {
        page = page.action(allow_agents(&v, cx));
        page = page.action(
            Button::new("validate", "Validate aegis.yaml")
                .primary()
                .on_click(Studio::click(cx, move |s, w, cx| {
                    s.act(
                        "Validating",
                        Req::Validate {
                            project: id.clone(),
                            environment: env.clone(),
                        },
                        "",
                        |s, v, _, _| s.view.validation = Some(v),
                        w,
                        cx,
                    );
                })),
        );
    }
    page.child(body).into_any_element()
}

/// Let agents run programs with this project's development values, naming exactly which
/// namespaces that reaches.
fn allow_agents(v: &Value, cx: &mut Context<Studio>) -> AnyElement {
    const ENVIRONMENT: &str = "development";
    let project = v["project"].s("name");
    let mut others: Vec<String> = vec![];
    for b in v.list("bindings") {
        if let Some((ns, env)) = b.opt("ref").as_deref().and_then(forms::ref_scope)
            && env == ENVIRONMENT
            && ns != project
            && !others.contains(&ns)
        {
            others.push(ns);
        }
    }
    Button::new("allow-agents", "Allow agents…")
        .outline()
        .on_click(Studio::click(cx, move |s, w, cx| {
            let shared = match others.is_empty() {
                true => String::new(),
                false => format!(
                    " It also shares with it what it uses from {}.",
                    others.join(", ")
                ),
            };
            let ask = crate::app::Ask {
                title: format!("Allow agents in {project}?").into(),
                consequence: format!("Agents on this Mac can run any command with the development values of {project}, in every worktree, so they can read those values.{shared} Never those stored as production. You can withdraw it in Agents.").into(),
                button: "Allow".into(),
                destructive: false,
            };
            let req = Req::ProjectAllow {
                project: project.clone(),
                environment: ENVIRONMENT.into(),
                namespaces: others.clone(),
            };
            s.confirm_act(ask, req, "Agents can use it now.", |_, _, _, _| {}, w, cx)
        }))
        .into_any_element()
}

/// Which environment the page resolves references for.
fn environment(envs: Vec<String>, env: Option<&str>, cx: &mut Context<Studio>) -> AnyElement {
    let selected = env
        .and_then(|e| envs.iter().position(|x| x == e))
        .map_or(0, |i| i + 1);
    let mut options = vec!["Any environment".to_string()];
    options.extend(envs.iter().cloned());
    Picker::new("proj-env", "Environment")
        .value_only()
        .options(options)
        .selected(selected)
        .on_select(Studio::on(cx, move |s, ix: usize, _, _| {
            s.view.project_env = ix.checked_sub(1).and_then(|i| envs.get(i).cloned());
            s.view.validation = None;
        }))
        .into_any_element()
}

/// The project a detail page is about, as the bind and import sheets need it.
struct Proj {
    id: String,
    name: String,
    env: Option<String>,
    envs: Vec<String>,
    /// (path, branch, is main)
    worktrees: Vec<(String, String, bool)>,
}

impl Proj {
    fn new(id: &str, env: Option<String>, v: &Value) -> Self {
        let p = &v["project"];
        Proj {
            id: id.to_string(),
            name: p.s("name"),
            env,
            envs: p
                .list("environments")
                .iter()
                .filter_map(|e| e.as_str().map(str::to_string))
                .collect(),
            worktrees: p
                .list("worktrees")
                .iter()
                .map(|w| (w.s("path"), w.s("branch"), w.b("is_main")))
                .collect(),
        }
    }

    /// Worktrees as the bind sheet lists them: (path, branch label).
    fn worktree_choices(&self) -> Vec<(String, String)> {
        self.worktrees
            .iter()
            .map(|(p, b, m)| {
                // The main checkout is a place, not a branch: name it as one.
                let label = match (*m, b.is_empty()) {
                    (true, true) => "Main checkout".to_string(),
                    (true, false) => format!("{b} · main checkout"),
                    _ => b.clone(),
                };
                (p.clone(), label)
            })
            .collect()
    }

    /// The branch a file's worktree is on, for the Files table.
    fn branch_of(&self, worktree: &str) -> String {
        self.worktrees
            .iter()
            .find(|(p, _, _)| p == worktree)
            .map(|(_, b, m)| match (b.is_empty(), *m) {
                (false, _) => b.clone(),
                (true, true) => "main".to_string(),
                (true, false) => String::new(),
            })
            .unwrap_or_default()
    }

    fn bind(&self, variable: String) -> sheets::bind::BindTarget {
        sheets::bind::BindTarget {
            project: self.id.clone(),
            name: self.name.clone(),
            variable,
            environments: self.envs.clone(),
            worktrees: self.worktree_choices(),
        }
    }
}

fn detail_body(
    s: &mut Studio,
    id: &str,
    env: Option<String>,
    v: &Value,
    cx: &mut Context<Studio>,
) -> AnyElement {
    let pr = std::rc::Rc::new(Proj::new(id, env, v));
    let mut parts = vec![];
    if let Some(val) = &s.view.validation {
        parts.push(validation(val));
    }
    parts.push(requirements(&pr, v, cx));
    parts.push(worktree_list(&pr));
    parts.extend(profiles(&pr, v, cx));
    if !v.list("files").is_empty() {
        parts.push(files(&pr, v, cx));
    }
    stack(sp(cx).xl).children(parts).into_any_element()
}

/// The result of Validate, with each issue on its own line.
fn validation(val: &Value) -> AnyElement {
    let r = &val["resolved"];
    let ok = val.b("ok");
    let issues = r.list("issues");
    let checked = format!(
        "{} checked against the registry for {}.",
        match r.list("entries").len() {
            1 => "1 entry".to_string(),
            n => format!("{n} entries"),
        },
        r.s("environment")
    );
    let banner = Banner::new(
        if ok { Status::Success } else { Status::Danger },
        if ok {
            "aegis.yaml is valid"
        } else {
            "aegis.yaml has problems"
        },
    )
    .message(checked);
    if issues.is_empty() {
        return banner.into_any_element();
    }
    let rows = issues.iter().map(|i| {
        let row = ListRow::new(match i.opt("key") {
            Some(key) => key,
            None => "aegis.yaml".into(),
        })
        .subtitle(ui::sentence(&i.s("message")));
        let severity = i.s("severity");
        row.trailing(ui::state(&severity, ui::label(&severity)))
    });
    stack(8.)
        .child(banner)
        .child(List::new("issues", "Problems").rows(rows))
        .into_any_element()
}

fn worktree_list(pr: &Proj) -> AnyElement {
    let section = Section::new("Worktrees");
    if pr.worktrees.is_empty() {
        return section
            .child(ui::none("Not a git repository."))
            .into_any_element();
    }
    let rows = pr.worktrees.iter().map(|(path, branch, main)| {
        let branch = if branch.is_empty() {
            "Detached"
        } else {
            branch
        };
        let row = ListRow::new(branch.to_string())
            .subtitle(forms::short_path(path))
            .icon(IconName::GitBranch);
        if *main {
            row.trailing(Text::secondary("Main checkout"))
        } else {
            row
        }
    });
    section
        .child(List::new("worktrees", "Worktrees").rows(rows))
        .into_any_element()
}

/// What this project needs, with a Bind action for each unbound variable.
fn requirements(pr: &std::rc::Rc<Proj>, v: &Value, cx: &mut Context<Studio>) -> AnyElement {
    let more = pr.clone();
    let section = Section::new("What it needs")
        .description("Variables found in the manifest and in the code.")
        .action(
            Button::new("bind-more", "Bind a variable…")
                .outline()
                .small()
                .on_click(Studio::click(cx, move |s, w, cx| {
                    sheets::bind::open(s, more.bind(String::new()), w, cx)
                })),
        );
    let list = v.list("requirements");
    if list.is_empty() {
        return section
            .child(ui::none("No variable was found."))
            .into_any_element();
    }
    let names: Vec<String> = list.iter().map(|r| r.s("name")).collect();
    let rows = list.iter().map(|r| {
        let (status, name) = (r.s("status"), r.s("name"));
        let sources = ui::strs(r, "sources").join(", ");
        let found = if r.s("confidence") == "inferred" {
            format!("{sources}, inferred")
        } else {
            sources
        };
        let pr = pr.clone();
        let provided = match r.opt("bound") {
            Some(b) => Text::mono(b)
                .tone(Tone::Secondary)
                .truncate()
                .into_any_element(),
            None => Button::new(SharedString::from(format!("bind-{name}")), "Bind…")
                .outline()
                .small()
                .accessibility_label(format!("Bind {name}"))
                .on_click(Studio::click(cx, move |s, w, cx| {
                    cx.stop_propagation();
                    sheets::bind::open(s, pr.bind(name.clone()), w, cx)
                }))
                .into_any_element(),
        };
        vec![
            ui::two_lines(r.s("name"), found),
            ui::state(&status, status_label(&status)),
            provided,
        ]
    });
    section
        .child(
            Table::new("requirements", "What it needs")
                .column(TableColumn::new("Variable"))
                .column(TableColumn::new("State").width(120.))
                .column(TableColumn::new("Provided by").grow(1.2))
                .rows(rows)
                .on_open(Studio::on(cx, move |s, ix: usize, _, cx| {
                    if let Some(name) = names.get(ix) {
                        let route = format!("secrets/var:{name}");
                        s.go(aegis_studio_core::Route::parse(&route), cx);
                    }
                })),
        )
        .into_any_element()
}

/// Run profiles, each with Review for agents.
fn profiles(pr: &Proj, v: &Value, cx: &mut Context<Studio>) -> Option<AnyElement> {
    let profiles = ui::strs(v, "profiles");
    if profiles.is_empty() {
        return None;
    }
    let rows = profiles.into_iter().map(|name| {
        let (id, env, n) = (pr.id.clone(), pr.env.clone(), name.clone());
        ListRow::new(name.clone())
            .icon(IconName::Terminal)
            .trailing(
                Button::new(
                    SharedString::from(format!("review-{name}")),
                    "Review for agents…",
                )
                .outline()
                .small()
                .accessibility_label(format!("Review {name} for agents"))
                .on_click(Studio::click(cx, move |s, w, cx| {
                    sheets::profile::open(s, id.clone(), n.clone(), env.clone(), w, cx)
                })),
            )
    });
    Some(
        Section::new("Run profiles")
            .description("A command and the references it receives. Agents can run one only after you approve a snapshot of it.")
            .child(List::new("profiles", "Run profiles").rows(rows))
            .into_any_element(),
    )
}

/// The project's config files, with Import for plain .env files.
fn files(pr: &Proj, v: &Value, cx: &mut Context<Studio>) -> AnyElement {
    let rows = v.list("files").iter().map(|f| {
        let (path, wt) = (f.s("path"), f.s("worktree"));
        let shown = match path.strip_prefix(&format!("{wt}/")) {
            Some(rest) if !wt.is_empty() => rest.to_string(),
            _ => forms::short_path(&path),
        };
        let mut about = vec![ui::label(&f.s("kind"))];
        about.extend(f.opt("environment"));
        about.push(ui::plural(f.n("entries").max(0) as usize, "variable"));
        if f.b("encrypted") {
            about.push("encrypted".into());
        }
        let importable = f.s("kind") == "dotenv" && !f.b("encrypted") && f.n("entries") > 0;
        let action = if importable {
            let (path2, project) = (path.clone(), pr.name.clone());
            Button::new(SharedString::from(format!("imp-{path}")), "Import…")
                .outline()
                .small()
                .accessibility_label(format!("Import {shown}"))
                .on_click(Studio::click(cx, move |s, w, cx| {
                    sheets::import::open(s, path2.clone(), Some(project.clone()), None, w, cx)
                }))
                .into_any_element()
        } else {
            div().into_any_element()
        };
        vec![
            ui::two_lines(shown, about.join(", ")),
            ui::quiet(pr.branch_of(&wt)),
            match f.n("findings") {
                0 => div().into_any_element(),
                n => Badge::new(ui::plural(n.max(0) as usize, "finding"))
                    .status(Status::Warning)
                    .into_any_element(),
            },
            action,
        ]
    });
    Section::new("Files")
        .child(
            Table::new("files", "Files")
                .column(TableColumn::new("File").grow(2.))
                .column(TableColumn::new("Branch"))
                .column(TableColumn::new("Findings").width(90.))
                .column(TableColumn::new("").width(80.).trailing())
                .rows(rows),
        )
        .into_any_element()
}
