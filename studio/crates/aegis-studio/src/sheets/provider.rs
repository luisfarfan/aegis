//! Add a provider (P-35): a typed form per kind. The core validates the result (https, no
//! embedded credentials); provider credentials come from the environment, never from here.

use crate::app::Studio;
use crate::sheets::{self, Choice, input, text};
use crate::ui::{sp, stack};
use aegis_studio_core::{Req, forms};
use prism_ui::gpui::{
    AppContext as _, Context, Entity, IntoElement, ParentElement, PathPromptOptions, Render,
    Styled, WeakEntity, Window, div, px,
};
use prism_ui::kit::InputState;
use prism_ui::prelude::*;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub const KINDS: &[(&str, &str, &str)] = &[
    (
        "dotenv",
        "Dotenv file",
        "Values read from a local .env file.",
    ),
    (
        "sops",
        "SOPS file",
        "Decrypted by the sops binary with your keys. Top-level keys only.",
    ),
    (
        "openbao",
        "OpenBao / Vault KV v2",
        "Token from BAO_TOKEN (or the variable you name). Supports dynamic credentials.",
    ),
    (
        "aws-ssm",
        "AWS SSM Parameter Store",
        "Credentials from your AWS profile or environment.",
    ),
    (
        "aws-secrets-manager",
        "AWS Secrets Manager",
        "Credentials from your AWS profile or environment.",
    ),
    (
        "github",
        "GitHub Actions",
        "Names only: secret values are write-only.",
    ),
    (
        "cloudflare",
        "Cloudflare Workers",
        "Names only: secret values are write-only.",
    ),
];

/// What people call a kind of provider.
pub fn kind_label(kind: &str) -> &str {
    match kind {
        "aegis-vault" => "Vault on this Mac",
        kind => KINDS
            .iter()
            .find(|(k, _, _)| *k == kind)
            .map_or(kind, |(_, label, _)| *label),
    }
}

/// (key, label, placeholder, required) per kind.
fn fields(kind: &str) -> &'static [(&'static str, &'static str, &'static str, bool)] {
    match kind {
        "dotenv" | "sops" => &[("path", "File", "/path/to/.env", true)],
        "openbao" => &[
            (
                "address",
                "Address (https, or http on 127.0.0.1)",
                "https://bao.example.internal:8200",
                true,
            ),
            ("mount", "KV mount", "secret", false),
            ("path_prefix", "Path prefix", "team/app", false),
            ("token_env", "Token variable", "BAO_TOKEN", false),
            ("namespace", "Namespace", "", false),
        ],
        "aws-ssm" => &[
            ("region", "Region", "us-east-1", true),
            ("profile", "AWS profile", "default", false),
            ("path_prefix", "Path prefix", "/app/", false),
        ],
        "aws-secrets-manager" => &[
            ("region", "Region", "us-east-1", true),
            ("profile", "AWS profile", "default", false),
            ("name_prefix", "Name prefix", "app/", false),
        ],
        "github" => &[
            ("owner", "Owner", "", true),
            (
                "repo",
                "Repository (empty for organization secrets)",
                "",
                false,
            ),
            ("token_env", "Token variable", "GITHUB_TOKEN", false),
        ],
        "cloudflare" => &[
            ("account_id", "Account id", "", true),
            ("token_env", "Token variable", "CLOUDFLARE_API_TOKEN", false),
        ],
        _ => &[],
    }
}

pub struct ProviderSheet {
    studio: WeakEntity<Studio>,
    kind: Entity<Choice>,
    name: Entity<InputState>,
    inputs: HashMap<&'static str, Entity<InputState>>,
}

pub fn open(_: &mut Studio, window: &mut Window, cx: &mut Context<Studio>) {
    let studio = cx.entity().downgrade();
    let view = cx.new(|cx| {
        let mut inputs = HashMap::new();
        for (k, _, _) in KINDS {
            for (key, _, ph, _) in fields(k) {
                inputs
                    .entry(*key)
                    .or_insert_with(|| input(ph, "", window, cx));
            }
        }
        ProviderSheet {
            studio,
            kind: sheets::select(
                KINDS.iter().map(|(_, l, _)| l.to_string()).collect(),
                Some(2),
                window,
                cx,
            ),
            name: input("production-vault", "", window, cx),
            inputs,
        }
    });
    sheets::show("Add a provider", 640., view, window, cx);
}

impl ProviderSheet {
    fn kind(&self, cx: &prism_ui::gpui::App) -> &'static str {
        let label = sheets::chosen(&self.kind, cx).unwrap_or_default();
        KINDS
            .iter()
            .find(|(_, l, _)| *l == label)
            .map(|(k, _, _)| *k)
            .unwrap_or("openbao")
    }

    /// The `provider_add` request, through serde so the core's schema decides.
    fn request(&self, cx: &prism_ui::gpui::App) -> Result<Req, String> {
        let kind = self.kind(cx);
        let mut config = Map::new();
        config.insert("kind".into(), json!(kind));
        for (key, label, _, required) in fields(kind) {
            let v = text(&self.inputs[key], cx);
            if v.is_empty() {
                if *required {
                    return Err(format!("{label} is required."));
                }
                continue;
            }
            let v = if *key == "path" {
                forms::absolute(&v)?
            } else {
                v
            };
            config.insert((*key).into(), Value::String(v));
        }
        let name = text(&self.name, cx);
        serde_json::from_value(json!({ "cmd": "provider_add", "name": name, "config": config }))
            .map_err(|e| e.to_string())
    }
}

impl Render for ProviderSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sp = sp(cx);
        let kind = self.kind(cx);
        let note = KINDS
            .iter()
            .find(|(k, _, _)| *k == kind)
            .map(|(_, _, n)| *n)
            .unwrap_or("");
        let name_ok = forms::provider_name_ok(&text(&self.name, cx));
        let mut body = stack(sp.md).child(
            div()
                .flex()
                .gap(px(sp.md))
                .child(
                    div().flex_1().min_w_0().child(
                        Field::new(
                            "Kind",
                            prism_ui::select(&self.kind, ControlSize::Medium, cx),
                        )
                        .description(note),
                    ),
                )
                .child(
                    div().flex_1().min_w_0().child(
                        Field::new("Name", prism_ui::kit::Input::new(&self.name))
                            .description("Lowercase letters, digits, - and _."),
                    ),
                ),
        );
        // Short fields in pairs, so that the sheet fits the smallest window.
        let mut pairs = Grid::new("pv-fields", 240.).gap(sp.md);
        let mut paired = false;
        for (key, label, _, _) in fields(kind) {
            let field = prism_ui::kit::Input::new(&self.inputs[key]).aria_label(*label);
            if *key == "path" {
                let state = self.inputs[key].clone();
                let pick =
                    Button::new("pv-pick", "Choose…")
                        .outline()
                        .on_click(move |_, window, cx| {
                            let rx = cx.prompt_for_paths(PathPromptOptions {
                                files: true,
                                directories: false,
                                multiple: false,
                                prompt: None,
                            });
                            let state = state.clone();
                            window
                                .spawn(cx, async move |cx| {
                                    if let Ok(Ok(Some(paths))) = rx.await
                                        && let Some(p) = paths.into_iter().next()
                                    {
                                        let _ = cx.update(|window, cx| {
                                            state.update(cx, |st, cx| {
                                                st.set_value(p.display().to_string(), window, cx)
                                            })
                                        });
                                    }
                                })
                                .detach();
                        });
                body = body.child(Field::new(
                    *label,
                    div()
                        .flex()
                        .gap(px(sp.sm))
                        .child(div().flex_1().child(field))
                        .child(pick),
                ));
            } else {
                pairs = pairs.child(Field::new(*label, field));
                paired = true;
            }
        }
        body = body.children(paired.then_some(pairs));
        body = body.child(Text::caption("Credentials come from the environment that runs AEGIS, such as BAO_TOKEN or your AWS profile. AEGIS never stores them."));
        let me = cx.entity().downgrade();
        let studio = self.studio.clone();
        body.child(sheets::footer(
            "pv-go",
            "Add provider",
            name_ok,
            false,
            move |_, window, cx| {
                let Some(me) = me.upgrade() else { return };
                match me.read(cx).request(cx) {
                    Ok(req) => {
                        let name = me.read(cx).name.read(cx).value().to_string();
                        sheets::submit(
                            &studio,
                            "Adding provider",
                            req,
                            format!("Added {name}. Check it, then refresh to list its items."),
                            |_, _, _, _| {},
                            window,
                            cx,
                        );
                    }
                    Err(e) => toast(window, cx, Status::Danger, "Not added", Some(e.into())),
                }
            },
        ))
    }
}
