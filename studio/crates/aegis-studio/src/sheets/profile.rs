//! Review a run profile for agents (P-17): show exactly what an approval lets agents run,
//! then approve that snapshot (bound to its sha256; the core refuses if it changed).

use crate::app::Studio;
use crate::sheets;
use crate::ui::{sp, stack};
use aegis_studio_core::json::Read;
use aegis_studio_core::{Backend, Req, send};
use prism_ui::gpui::{
    AppContext as _, Context, IntoElement, ParentElement, Render, WeakEntity, Window,
};
use prism_ui::prelude::*;
use serde_json::Value;
use std::sync::Arc;

pub struct ProfileSheet {
    studio: WeakEntity<Studio>,
    project: String,
    profile: String,
    environment: Option<String>,
    snap: Option<Result<Value, String>>,
}

pub fn open(
    s: &mut Studio,
    project: String,
    profile: String,
    environment: Option<String>,
    window: &mut Window,
    cx: &mut Context<Studio>,
) {
    let studio = cx.entity().downgrade();
    let backend: Arc<dyn Backend> = s.backend.clone();
    let req = Req::ProfilePreview {
        project: project.clone(),
        profile: profile.clone(),
        environment: environment.clone(),
    };
    let title = format!("Profile “{profile}”");
    let view = cx.new(|cx| {
        cx.spawn(async move |this, cx| {
            let r = cx
                .background_spawn(async move { send(&*backend, req) })
                .await;
            let _ = this.update(cx, |t: &mut ProfileSheet, cx| {
                t.snap = Some(r);
                cx.notify();
            });
        })
        .detach();
        ProfileSheet {
            studio,
            project,
            profile,
            environment,
            snap: None,
        }
    });
    sheets::show(title, 620., view, window, cx);
}

impl Render for ProfileSheet {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let sp = sp(cx);
        let snap = match &self.snap {
            None => return stack(sp.md).child(Spinner::new()).into_any_element(),
            Some(Err(e)) => {
                return Banner::new(Status::Danger, "Cannot review this profile")
                    .message(e.clone())
                    .into_any_element();
            }
            Some(Ok(v)) => v.clone(),
        };
        let command: Vec<String> = snap
            .list("command")
            .iter()
            .filter_map(|c| c.as_str().map(str::to_string))
            .collect();
        let command = command.join(" ");
        let refs: Vec<(String, String)> = snap
            .list("mapping")
            .iter()
            .filter_map(|m| m.opt("ref").map(|r| (m.s("key"), r)))
            .collect();
        let sha = snap.s("sha256");
        let (studio, project, profile, environment) = (
            self.studio.clone(),
            self.project.clone(),
            self.profile.clone(),
            self.environment.clone(),
        );
        let n = refs.len();
        let cmd2 = command.clone();
        stack(sp.md)
            .child(Text::secondary(format!(
                "Approving lets agent sessions allowed by your policy run this command in {}, with these values injected. Later edits to aegis.yaml change nothing until you approve again.",
                snap.s("environment")
            )))
            .child(
                PropertyList::new()
                    .label_width(110.)
                    .row_with("Command", Text::mono(command.clone()))
                    .row_with(
                        "Receives",
                        if refs.is_empty() {
                            Text::secondary("No reference").into_any_element()
                        } else {
                            stack(sp.sm)
                                .children(refs.iter().map(|(k, r)| {
                                    stack(0.)
                                        .child(Text::mono(k.clone()))
                                        .child(Text::caption(r.clone()))
                                }))
                                .into_any_element()
                        },
                    )
                    .row_with(
                        "Snapshot",
                        Text::mono(sha[..sha.len().min(12)].to_string()).tone(Tone::Secondary),
                    ),
            )
            .child(sheets::footer("profile-approve", "Approve for agents", true, false, move |_, window, cx| {
                let req = Req::ProfileApprove { project: project.clone(), profile: profile.clone(), environment: environment.clone(), sha256: sha.clone() };
                let (studio, ok) = (studio.clone(), format!("Profile {profile} approved."));
                confirm(window, cx, "Approve this profile?", format!("Agents will be able to run {cmd2} with {n} {} injected, until you revoke the approval from Agents.", if n == 1 { "secret" } else { "secrets" }), "Approve", false, move |window, cx| {
                    sheets::submit(&studio, "Approving", req.clone(), ok.clone(), |_, _, _, _| {}, window, cx);
                });
            }))
            .into_any_element()
    }
}
