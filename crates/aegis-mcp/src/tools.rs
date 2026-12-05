//! Tool definitions and handlers. None returns a secret value; none executes commands.

use crate::Server;
use aegis_core::audit::{self, Actor};
use aegis_core::policy::Request;
use aegis_core::registry::Registry;
use aegis_core::registry::search::SearchQuery;
use aegis_core::session::{self, Session};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

pub const NAMES: &[&str] = &[
    "secrets_search",
    "secrets_describe",
    "secrets_dependencies",
    "secrets_validate_env",
    "secrets_request_access",
    "secrets_access_status",
    "services_list",
    "services_describe",
    "services_invoke",
];

pub fn exists(name: &str) -> bool {
    NAMES.contains(&name)
}

fn schema(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

fn ro() -> Value {
    json!({"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false})
}

pub fn definitions() -> Value {
    let env = json!({"type": "string", "maxLength": 64, "description": "Environment (development, staging, production, …)"});
    let reference = json!({"type": "string", "maxLength": 512, "pattern": "^aegis://", "description": "Secret reference aegis://<namespace>/<env>/<path>"});
    json!([
        {"name": "secrets_search", "title": "Search secrets inventory",
         "description": "Search variable names, secret references, projects, providers and services. Returns metadata only (never values).",
         "inputSchema": schema(json!({
            "query": {"type": "string", "maxLength": 256},
            "kind": {"type": "string", "enum": ["variable", "secret", "project", "provider", "service"]},
            "project": {"type": "string", "maxLength": 128},
            "environment": env,
            "provider": {"type": "string", "maxLength": 128},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50}
         }), &["query"]),
         "annotations": ro()},
        {"name": "secrets_describe", "title": "Describe a secret",
         "description": "Metadata for a secret reference: provider, classification, versions, where it is used and which services use it. Never the value.",
         "inputSchema": schema(json!({"ref": reference}), &["ref"]),
         "annotations": ro()},
        {"name": "secrets_dependencies", "title": "Dependencies and impact",
         "description": "Either the impact of a secret (who consumes it) given `ref`, or what a project needs in an environment given `project`.",
         "inputSchema": schema(json!({"ref": reference, "project": {"type": "string", "maxLength": 128}, "environment": env}), &[]),
         "annotations": ro()},
        {"name": "secrets_validate_env", "title": "Validate a project's environment",
         "description": "Resolve the project's aegis.yaml for an environment and report missing, broken or mismatched references (no values).",
         "inputSchema": schema(json!({"project": {"type": "string", "maxLength": 128}, "environment": env}), &["project", "environment"]),
         "annotations": ro()},
        {"name": "secrets_request_access", "title": "Request access",
         "description": "Ask the human administrator to approve an operation (service.invoke, runtime.inject or secret.describe). Returns a request id; approval happens outside the agent.",
         "inputSchema": schema(json!({
            "target_kind": {"type": "string", "enum": ["service", "secret"]},
            "target": {"type": "string", "maxLength": 512},
            "operation": {"type": "string", "enum": ["service.invoke", "runtime.inject", "secret.describe"]},
            "service_operation": {"type": "string", "maxLength": 64, "description": "For service.invoke: the one service operation you need (approvals are per operation and expire)"},
            "environment": env,
            "reason": {"type": "string", "maxLength": 500}
         }), &["target_kind", "target", "operation", "reason"]),
         "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}},
        {"name": "secrets_access_status", "title": "Access request status",
         "description": "Status of this session's access requests (or one request by id).",
         "inputSchema": schema(json!({"request_id": {"type": "string", "maxLength": 64}}), &[]),
         "annotations": ro()},
        {"name": "services_list", "title": "List brokered services",
         "description": "Services this session may invoke through the AEGIS gateway, and whether approval is pending.",
         "inputSchema": schema(json!({}), &[]),
         "annotations": ro()},
        {"name": "services_describe", "title": "Describe a service",
         "description": "Operations, parameters and limits of a brokered service. The credential is never exposed.",
         "inputSchema": schema(json!({"service": {"type": "string", "pattern": "^[a-z0-9_-]{1,64}$"}}), &["service"]),
         "annotations": ro()},
        {"name": "services_invoke", "title": "Invoke a service operation",
         "description": "Call a declared operation of a service through the AEGIS gateway, which attaches the credential and returns a scrubbed response.",
         "inputSchema": schema(json!({
            "service": {"type": "string", "pattern": "^[a-z0-9_-]{1,64}$"},
            "operation": {"type": "string", "pattern": "^[a-z0-9_-]{1,64}$"},
            "path_params": {"type": "object", "additionalProperties": {"type": "string", "maxLength": 128}},
            "query": {"type": "object", "additionalProperties": {"type": "string", "maxLength": 1024}},
            "headers": {"type": "object", "additionalProperties": {"type": "string", "maxLength": 1024}},
            "body": {"description": "JSON body (or a string for text operations)"}
         }), &["service", "operation"]),
         "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true}}
    ])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    query: String,
    kind: Option<String>,
    project: Option<String>,
    environment: Option<String>,
    provider: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefArgs {
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DepArgs {
    #[serde(rename = "ref")]
    reference: Option<String>,
    project: Option<String>,
    environment: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateArgs {
    project: String,
    environment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestArgs {
    target_kind: String,
    target: String,
    operation: String,
    #[serde(default)]
    service_operation: Option<String>,
    environment: Option<String>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    request_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceArgs {
    service: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvokeArgs {
    service: String,
    operation: String,
    #[serde(default)]
    path_params: BTreeMap<String, String>,
    #[serde(default)]
    query: BTreeMap<String, String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<Value>,
}

fn parse<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, String> {
    serde_json::from_value(args).map_err(|e| {
        format!(
            "invalid arguments: {}",
            e.to_string()
                .split(" at line")
                .next()
                .unwrap_or("schema mismatch")
        )
    })
}

struct Ctx<'a> {
    reg: Registry,
    session: Session,
    server: &'a Server,
}

impl Ctx<'_> {
    fn check(
        &self,
        op: &str,
        project: Option<&str>,
        env: Option<&str>,
        service: Option<&str>,
        secret: Option<&str>,
    ) -> Result<(), String> {
        let d = session::authorize(
            &self.reg,
            &self.session,
            Request {
                operation: op.into(),
                project: project.map(Into::into),
                environment: env.map(Into::into),
                service: service.map(Into::into),
                secret: secret.map(Into::into),
                ..Default::default()
            },
        )
        .map_err(|e| e.message)?;
        if d.allowed {
            Ok(())
        } else {
            Err(format!("denied: {}", d.reason))
        }
    }
    fn actor(&self) -> Actor {
        Actor {
            kind: self.session.kind,
            name: self.session.principal.clone(),
            session_id: Some(self.session.id.clone()),
        }
    }
}

pub fn call(server: &Server, name: &str, args: Value) -> Result<Value, String> {
    let reg = Registry::open(&server.home).map_err(|e| e.message)?;
    let Some(token) = server.token.as_ref() else {
        let _ = audit::record(
            &reg,
            &Actor::unknown(),
            &format!("mcp.{name}"),
            None,
            "denied",
            json!({"reason": "no session"}),
        );
        return Err("no AEGIS session: the administrator must create one with `aegis session create --agent <name>` and set AEGIS_SESSION_TOKEN for this MCP server".into());
    };
    if !server.isolated
        && aegis_core::policy::active(&reg)
            .map(|p| p.require_isolation)
            .unwrap_or(true)
    {
        let _ = audit::record(
            &reg,
            &Actor::unknown(),
            &format!("mcp.{name}"),
            None,
            "denied",
            json!({"reason": "isolation required"}),
        );
        return Err("denied: the policy requires separate-user isolation; run the MCP server as `aegis mcp --connect <gateway socket>` from the agent's own OS user (docs/isolation.md)".into());
    }
    let session = match session::authenticate(&reg, token) {
        Ok(s) => s,
        Err(e) => {
            let _ = audit::record(
                &reg,
                &Actor::unknown(),
                &format!("mcp.{name}"),
                None,
                "denied",
                json!({"reason": e.message}),
            );
            return Err(e.message);
        }
    };
    let ctx = Ctx {
        reg,
        session,
        server,
    };
    let (target, result) = dispatch(&ctx, name, args);
    let outcome = match &result {
        Ok(_) => "ok",
        Err(m) if m.starts_with("denied") => "denied",
        Err(_) => "error",
    };
    let detail = match &result {
        Err(m) => json!({"error": m}),
        Ok(_) => json!({}),
    };
    let _ = audit::record(
        &ctx.reg,
        &ctx.actor(),
        &format!("mcp.{name}"),
        target.as_deref(),
        outcome,
        detail,
    );
    result
}

fn dispatch(ctx: &Ctx, name: &str, args: Value) -> (Option<String>, Result<Value, String>) {
    match name {
        "secrets_search" => match parse::<SearchArgs>(args) {
            Ok(a) => (Some(a.query.chars().take(64).collect()), search(ctx, a)),
            Err(e) => (None, Err(e)),
        },
        "secrets_describe" => match parse::<RefArgs>(args) {
            Ok(a) => (Some(a.reference.clone()), describe(ctx, &a.reference)),
            Err(e) => (None, Err(e)),
        },
        "secrets_dependencies" => match parse::<DepArgs>(args) {
            Ok(a) => (
                a.reference.clone().or(a.project.clone()),
                dependencies(ctx, a),
            ),
            Err(e) => (None, Err(e)),
        },
        "secrets_validate_env" => match parse::<ValidateArgs>(args) {
            Ok(a) => (Some(a.project.clone()), validate(ctx, a)),
            Err(e) => (None, Err(e)),
        },
        "secrets_request_access" => match parse::<RequestArgs>(args) {
            Ok(a) => (Some(a.target.clone()), request_access(ctx, a)),
            Err(e) => (None, Err(e)),
        },
        "secrets_access_status" => match parse::<StatusArgs>(args) {
            Ok(a) => (a.request_id.clone(), access_status(ctx, a)),
            Err(e) => (None, Err(e)),
        },
        "services_list" => match parse::<EmptyArgs>(args) {
            Ok(_) => (None, services_list(ctx)),
            Err(e) => (None, Err(e)),
        },
        "services_describe" => match parse::<ServiceArgs>(args) {
            Ok(a) => (Some(a.service.clone()), services_describe(ctx, &a.service)),
            Err(e) => (None, Err(e)),
        },
        "services_invoke" => match parse::<InvokeArgs>(args) {
            Ok(a) => (
                Some(format!("{}.{}", a.service, a.operation)),
                invoke(ctx, a),
            ),
            Err(e) => (None, Err(e)),
        },
        _ => (None, Err("unknown tool".into())),
    }
}

fn search(ctx: &Ctx, a: SearchArgs) -> Result<Value, String> {
    // Filters are checked up front; every hit is then checked individually (a deny rule
    // whose environment cannot be determined for a hit hides that hit).
    if a.project.is_some() || a.environment.is_some() {
        ctx.check(
            "inventory.read",
            a.project.as_deref(),
            a.environment.as_deref(),
            None,
            None,
        )?;
    }
    let limit = a.limit.unwrap_or(20).clamp(1, 50);
    let q = SearchQuery {
        text: a.query,
        kind: a.kind,
        project: a.project,
        environment: a.environment,
        provider: a.provider,
        limit: Some(limit * 4),
        ..Default::default()
    };
    let hits = ctx.reg.search(&q).map_err(|e| e.message)?;
    let mut cache: HashMap<(Option<String>, Option<String>), bool> = HashMap::new();
    let mut out = vec![];
    let mut hidden = 0;
    for h in hits {
        let project = h.project.clone().filter(|p| !p.is_empty());
        let svc = if h.kind == "service" {
            Some(h.name.clone())
        } else {
            None
        };
        // a hit may span several environments ("development,production"): keep the allowed ones
        let envs: Vec<String> = h
            .environment
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect();
        let mut check = |env: Option<&str>| -> bool {
            if svc.is_some() {
                return ctx
                    .check("inventory.read", None, env, svc.as_deref(), None)
                    .is_ok();
            }
            *cache
                .entry((project.clone(), env.map(str::to_string)))
                .or_insert_with(|| {
                    ctx.check("inventory.read", project.as_deref(), env, None, None)
                        .is_ok()
                })
        };
        let allowed_envs: Vec<String> = if envs.is_empty() {
            if check(None) {
                vec![]
            } else {
                hidden += 1;
                continue;
            }
        } else {
            let a: Vec<String> = envs.iter().filter(|e| check(Some(e))).cloned().collect();
            if a.is_empty() {
                hidden += 1;
                continue;
            }
            a
        };
        if out.len() < limit {
            out.push(json!({"kind": h.kind, "id": h.id, "name": h.name, "project": project, "environments": allowed_envs, "provider": h.provider, "detail": h.detail}));
        }
    }
    Ok(
        json!({"results": out, "hidden_by_policy": hidden, "note": "metadata only; values are never returned"}),
    )
}

/// Projects that consume a reference (occurrences, bindings and graph edges).
fn ref_projects(ctx: &Ctx, r: &str) -> Vec<String> {
    let mut v: Vec<String> = vec![];
    if let Ok(i) = aegis_core::graph::impact(&ctx.reg, r) {
        v.extend(i.consumers.into_iter().map(|c| c.project));
    }
    if let Ok(d) = aegis_core::secrets::describe(&ctx.reg, r) {
        v.extend(d.sources.into_iter().filter_map(|o| o.project));
        v.extend(
            d.bindings
                .iter()
                .filter_map(|b| b["project"].as_str().map(str::to_string)),
        );
    }
    v.sort();
    v.dedup();
    v
}

/// May this session see `r` at all? Either without naming a project (unscoped sessions,
/// rules without `projects:`), or through at least one project that uses it.
fn check_ref(ctx: &Ctx, op: &str, r: &str, env: Option<&str>) -> Result<(), String> {
    let direct = ctx.check(op, None, env, None, Some(r));
    if direct.is_ok() {
        return Ok(());
    }
    if ref_projects(ctx, r)
        .iter()
        .any(|p| ctx.check(op, Some(p), env, None, Some(r)).is_ok())
    {
        return Ok(());
    }
    direct
}

/// Per-object filter: is this project (in this environment) visible to the session?
struct Visible<'a> {
    ctx: &'a Ctx<'a>,
    env: Option<String>,
    cache: std::cell::RefCell<HashMap<Option<String>, bool>>,
}

impl<'a> Visible<'a> {
    fn new(ctx: &'a Ctx<'a>, env: Option<&str>) -> Self {
        Self {
            ctx,
            env: env.map(str::to_string),
            cache: Default::default(),
        }
    }
    fn project(&self, p: Option<&str>) -> bool {
        *self
            .cache
            .borrow_mut()
            .entry(p.map(str::to_string))
            .or_insert_with(|| {
                self.ctx
                    .check("inventory.read", p, self.env.as_deref(), None, None)
                    .is_ok()
            })
    }
    fn service(&self, name: &str) -> bool {
        self.ctx
            .check(
                "inventory.read",
                None,
                self.env.as_deref(),
                Some(name),
                None,
            )
            .is_ok()
    }
}

fn describe(ctx: &Ctx, reference: &str) -> Result<Value, String> {
    let r = aegis_core::manifest::normalize_ref(reference).map_err(|e| e.message)?;
    let env = aegis_core::manifest::ref_environment(&r);
    check_ref(ctx, "secret.describe", &r, env.as_deref())?;
    let d = aegis_core::secrets::describe(&ctx.reg, &r).map_err(|e| e.message)?;
    let vis = Visible::new(ctx, env.as_deref());
    let s = &d.secret;
    Ok(json!({
        "ref": s.reference,
        "provider": s.provider,
        "classification": s.classification,
        "environment": env,
        "description": s.description,
        "tags": s.tags,
        "verification": s.verification,
        "versions": d.versions.iter().map(|v| json!({"version": v.version, "created_at": v.created_at, "source": v.source})).collect::<Vec<_>>(),
        "used_in": d.sources.iter().filter(|o| vis.project(o.project.as_deref())).map(|o| json!({"project": o.project, "file": o.file, "line": o.line, "name": o.name})).collect::<Vec<_>>(),
        "copies_elsewhere": d.same_value_locations.iter().filter(|l| vis.project(l.project.as_deref())).count(),
        "bindings": d.bindings.iter().filter(|b| vis.project(b["project"].as_str())).collect::<Vec<_>>(),
        "services": d.services.iter().filter(|n| vis.service(n)).collect::<Vec<_>>(),
    }))
}

fn dependencies(ctx: &Ctx, a: DepArgs) -> Result<Value, String> {
    match (a.reference, a.project) {
        (Some(r), None) => {
            let r = aegis_core::manifest::normalize_ref(&r).map_err(|e| e.message)?;
            let env = aegis_core::manifest::ref_environment(&r);
            check_ref(ctx, "secret.describe", &r, env.as_deref())?;
            let mut i = aegis_core::graph::impact(&ctx.reg, &r).map_err(|e| e.message)?;
            let vis = Visible::new(ctx, env.as_deref());
            i.consumers.retain(|c| vis.project(Some(&c.project)));
            i.copies.retain(|l| vis.project(l.project.as_deref()));
            i.services.retain(|n| vis.service(n));
            serde_json::to_value(i).map_err(|_| "serialization error".into())
        }
        (None, Some(p)) => {
            let pid = aegis_core::ops::find_project(&ctx.reg, &p).map_err(|e| e.message)?;
            let name = project_name(ctx, pid)?;
            ctx.check(
                "inventory.read",
                Some(&name),
                a.environment.as_deref(),
                None,
                None,
            )?;
            let mut reqs =
                aegis_core::graph::project_requirements(&ctx.reg, pid, a.environment.as_deref())
                    .map_err(|e| e.message)?;
            // a binding to a reference the session may not describe is reported as hidden
            for q in &mut reqs {
                if let Some(b) = q.bound.clone() {
                    let env = aegis_core::manifest::ref_environment(&b);
                    if ctx
                        .check(
                            "secret.describe",
                            Some(&name),
                            env.as_deref(),
                            None,
                            Some(&b),
                        )
                        .is_err()
                    {
                        q.bound = Some("(hidden by policy)".into());
                    }
                }
            }
            Ok(json!({"project": name, "environment": a.environment, "requirements": reqs}))
        }
        _ => Err("invalid arguments: give exactly one of `ref` or `project`".into()),
    }
}

fn project_name(ctx: &Ctx, pid: i64) -> Result<String, String> {
    aegis_core::ops::projects(&ctx.reg)
        .map_err(|e| e.message)?
        .into_iter()
        .find(|p| p.id == pid)
        .map(|p| p.name)
        .ok_or_else(|| "project not found".into())
}

fn validate(ctx: &Ctx, a: ValidateArgs) -> Result<Value, String> {
    let pid = aegis_core::ops::find_project(&ctx.reg, &a.project).map_err(|e| e.message)?;
    let p = aegis_core::ops::projects(&ctx.reg)
        .map_err(|e| e.message)?
        .into_iter()
        .find(|p| p.id == pid)
        .ok_or("project not found")?;
    ctx.check(
        "inventory.read",
        Some(&p.name),
        Some(&a.environment),
        None,
        None,
    )?;
    if !p.has_manifest {
        let reqs = aegis_core::graph::project_requirements(&ctx.reg, pid, Some(&a.environment))
            .map_err(|e| e.message)?;
        return Ok(
            json!({"project": p.name, "manifest": null, "note": "project has no aegis.yaml; showing inferred requirements", "requirements": reqs}),
        );
    }
    // the discovered manifest of this project (main worktree first; plain directories too)
    let path: String = ctx
        .reg
        .conn()
        .query_row(
            "SELECT f.path FROM files f LEFT JOIN worktrees w ON w.id=f.worktree_id
             WHERE f.project_id=?1 AND f.deleted=0 AND f.kind='aegis_manifest'
             ORDER BY COALESCE(w.is_main, 1) DESC, f.path LIMIT 1",
            [pid],
            |r| r.get(0),
        )
        .map_err(|_| "project manifest not found (run `aegis scan`)".to_string())?;
    let v = aegis_core::ops::validate(&ctx.reg, std::path::Path::new(&path), Some(&a.environment))
        .map_err(|e| e.message)?;
    // Literal values stay in the repository: report that a value is set, never the value.
    let entries: Vec<Value> = v
        .resolved
        .entries
        .iter()
        .map(|e| {
            let resolution = match &e.resolution {
                aegis_core::manifest::Resolution::Value { .. } => json!({"kind": "value", "set": true}),
                aegis_core::manifest::Resolution::Default { .. } => json!({"kind": "default", "set": true}),
                other => serde_json::to_value(other).unwrap_or(Value::Null),
            };
            json!({"key": e.key, "required": e.required, "value_type": e.value_type, "resolution": resolution, "origin": e.origin, "via_alias": e.via_alias})
        })
        .collect();
    Ok(
        json!({"project": p.name, "environment": v.resolved.environment, "ok": v.ok, "entries": entries, "issues": v.resolved.issues}),
    )
}

fn request_access(ctx: &Ctx, a: RequestArgs) -> Result<Value, String> {
    let env = a
        .environment
        .clone()
        .or_else(|| aegis_core::manifest::ref_environment(&a.target));
    let (svc, sec) = if a.target_kind == "service" {
        (Some(a.target.as_str()), None)
    } else {
        (None, Some(a.target.as_str()))
    };
    ctx.check("access.request", None, env.as_deref(), svc, sec)?;
    let r = session::request_access_for(
        &ctx.reg,
        &ctx.session,
        &a.target_kind,
        &a.target,
        &a.operation,
        a.service_operation.as_deref(),
        env.as_deref(),
        Some(&a.reason),
    )
    .map_err(|e| e.message)?;
    Ok(
        json!({"request": r, "next": format!("ask the administrator to run `aegis access approve {}`", r.id)}),
    )
}

fn access_status(ctx: &Ctx, a: StatusArgs) -> Result<Value, String> {
    match a.request_id {
        Some(id) => {
            let r = session::get_request(&ctx.reg, &id).map_err(|e| e.message)?;
            if r.session_id != ctx.session.id {
                return Err("not found".into());
            }
            Ok(json!({"request": r}))
        }
        None => Ok(
            json!({"requests": session::list_requests(&ctx.reg, Some(&ctx.session.id), None).map_err(|e| e.message)?, "session": {"id": ctx.session.id, "expires_at": ctx.session.expires_at, "scope": ctx.session.scope}}),
        ),
    }
}

fn service_status(ctx: &Ctx, name: &str, env: &str) -> Option<&'static str> {
    let d = session::authorize(
        &ctx.reg,
        &ctx.session,
        Request {
            operation: "service.invoke".into(),
            service: Some(name.into()),
            environment: Some(env.into()),
            ..Default::default()
        },
    )
    .ok()?;
    if d.allowed {
        Some("invocable")
    } else if d.requires_approval {
        Some("approval_required")
    } else {
        None
    }
}

fn services_list(ctx: &Ctx) -> Result<Value, String> {
    let all = aegis_core::services::list(&ctx.reg).map_err(|e| e.message)?;
    let out: Vec<Value> = all
        .iter()
        .filter_map(|m| service_status(ctx, &m.name, &m.environment).map(|st| json!({"name": m.name, "description": m.description, "environment": m.environment, "status": st, "operations": m.operations.keys().collect::<Vec<_>>()})))
        .collect();
    Ok(json!({"services": out}))
}

fn services_describe(ctx: &Ctx, name: &str) -> Result<Value, String> {
    let m =
        aegis_core::services::get(&ctx.reg, name).map_err(|_| "service not found".to_string())?;
    let st = service_status(ctx, &m.name, &m.environment).ok_or("service not found")?;
    let mut s = m.summary();
    s["status"] = json!(st);
    s["limits"] = serde_json::to_value(&m.limits).unwrap_or(Value::Null);
    Ok(s)
}

fn invoke(ctx: &Ctx, a: InvokeArgs) -> Result<Value, String> {
    let token = ctx.server.token.as_ref().ok_or("no session")?;
    let req = aegis_gateway::InvokeRequest {
        session_token: token.to_string(),
        service: a.service,
        operation: a.operation,
        path_params: a.path_params,
        query: a.query,
        headers: a.headers,
        body: a.body,
    };
    let resp = aegis_gateway::client::invoke(
        &ctx.server.socket,
        &req,
        std::time::Duration::from_secs(60),
    )?;
    if let Some(e) = &resp.error {
        let prefix = if e.code == "denied" || e.code == "forbidden_peer" {
            "denied: "
        } else {
            ""
        };
        return Err(format!("{prefix}{} ({})", e.message, e.code));
    }
    serde_json::to_value(resp).map_err(|_| "serialization error".into())
}
