//! HTTP-based adapters: GitHub, Cloudflare, OpenBao. Metadata and authorized reads where the
//! platform allows them, and pushes to declared destinations (ADR 0021): GitHub Actions
//! secrets and Cloudflare Worker secrets. Credentials come from environment variables
//! named in the provider config — they are never stored by AEGIS.

use super::{ItemMeta, ProviderConfig, infer_env};
use crate::error::{Code, Error, Result};
use crate::secret::SecretValue;
use zeroize::Zeroizing;

const MAX_BODY: usize = 8 * 1024 * 1024;

pub fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(std::time::Duration::from_secs(10))
        .user_agent(concat!("aegis/", env!("CARGO_PKG_VERSION")))
        .https_only(false) // validated per provider config (https, or http on loopback only)
        .build()
        .map_err(|_| Error::internal("cannot build HTTP client"))
}

fn token(cfg: &ProviderConfig) -> Result<Zeroizing<String>> {
    let var = cfg.token_env().unwrap_or("TOKEN");
    std::env::var(var).map(Zeroizing::new).map_err(|_| {
        Error::new(
            Code::Provider,
            format!("{}: credentials not available", cfg.kind()),
        )
        .with_hint(format!("export {var} in the environment that runs aegis"))
    })
}

async fn get_json(rb: reqwest::RequestBuilder, what: &str) -> Result<serde_json::Value> {
    let mut resp = rb.send().await.map_err(|e| {
        Error::new(
            Code::Provider,
            format!(
                "{what}: request failed ({})",
                if e.is_timeout() {
                    "timeout"
                } else if e.is_connect() {
                    "connect"
                } else {
                    "transport"
                }
            ),
        )
    })?;
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| Error::new(Code::Provider, format!("{what}: body read failed")))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY {
            return Err(Error::new(
                Code::Provider,
                format!("{what}: response too large"),
            ));
        }
    }
    if !status.is_success() {
        // Never surface upstream bodies (they may echo request data).
        return Err(Error::new(
            Code::Provider,
            format!("{what}: HTTP {}", status.as_u16()),
        ));
    }
    serde_json::from_slice(&body)
        .map_err(|_| Error::new(Code::Provider, format!("{what}: invalid JSON response")))
}

fn seg(s: &str) -> Result<&str> {
    if s.is_empty()
        || s.len() > 200
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(Error::invalid(format!("invalid identifier '{s}'")));
    }
    Ok(s)
}

// ---------------------------------------------------------------- GitHub

fn gh(cfg: &ProviderConfig) -> (String, String, Option<String>) {
    match cfg {
        ProviderConfig::Github {
            owner,
            repo,
            api_base,
            ..
        } => (
            api_base
                .clone()
                .unwrap_or_else(|| "https://api.github.com".into())
                .trim_end_matches('/')
                .to_string(),
            owner.clone(),
            repo.clone(),
        ),
        _ => unreachable!(),
    }
}

async fn gh_pages(
    c: &reqwest::Client,
    url: &str,
    tok: &str,
    field: &str,
) -> Result<Vec<serde_json::Value>> {
    let mut out = vec![];
    for page in 1..=20 {
        let v = get_json(
            c.get(format!("{url}?per_page=100&page={page}"))
                .bearer_auth(tok)
                .header("accept", "application/vnd.github+json")
                .header("x-github-api-version", "2022-11-28"),
            "github",
        )
        .await?;
        let items = v
            .get(field)
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let n = items.len();
        out.extend(items);
        if n < 100 {
            break;
        }
    }
    Ok(out)
}

pub async fn github_list(cfg: &ProviderConfig) -> Result<Vec<ItemMeta>> {
    let (base, owner, repo) = gh(cfg);
    let tok = token(cfg)?;
    let c = client()?;
    let owner = seg(&owner)?;
    let mut items = vec![];
    let scope = match &repo {
        Some(r) => format!("{base}/repos/{owner}/{}", seg(r)?),
        None => format!("{base}/orgs/{owner}"),
    };
    let meta = |name: &str,
                kind: &str,
                env: Option<String>,
                upd: Option<String>,
                readable: bool,
                ext: String| ItemMeta {
        external_id: ext,
        name: name.to_string(),
        item_kind: kind.to_string(),
        environment: env,
        value_readable: readable,
        updated_at: upd,
        detail: Some(if readable {
            "readable variable".into()
        } else {
            "write-only: GitHub never returns secret values".into()
        }),
    };
    for s in gh_pages(&c, &format!("{scope}/actions/secrets"), &tok, "secrets").await? {
        let n = s["name"].as_str().unwrap_or_default();
        items.push(meta(
            n,
            "actions-secret",
            None,
            s["updated_at"].as_str().map(str::to_string),
            false,
            format!("actions/secrets/{n}"),
        ));
    }
    for s in gh_pages(&c, &format!("{scope}/actions/variables"), &tok, "variables").await? {
        let n = s["name"].as_str().unwrap_or_default();
        // the variable *value* is deliberately not stored
        items.push(meta(
            n,
            "variable",
            None,
            s["updated_at"].as_str().map(str::to_string),
            true,
            format!("actions/variables/{n}"),
        ));
    }
    if repo.is_some() {
        for e in gh_pages(&c, &format!("{scope}/environments"), &tok, "environments").await? {
            let env = e["name"].as_str().unwrap_or_default().to_string();
            let envs = seg(&env)?.to_string();
            for s in gh_pages(
                &c,
                &format!("{scope}/environments/{envs}/secrets"),
                &tok,
                "secrets",
            )
            .await?
            {
                let n = s["name"].as_str().unwrap_or_default();
                items.push(meta(
                    n,
                    "environment-secret",
                    Some(crate::registry::model::normalize_env(&env)),
                    s["updated_at"].as_str().map(str::to_string),
                    false,
                    format!("environments/{env}/secrets/{n}"),
                ));
            }
            for s in gh_pages(
                &c,
                &format!("{scope}/environments/{envs}/variables"),
                &tok,
                "variables",
            )
            .await?
            {
                let n = s["name"].as_str().unwrap_or_default();
                items.push(meta(
                    n,
                    "variable",
                    Some(crate::registry::model::normalize_env(&env)),
                    s["updated_at"].as_str().map(str::to_string),
                    true,
                    format!("environments/{env}/variables/{n}"),
                ));
            }
        }
    }
    Ok(items)
}

pub async fn github_read(cfg: &ProviderConfig, external_id: &str) -> Result<SecretValue> {
    if external_id.contains("/secrets/") {
        return Err(Error::unsupported(
            "GitHub Actions secrets are write-only: their values cannot be retrieved through the API",
        ));
    }
    let (base, owner, repo) = gh(cfg);
    let repo = repo
        .ok_or_else(|| Error::unsupported("variable reads require a repository-scoped provider"))?;
    let parts: Vec<&str> = external_id.split('/').collect();
    let url = match parts.as_slice() {
        ["actions", "variables", n] => format!(
            "{base}/repos/{}/{}/actions/variables/{}",
            seg(&owner)?,
            seg(&repo)?,
            seg(n)?
        ),
        ["environments", e, "variables", n] => format!(
            "{base}/repos/{}/{}/environments/{}/variables/{}",
            seg(&owner)?,
            seg(&repo)?,
            seg(e)?,
            seg(n)?
        ),
        _ => return Err(Error::invalid("unknown GitHub item")),
    };
    let tok = token(cfg)?;
    let v = get_json(
        client()?
            .get(url)
            .bearer_auth(&*tok)
            .header("accept", "application/vnd.github+json"),
        "github",
    )
    .await?;
    Ok(SecretValue::from_str_value(
        v["value"].as_str().unwrap_or_default(),
    ))
}

// ---------------------------------------------------------------- Cloudflare

pub async fn cloudflare_list(cfg: &ProviderConfig) -> Result<Vec<ItemMeta>> {
    let ProviderConfig::Cloudflare {
        account_id,
        api_base,
        scripts,
        ..
    } = cfg
    else {
        unreachable!()
    };
    let base = api_base
        .clone()
        .unwrap_or_else(|| "https://api.cloudflare.com/client/v4".into())
        .trim_end_matches('/')
        .to_string();
    let tok = token(cfg)?;
    let c = client()?;
    let acct = seg(account_id)?;
    let list = get_json(
        c.get(format!("{base}/accounts/{acct}/workers/scripts"))
            .bearer_auth(&*tok),
        "cloudflare",
    )
    .await?;
    let mut names: Vec<String> = list["result"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s["id"].as_str().map(str::to_string))
        .collect();
    if !scripts.is_empty() {
        names.retain(|n| scripts.contains(n));
    }
    let mut items = vec![];
    for script in names {
        let s = seg(&script)?;
        let env = infer_env(s);
        let secrets = get_json(
            c.get(format!(
                "{base}/accounts/{acct}/workers/scripts/{s}/secrets"
            ))
            .bearer_auth(&*tok),
            "cloudflare",
        )
        .await?;
        for sec in secrets["result"].as_array().cloned().unwrap_or_default() {
            let n = sec["name"].as_str().unwrap_or_default();
            items.push(ItemMeta {
                external_id: format!("{s}/secrets/{n}"),
                name: n.into(),
                item_kind: "worker-secret".into(),
                environment: env.clone(),
                value_readable: false,
                updated_at: None,
                detail: Some(format!("worker {s}; write-only")),
            });
        }
        let settings = get_json(
            c.get(format!(
                "{base}/accounts/{acct}/workers/scripts/{s}/settings"
            ))
            .bearer_auth(&*tok),
            "cloudflare",
        )
        .await?;
        for b in settings["result"]["bindings"]
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            let n = b["name"].as_str().unwrap_or_default();
            let t = b["type"].as_str().unwrap_or("binding");
            if t == "secret_text" {
                continue; // already listed above
            }
            items.push(ItemMeta {
                external_id: format!("{s}/bindings/{n}"),
                name: n.into(),
                item_kind: if t == "plain_text" {
                    "variable".into()
                } else {
                    "binding".into()
                },
                environment: env.clone(),
                value_readable: false,
                updated_at: None,
                detail: Some(format!("worker {s}; {t}")),
            });
        }
    }
    Ok(items)
}

// ---------------------------------------------------------------- OpenBao

fn bao(cfg: &ProviderConfig) -> (String, String, String, Option<String>) {
    match cfg {
        ProviderConfig::Openbao {
            address,
            mount,
            path_prefix,
            namespace,
            ..
        } => (
            address.trim_end_matches('/').to_string(),
            mount.clone(),
            path_prefix.trim_matches('/').to_string(),
            namespace.clone(),
        ),
        _ => unreachable!(),
    }
}

fn bao_path_ok(p: &str) -> bool {
    !p.contains("..")
        && p.split('/').all(|s| {
            s.is_empty()
                || s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

fn bao_req(
    c: &reqwest::Client,
    method: reqwest::Method,
    url: String,
    tok: &str,
    ns: &Option<String>,
) -> reqwest::RequestBuilder {
    let mut rb = c.request(method, url).header("x-vault-token", tok);
    if let Some(n) = ns {
        rb = rb.header("x-vault-namespace", n);
    }
    rb
}

pub async fn openbao_list(cfg: &ProviderConfig) -> Result<Vec<ItemMeta>> {
    let (addr, mount, prefix, ns) = bao(cfg);
    if !bao_path_ok(&mount) || !bao_path_ok(&prefix) {
        return Err(Error::invalid("invalid OpenBao mount or path"));
    }
    let tok = token(cfg)?;
    let c = client()?;
    let mut out = vec![];
    let mut stack = vec![prefix.clone()];
    let mut visited = 0;
    while let Some(dir) = stack.pop() {
        visited += 1;
        if visited > 200 || out.len() > 2000 {
            break;
        }
        let url = format!("{addr}/v1/{mount}/metadata/{dir}?list=true");
        let v = get_json(bao_req(&c, reqwest::Method::GET, url, &tok, &ns), "openbao").await?;
        for k in v["data"]["keys"].as_array().cloned().unwrap_or_default() {
            let k = k.as_str().unwrap_or_default();
            if !bao_path_ok(k) {
                continue;
            }
            let full = if dir.is_empty() {
                k.to_string()
            } else {
                format!("{dir}/{k}")
            };
            if let Some(d) = full.strip_suffix('/') {
                stack.push(d.to_string());
            } else {
                out.push(ItemMeta {
                    external_id: full.clone(),
                    name: full.rsplit('/').next().unwrap_or(&full).to_string(),
                    item_kind: "kv-secret".into(),
                    environment: infer_env(&full),
                    value_readable: true,
                    updated_at: None,
                    detail: Some(format!("{mount}/{full}")),
                });
            }
        }
    }
    Ok(out)
}

/// `external_id` = `path` or `path#key`.
pub async fn openbao_read(cfg: &ProviderConfig, external_id: &str) -> Result<SecretValue> {
    let (addr, mount, _, ns) = bao(cfg);
    let (path, key) = match external_id.split_once('#') {
        Some((p, k)) => (p, Some(k)),
        None => (external_id, None),
    };
    if !bao_path_ok(path) || !bao_path_ok(&mount) {
        return Err(Error::invalid("invalid OpenBao path"));
    }
    let tok = token(cfg)?;
    let v = get_json(
        bao_req(
            &client()?,
            reqwest::Method::GET,
            format!("{addr}/v1/{mount}/data/{path}"),
            &tok,
            &ns,
        ),
        "openbao",
    )
    .await?;
    let data = v["data"]["data"].as_object().cloned().unwrap_or_default();
    let val = match key {
        Some(k) => data
            .get(k)
            .cloned()
            .ok_or_else(|| Error::not_found(format!("key {k} not found at {path}")))?,
        None if data.len() == 1 => data.values().next().cloned().unwrap_or_default(),
        None => {
            return Err(Error::invalid(format!(
                "{path} has several keys; use {path}#<key>"
            )));
        }
    };
    Ok(match val {
        serde_json::Value::String(s) => SecretValue::from_str_value(&s),
        other => SecretValue::new(serde_json::to_vec(&other)?),
    })
}

#[derive(Debug, serde::Serialize)]
pub struct Lease {
    pub lease_id: String,
    pub lease_duration: i64,
    pub renewable: bool,
}

/// Obtain dynamic credentials from a secrets engine path (e.g. `database/creds/readonly`).
pub async fn openbao_dynamic(cfg: &ProviderConfig, path: &str) -> Result<(Lease, SecretValue)> {
    let (addr, _, _, ns) = bao(cfg);
    if !bao_path_ok(path) {
        return Err(Error::invalid("invalid path"));
    }
    let tok = token(cfg)?;
    let v = get_json(
        bao_req(
            &client()?,
            reqwest::Method::GET,
            format!("{addr}/v1/{path}"),
            &tok,
            &ns,
        ),
        "openbao",
    )
    .await?;
    let lease = Lease {
        lease_id: v["lease_id"].as_str().unwrap_or_default().to_string(),
        lease_duration: v["lease_duration"].as_i64().unwrap_or(0),
        renewable: v["renewable"].as_bool().unwrap_or(false),
    };
    if lease.lease_id.is_empty() {
        return Err(Error::new(Code::Provider, "openbao: response has no lease"));
    }
    Ok((lease, SecretValue::new(serde_json::to_vec(&v["data"])?)))
}

pub async fn openbao_revoke(cfg: &ProviderConfig, lease_id: &str) -> Result<()> {
    let (addr, _, _, ns) = bao(cfg);
    if !lease_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
        || lease_id.contains("..")
    {
        return Err(Error::invalid("invalid lease id"));
    }
    let tok = token(cfg)?;
    let resp = bao_req(
        &client()?,
        reqwest::Method::PUT,
        format!("{addr}/v1/sys/leases/revoke"),
        &tok,
        &ns,
    )
    .json(&serde_json::json!({ "lease_id": lease_id }))
    .send()
    .await
    .map_err(|_| Error::new(Code::Provider, "openbao: revoke request failed"))?;
    if !resp.status().is_success() {
        return Err(Error::new(
            Code::Provider,
            format!("openbao: revoke HTTP {}", resp.status().as_u16()),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- destinations (ADR 0021)

/// Send a request; return the status and body (bounded). Never surfaces upstream bodies in
/// errors.
async fn send(rb: reqwest::RequestBuilder, what: &str) -> Result<(u16, Vec<u8>)> {
    let mut resp = rb.send().await.map_err(|e| {
        Error::new(
            Code::Provider,
            format!(
                "{what}: request failed ({})",
                if e.is_timeout() {
                    "timeout"
                } else if e.is_connect() {
                    "connect"
                } else {
                    "transport"
                }
            ),
        )
    })?;
    let status = resp.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| Error::new(Code::Provider, format!("{what}: body read failed")))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY {
            return Err(Error::new(
                Code::Provider,
                format!("{what}: response too large"),
            ));
        }
    }
    Ok((status, body))
}

fn http_err(what: &str, status: u16) -> Error {
    Error::new(Code::Provider, format!("{what}: HTTP {status}"))
}

/// Secret names GitHub and Cloudflare accept: letters, digits, underscore.
fn secret_name(n: &str) -> Result<&str> {
    if n.is_empty()
        || n.len() > 200
        || n.starts_with(|c: char| c.is_ascii_digit())
        || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(Error::invalid(format!(
            "invalid secret name '{n}': letters, digits and _ only, not starting with a digit"
        )));
    }
    Ok(n)
}

/// `actions/secrets/NAME` or `environments/ENV/secrets/NAME` → (collection URL, name).
/// Repository scope only: organization secrets also carry a visibility list, which AEGIS
/// does not manage.
fn gh_secret_url(cfg: &ProviderConfig, item: &str) -> Result<(String, String)> {
    let (base, owner, repo) = gh(cfg);
    let repo = repo.ok_or_else(|| {
        Error::unsupported(
            "pushing to organization secrets is not supported; add a provider with `repo` set",
        )
    })?;
    let scope = format!("{base}/repos/{}/{}", seg(&owner)?, seg(&repo)?);
    let parts: Vec<&str> = item.split('/').collect();
    match parts.as_slice() {
        ["actions", "secrets", n] => Ok((
            format!("{scope}/actions/secrets"),
            secret_name(n)?.to_string(),
        )),
        ["environments", env, "secrets", n] => Ok((
            format!("{scope}/environments/{}/secrets", seg(env)?),
            secret_name(n)?.to_string(),
        )),
        _ => Err(Error::invalid(
            "GitHub destinations look like actions/secrets/NAME or environments/ENV/secrets/NAME",
        )),
    }
}

fn gh_req(
    c: &reqwest::Client,
    m: reqwest::Method,
    url: String,
    tok: &str,
) -> reqwest::RequestBuilder {
    c.request(m, url)
        .bearer_auth(tok)
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28")
}

/// Whether a GitHub Actions secret exists, and when it was last updated. GitHub never
/// returns its value.
pub async fn github_secret_state(
    cfg: &ProviderConfig,
    item: &str,
) -> Result<Option<Option<String>>> {
    let (coll, name) = gh_secret_url(cfg, item)?;
    let tok = token(cfg)?;
    let (st, body) = send(
        gh_req(
            &client()?,
            reqwest::Method::GET,
            format!("{coll}/{name}"),
            &tok,
        ),
        "github",
    )
    .await?;
    match st {
        200 => Ok(Some(
            serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["updated_at"].as_str().map(str::to_string)),
        )),
        404 => Ok(None),
        s => Err(http_err("github", s)),
    }
}

/// Encrypt `value` to the repository (or environment) public key with a libsodium sealed
/// box and store it. GitHub decrypts it only inside Actions runs.
pub async fn github_secret_write(
    cfg: &ProviderConfig,
    item: &str,
    value: &SecretValue,
) -> Result<()> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let text = value.expose_str().ok_or_else(|| {
        Error::unsupported("GitHub secrets hold text: binary values cannot be pushed there")
    })?;
    let (coll, name) = gh_secret_url(cfg, item)?;
    let tok = token(cfg)?;
    let c = client()?;
    let key = get_json(
        gh_req(&c, reqwest::Method::GET, format!("{coll}/public-key"), &tok),
        "github",
    )
    .await?;
    let key_id = key["key_id"]
        .as_str()
        .ok_or_else(|| Error::new(Code::Provider, "github: no public key id"))?;
    let raw = key["key"]
        .as_str()
        .and_then(|k| b64.decode(k).ok())
        .and_then(|k| <[u8; 32]>::try_from(k.as_slice()).ok())
        .ok_or_else(|| Error::new(Code::Provider, "github: invalid public key"))?;
    let sealed = crypto_box::PublicKey::from_bytes(raw)
        .seal(&mut crypto_box::aead::OsRng, text.as_bytes())
        .map_err(|_| Error::internal("cannot encrypt for GitHub"))?;
    let body = serde_json::json!({"encrypted_value": b64.encode(sealed), "key_id": key_id});
    let (st, _) = send(
        gh_req(&c, reqwest::Method::PUT, format!("{coll}/{name}"), &tok).json(&body),
        "github",
    )
    .await?;
    match st {
        201 | 204 => Ok(()),
        s => Err(http_err("github", s)),
    }
}

/// `SCRIPT/secrets/NAME` → (secrets collection URL, name).
fn cf_secret_url(cfg: &ProviderConfig, item: &str) -> Result<(String, String)> {
    let ProviderConfig::Cloudflare {
        account_id,
        api_base,
        ..
    } = cfg
    else {
        unreachable!()
    };
    let base = api_base
        .clone()
        .unwrap_or_else(|| "https://api.cloudflare.com/client/v4".into())
        .trim_end_matches('/')
        .to_string();
    match item.split('/').collect::<Vec<_>>().as_slice() {
        [script, "secrets", n] => Ok((
            format!(
                "{base}/accounts/{}/workers/scripts/{}/secrets",
                seg(account_id)?,
                seg(script)?
            ),
            secret_name(n)?.to_string(),
        )),
        _ => Err(Error::invalid(
            "Cloudflare destinations look like SCRIPT/secrets/NAME",
        )),
    }
}

/// Whether a Worker secret exists. Cloudflare never returns its value.
pub async fn cloudflare_secret_state(
    cfg: &ProviderConfig,
    item: &str,
) -> Result<Option<Option<String>>> {
    let (coll, name) = cf_secret_url(cfg, item)?;
    let tok = token(cfg)?;
    let (st, _) = send(
        client()?.get(format!("{coll}/{name}")).bearer_auth(&*tok),
        "cloudflare",
    )
    .await?;
    match st {
        200 => Ok(Some(None)),
        404 => Ok(None),
        s => Err(http_err("cloudflare", s)),
    }
}

/// Create or replace a Worker secret (`secret_text`).
pub async fn cloudflare_secret_write(
    cfg: &ProviderConfig,
    item: &str,
    value: &SecretValue,
) -> Result<()> {
    let text = value.expose_str().ok_or_else(|| {
        Error::unsupported(
            "Cloudflare Worker secrets hold text: binary values cannot be pushed there",
        )
    })?;
    let (coll, name) = cf_secret_url(cfg, item)?;
    let tok = token(cfg)?;
    let body = Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({"name": name, "text": text, "type": "secret_text"}))
            .map_err(|_| Error::internal("cannot encode request"))?,
    );
    let (st, _) = send(
        client()?
            .put(coll)
            .bearer_auth(&*tok)
            .header("content-type", "application/json")
            .body(body.to_vec()),
        "cloudflare",
    )
    .await?;
    match st {
        200 | 201 => Ok(()),
        s => Err(http_err("cloudflare", s)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::{Response, start};
    use super::*;
    use serde_json::json;

    // Tests set process env vars; run them in one test to avoid races.
    #[tokio::test]
    async fn provider_contracts_with_mocks() {
        unsafe {
            std::env::set_var("AEGIS_TEST_GH", "gh-test-token");
            std::env::set_var("AEGIS_TEST_CF", "cf-test-token");
            std::env::set_var("AEGIS_TEST_BAO", "bao-test-token");
        }
        // GitHub
        let srv = start(|r| {
            assert_eq!(r.header("authorization"), Some("Bearer gh-test-token"));
            let p = r.path.split('?').next().unwrap().to_string();
            match p.as_str() {
                "/repos/acme/api/actions/secrets" => Response::json(
                    200,
                    json!({"total_count":1,"secrets":[{"name":"NPM_TOKEN","updated_at":"2026-01-01T00:00:00Z"}]}),
                ),
                "/repos/acme/api/actions/variables" => Response::json(
                    200,
                    json!({"variables":[{"name":"REGION","value":"eu-west-1"}]}),
                ),
                "/repos/acme/api/environments" => {
                    Response::json(200, json!({"environments":[{"name":"production"}]}))
                }
                "/repos/acme/api/environments/production/secrets" => {
                    Response::json(200, json!({"secrets":[{"name":"DEPLOY_KEY"}]}))
                }
                "/repos/acme/api/environments/production/variables" => {
                    Response::json(200, json!({"variables":[]}))
                }
                "/repos/acme/api/actions/variables/REGION" => {
                    Response::json(200, json!({"name":"REGION","value":"eu-west-1"}))
                }
                _ => Response::json(404, json!({})),
            }
        });
        let cfg = ProviderConfig::Github {
            owner: "acme".into(),
            repo: Some("api".into()),
            api_base: Some(srv.url()),
            token_env: Some("AEGIS_TEST_GH".into()),
        };
        let items = github_list(&cfg).await.unwrap();
        let names: Vec<_> = items
            .iter()
            .map(|i| (i.name.as_str(), i.value_readable))
            .collect();
        assert_eq!(
            names,
            vec![
                ("NPM_TOKEN", false),
                ("REGION", true),
                ("DEPLOY_KEY", false)
            ]
        );
        assert_eq!(items[2].environment.as_deref(), Some("production"));
        assert!(
            !format!("{items:?}").contains("eu-west-1"),
            "variable values must not be stored as metadata"
        );
        assert!(
            github_read(&cfg, "actions/secrets/NPM_TOKEN")
                .await
                .unwrap_err()
                .message
                .contains("write-only")
        );
        assert_eq!(
            github_read(&cfg, "actions/variables/REGION")
                .await
                .unwrap()
                .expose(),
            b"eu-west-1"
        );

        // Cloudflare
        let cf = start(|r| {
            assert_eq!(r.header("authorization"), Some("Bearer cf-test-token"));
            match r.path.as_str() {
                "/accounts/acc1/workers/scripts" => {
                    Response::json(200, json!({"success":true,"result":[{"id":"edge-prod"}]}))
                }
                "/accounts/acc1/workers/scripts/edge-prod/secrets" => Response::json(
                    200,
                    json!({"result":[{"name":"STRIPE_KEY","type":"secret_text"}]}),
                ),
                "/accounts/acc1/workers/scripts/edge-prod/settings" => Response::json(
                    200,
                    json!({"result":{"bindings":[
                    {"name":"STRIPE_KEY","type":"secret_text"},{"name":"CACHE","type":"kv_namespace","namespace_id":"x"},{"name":"API_BASE","type":"plain_text","text":"https://x"}]}}),
                ),
                _ => Response::json(404, json!({})),
            }
        });
        let cfg = ProviderConfig::Cloudflare {
            account_id: "acc1".into(),
            api_base: Some(cf.url()),
            token_env: Some("AEGIS_TEST_CF".into()),
            scripts: vec![],
        };
        let items = cloudflare_list(&cfg).await.unwrap();
        assert_eq!(
            items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            vec!["STRIPE_KEY", "CACHE", "API_BASE"]
        );
        assert!(items.iter().all(|i| !i.value_readable));
        assert_eq!(items[0].environment.as_deref(), Some("production"));

        // OpenBao
        let b = start(|r| {
            assert_eq!(r.header("x-vault-token"), Some("bao-test-token"));
            match (r.method.as_str(), r.path.as_str()) {
                ("GET", "/v1/secret/metadata/apps?list=true") => {
                    Response::json(200, json!({"data":{"keys":["dev/","shared-key"]}}))
                }
                ("GET", "/v1/secret/metadata/apps/dev?list=true") => {
                    Response::json(200, json!({"data":{"keys":["db"]}}))
                }
                ("GET", "/v1/secret/data/apps/dev/db") => Response::json(
                    200,
                    json!({"data":{"data":{"password":"AEGIS-CANARY-bao00001","user":"app"}}}),
                ),
                ("GET", "/v1/database/creds/readonly") => Response::json(
                    200,
                    json!({"lease_id":"database/creds/readonly/abc","lease_duration":3600,"renewable":true,"data":{"username":"v-1","password":"p"}}),
                ),
                ("PUT", "/v1/sys/leases/revoke") => Response {
                    status: 204,
                    headers: vec![],
                    body: vec![],
                },
                _ => Response::json(404, json!({})),
            }
        });
        let cfg = ProviderConfig::Openbao {
            address: b.url(),
            mount: "secret".into(),
            path_prefix: "apps".into(),
            token_env: Some("AEGIS_TEST_BAO".into()),
            namespace: None,
        };
        let items = openbao_list(&cfg).await.unwrap();
        let mut ids: Vec<_> = items.iter().map(|i| i.external_id.clone()).collect();
        ids.sort();
        assert_eq!(ids, vec!["apps/dev/db", "apps/shared-key"]);
        assert_eq!(
            openbao_read(&cfg, "apps/dev/db#password")
                .await
                .unwrap()
                .expose(),
            b"AEGIS-CANARY-bao00001"
        );
        assert!(openbao_read(&cfg, "apps/dev/db").await.is_err()); // ambiguous key
        assert!(openbao_read(&cfg, "apps/../sys").await.is_err());
        let (lease, _) = openbao_dynamic(&cfg, "database/creds/readonly")
            .await
            .unwrap();
        assert_eq!(lease.lease_duration, 3600);
        openbao_revoke(&cfg, &lease.lease_id).await.unwrap();
        assert!(b.requests().iter().any(|r| r.method == "PUT"
            && String::from_utf8_lossy(&r.body).contains("database/creds/readonly/abc")));

        // Upstream errors never echo bodies
        let e =
            start(|_| Response::json(401, json!({"message":"AEGIS-CANARY-err000001 bad creds"})));
        let cfg = ProviderConfig::Github {
            owner: "acme".into(),
            repo: Some("api".into()),
            api_base: Some(e.url()),
            token_env: Some("AEGIS_TEST_GH".into()),
        };
        let err = github_list(&cfg).await.unwrap_err();
        assert!(!err.message.contains("CANARY"));
        assert_eq!(err.message, "github: HTTP 401");
    }
}
