//! `aegis owner`: the owner's side of the owner plane (ADR 0019), and the custodian's key
//! enrollment.
//!
//! The presence key is handled by `aegis-presence` (macOS, Secure Enclave): this binary
//! never sees the private key. It hands the helper the challenge and the custodian's
//! description of the request; the helper asks for Touch ID and returns the signature.

use crate::cli::OwnerCmd;
use crate::setup::{custodian_command, exe, require_custodian};
use aegis_core::Result;
use aegis_core::audit::{self, Actor};
use aegis_core::error::{Code, Error};
use aegis_core::owner::{self, KeyKind};
use aegis_core::owner_api::{Req, ValuePurpose};
use aegis_core::registry::Registry;
use aegis_gateway::client::OwnerClient;
use base64::Engine;
use serde_json::json;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn key_file() -> Result<PathBuf> {
    aegis_core::owner_client::key_file().map_err(|m| Error::new(Code::Io, m))
}

fn owner_socket() -> PathBuf {
    aegis_core::owner_client::owner_socket()
}

/// The presence helper: `AEGIS_PRESENCE_HELPER`, or `aegis-presence` next to this binary.
fn helper() -> Result<PathBuf> {
    aegis_core::owner_client::presence_helper(exe().ok().as_deref()).ok_or_else(|| {
        Error::new(
            Code::Unsupported,
            "the presence helper (aegis-presence) is not installed next to aegis",
        )
        .with_hint(
            "the macOS release archive ships it; presence keys need a Mac with a Secure Enclave",
        )
    })
}

/// Sign through the helper, which prompts for Touch ID with `summary` as the reason.
fn sign(message: &str, summary: &str) -> std::result::Result<String, String> {
    let h = helper().map_err(|e| e.message)?;
    let key = key_file().map_err(|e| e.message)?;
    aegis_core::owner_client::helper_sign(&h, &key, message, summary)
}

fn client() -> Result<OwnerClient> {
    let s = owner_socket();
    if !s.exists() {
        return Err(Error::new(
            Code::NotInitialized,
            format!("no owner plane at {}", s.display()),
        )
        .with_hint("sudo aegis isolation setup --apply (it serves the owner plane for you)"));
    }
    let mut c = OwnerClient::new(s);
    c.login(&sign).map_err(Error::denied)?;
    Ok(c)
}

fn plane_err(m: String) -> Error {
    Error::new(Code::Denied, m)
}

pub fn cmd_owner(json_out: bool, c: OwnerCmd) -> Result<i32> {
    let emit = |v: serde_json::Value, human: &dyn Fn()| {
        if json_out {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        } else {
            human();
        }
    };
    match c {
        OwnerCmd::Init { label } => {
            aegis_core::admin::require_human("aegis owner init")?;
            require_custodian()?;
            let key = key_file()?;
            if key.exists() {
                return Err(Error::conflict(format!("{} already exists", key.display()))
                    .with_hint("revoke the old key with `aegis admin owner revoke <id>` and remove the file to start over"));
            }
            let out = Command::new(helper()?)
                .arg("create")
                .arg(&key)
                .output()
                .map_err(|e| {
                    Error::new(
                        Code::Io,
                        format!("cannot run the presence helper: {}", e.kind()),
                    )
                })?;
            if !out.status.success() {
                return Err(Error::new(
                    Code::Io,
                    format!(
                        "presence helper: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                ));
            }
            let public = String::from_utf8_lossy(&out.stdout).trim().to_string();
            eprintln!(
                "presence key created in {}; enrolling it with the custodian (sudo)",
                key.display()
            );
            let mut cmd = custodian_command(&crate::setup::custodian_bin()?);
            cmd.args([
                "owner",
                "register",
                "--public-key",
                &public,
                "--kind",
                "secure_enclave",
            ]);
            if let Some(l) = &label {
                cmd.args(["--label", l]);
            }
            let st = cmd
                .status()
                .map_err(|e| Error::new(Code::Io, format!("cannot run sudo: {e}")))?;
            if !st.success() {
                return Err(Error::new(Code::Io, "enrollment failed").with_hint(format!(
                    "enroll it yourself: aegis admin owner register --public-key {public}"
                )));
            }
            emit(
                json!({"key_file": key, "public_key": public, "enrolled": true}),
                &|| println!("enrolled; `aegis owner status` checks the owner plane"),
            );
        }
        OwnerCmd::Register {
            public_key,
            kind,
            label,
        } => {
            aegis_core::admin::require_human("aegis owner register")?;
            let kind = KeyKind::parse(&kind)
                .ok_or_else(|| Error::invalid("kind must be secure_enclave or software"))?;
            let home = aegis_core::paths::AegisHome::resolve(None)?;
            let reg = Registry::open(&home)?;
            let k = owner::enroll(&reg, &public_key, kind, label.as_deref())?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "owner.key.enroll",
                Some(&k.id),
                "ok",
                json!({"kind": k.kind}),
            );
            if kind == KeyKind::Software {
                eprintln!(
                    "warning: a software key proves nothing about presence; use it for tests only"
                );
            }
            emit(serde_json::to_value(&k).unwrap_or_default(), &|| {
                println!("enrolled owner key {} ({})", k.id, k.kind)
            });
        }
        OwnerCmd::Keys => {
            let home = aegis_core::paths::AegisHome::resolve(None)?;
            let reg = Registry::open_read_only(&home)?;
            let k = owner::keys(&reg)?;
            emit(serde_json::to_value(&k).unwrap_or_default(), &|| {
                for x in &k {
                    println!(
                        "{}  {}  {}  {}",
                        x.id,
                        x.kind,
                        x.enrolled_at,
                        if x.revoked_at.is_some() {
                            "revoked"
                        } else {
                            "active"
                        }
                    );
                }
            });
        }
        OwnerCmd::Revoke { id } => {
            aegis_core::admin::require_human("aegis owner revoke")?;
            let home = aegis_core::paths::AegisHome::resolve(None)?;
            let reg = Registry::open(&home)?;
            owner::revoke_key(&reg, &id)?;
            let _ = audit::record(
                &reg,
                &Actor::human(),
                "owner.key.revoke",
                Some(&id),
                "ok",
                json!({}),
            );
            emit(json!({"revoked": id}), &|| println!("revoked {id}"));
        }
        OwnerCmd::Status => {
            let s = owner_socket();
            let hello = if s.exists() {
                OwnerClient::new(&s).hello().map_err(plane_err)?
            } else {
                json!({"owner_plane": false})
            };
            let key = key_file()?;
            let v = json!({
                "socket": s,
                "plane": hello,
                "key_file": key,
                "key_file_present": key.exists(),
                "helper": helper().ok(),
            });
            emit(v.clone(), &|| {
                println!(
                    "owner plane: {}",
                    if hello["owner_plane"] == true {
                        s.display().to_string()
                    } else {
                        "not available".into()
                    }
                );
                println!("enrolled presence keys: {}", hello["presence_keys"]);
                println!(
                    "presence key file: {}",
                    if key.exists() {
                        key.display().to_string()
                    } else {
                        "none (aegis owner init)".into()
                    }
                );
            });
        }
        OwnerCmd::Reveal {
            reference,
            at_version,
        } => {
            aegis_core::admin::require_human("aegis owner reveal")?;
            if !std::io::stdout().is_terminal() || json_out {
                return Err(Error::denied("`owner reveal` prints only to a terminal")
                    .with_hint("use `aegis owner copy`"));
            }
            let c = client()?;
            let v = c
                .call(
                    Req::SecretValue {
                        reference,
                        version: at_version,
                        purpose: ValuePurpose::Reveal,
                    },
                    &sign,
                )
                .map_err(plane_err)?;
            let bytes = zeroize::Zeroizing::new(
                B64.decode(v["value_b64"].as_str().unwrap_or(""))
                    .map_err(|_| Error::internal("bad value encoding"))?,
            );
            let text = std::str::from_utf8(&bytes)
                .ok()
                .filter(|s| !s.contains('\0'))
                .ok_or_else(|| Error::invalid("binary values are not printed"))?;
            let mut out = std::io::stdout().lock();
            out.write_all(text.as_bytes())?;
            if !text.ends_with('\n') {
                out.write_all(b"\n")?;
            }
        }
        OwnerCmd::Copy {
            reference,
            at_version,
            clear_after,
        } => {
            aegis_core::admin::require_human("aegis owner copy")?;
            let c = client()?;
            let v = c
                .call(
                    Req::SecretValue {
                        reference: reference.clone(),
                        version: at_version,
                        purpose: ValuePurpose::Copy,
                    },
                    &sign,
                )
                .map_err(plane_err)?;
            let value = aegis_core::secret::SecretValue::new(
                B64.decode(v["value_b64"].as_str().unwrap_or(""))
                    .map_err(|_| Error::internal("bad value encoding"))?,
            );
            let copied =
                aegis_core::clipboard::copy(&value, std::time::Duration::from_secs(clear_after))?;
            drop(value);
            eprintln!(
                "copied {reference}; the clipboard is cleared in {clear_after}s (Ctrl-C clears it now)"
            );
            let outcome = copied.wait_and_clear(crate::interrupted)?;
            emit(json!({"ref": reference, "clipboard": outcome}), &|| {
                println!("clipboard {outcome:?}")
            });
        }
        OwnerCmd::Put {
            reference,
            secret_type,
            from_file,
            description,
        } => {
            aegis_core::admin::require_human("aegis owner put")?;
            let ty = secret_type
                .as_deref()
                .map(|t| {
                    aegis_core::secret_type::SecretType::parse(t)
                        .ok_or_else(|| Error::invalid(format!("unknown type '{t}'")))
                })
                .transpose()?
                .unwrap_or_default();
            let bytes = match from_file {
                Some(p) => {
                    let mut f = aegis_core::paths::open_nofollow(&p)
                        .map_err(|e| aegis_core::error::io_ctx(e, "cannot open", &p))?;
                    let mut b = zeroize::Zeroizing::new(Vec::new());
                    (&mut f).take(ty.max_len() as u64 + 1).read_to_end(&mut b)?;
                    b
                }
                None => {
                    if !std::io::stdin().is_terminal() {
                        let mut b = zeroize::Zeroizing::new(Vec::new());
                        std::io::stdin()
                            .take(ty.max_len() as u64 + 1)
                            .read_to_end(&mut b)?;
                        if !ty.is_file_like() && b.last() == Some(&b'\n') {
                            b.pop();
                        }
                        b
                    } else {
                        let v = zeroize::Zeroizing::new(
                            rpassword::prompt_password(format!("Value for {reference}: "))
                                .map_err(|e| {
                                    Error::new(
                                        Code::Io,
                                        format!("cannot read from terminal: {}", e.kind()),
                                    )
                                })?,
                        );
                        zeroize::Zeroizing::new(v.as_bytes().to_vec())
                    }
                }
            };
            let c = client()?;
            let v = c
                .call(
                    Req::SecretPut {
                        reference,
                        secret_type: secret_type.clone(),
                        value_b64: B64.encode(&*bytes),
                        description,
                    },
                    &sign,
                )
                .map_err(plane_err)?;
            emit(v.clone(), &|| {
                println!(
                    "stored {} (version {})",
                    v["ref"].as_str().unwrap_or(""),
                    v["version"]
                )
            });
        }
        OwnerCmd::Run {
            profile,
            project,
            env,
            manifest,
        } => {
            aegis_core::admin::require_human("aegis owner run")?;
            let (project, environment) = run_target(&profile, project, env, manifest)?;
            let c = client()?;
            let mut v = c
                .call(
                    Req::ProfileRun {
                        project: project.clone(),
                        profile,
                        environment: environment.clone(),
                    },
                    &sign,
                )
                .map_err(plane_err)?;
            if let Some(d) = v["directory"].as_str() {
                std::env::set_current_dir(d)
                    .map_err(|e| aegis_core::error::io_ctx(e, "cannot enter", Path::new(d)))?;
            }
            let command: Vec<String> =
                serde_json::from_value(v["command"].take()).unwrap_or_default();
            let inherit: Option<Vec<String>> =
                serde_json::from_value(v["inherit_env"].take()).unwrap_or(None);
            let mut vars = vec![];
            if let Some(serde_json::Value::Object(m)) =
                v.get_mut("vars").map(serde_json::Value::take)
            {
                for (k, val) in m {
                    if let serde_json::Value::String(mut s) = val {
                        vars.push((k, aegis_core::secret::SecretValue::from_str_value(&s)));
                        zeroize::Zeroize::zeroize(&mut s);
                    }
                }
            }
            let plan = aegis_core::runtime::RunPlan::from_parts(
                v["project"].as_str().unwrap_or(&project).to_string(),
                v["environment"]
                    .as_str()
                    .unwrap_or(&environment)
                    .to_string(),
                vars,
                aegis_core::runtime::inherited_names(inherit.as_deref()),
            );
            match aegis_core::runtime::exec(plan, &command)? {}
        }
    }
    Ok(0)
}

/// Project and environment of `aegis owner run`: the flags, else the manifest found from
/// the current directory (its `project`, then the profile's or the manifest's environment).
fn run_target(
    profile: &str,
    project: Option<String>,
    env: Option<String>,
    manifest: Option<PathBuf>,
) -> Result<(String, String)> {
    if let (Some(p), Some(e)) = (&project, &env) {
        return Ok((p.clone(), e.clone()));
    }
    let path = match manifest {
        Some(p) => p,
        None => {
            aegis_core::manifest::find_manifest(&std::env::current_dir()?).ok_or_else(|| {
                Error::not_found("no aegis.yaml found in this directory or its parents")
                    .with_hint("run it from the project, or give --project and --env")
            })?
        }
    };
    let m = aegis_core::manifest::load(&path)?;
    let prof_env = m.profiles.get(profile).and_then(|p| p.environment.clone());
    let environment = env
        .or(prof_env)
        .or(m.environment.clone())
        .ok_or_else(|| Error::invalid("no environment: give --env"))?;
    Ok((project.unwrap_or(m.project), environment))
}
