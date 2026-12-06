// One typed API, two transports: Tauri `invoke("api", { req })` in the desktop app, the CLI
// test bridge in `vite dev` (ADR 0008). `Req` mirrors the Rust enum in
// src-tauri/src/api.rs: anything else fails to deserialize there. No request returns a
// secret value.
import { invoke } from "@tauri-apps/api/core";

export type ProviderConfig =
  | { kind: "dotenv"; path: string }
  | { kind: "sops"; path: string }
  | { kind: "aws-ssm"; region: string; profile?: string; path_prefix?: string; endpoint_url?: string }
  | { kind: "aws-secrets-manager"; region: string; profile?: string; name_prefix?: string; endpoint_url?: string }
  | { kind: "github"; owner: string; repo?: string; api_base?: string; token_env?: string }
  | { kind: "cloudflare"; account_id: string; api_base?: string; token_env?: string; scripts?: string[] }
  | { kind: "openbao"; address: string; mount?: string; path_prefix?: string; token_env?: string; namespace?: string };

export type Req =
  | { cmd: "doctor" }
  | { cmd: "overview" }
  | { cmd: "roots" }
  | { cmd: "projects" }
  | { cmd: "project"; project: string; environment?: string }
  | { cmd: "search"; query: string; kind?: string }
  | { cmd: "secrets"; provider?: string }
  | { cmd: "describe"; target: string }
  | { cmd: "graph"; focus?: string }
  | { cmd: "impact"; reference: string }
  | { cmd: "providers" }
  | { cmd: "leases" }
  | { cmd: "sessions" }
  | { cmd: "requests" }
  | { cmd: "profiles" }
  | { cmd: "shares" }
  | { cmd: "findings" }
  | { cmd: "security" }
  | { cmd: "audit"; action?: string }
  | { cmd: "audit_verify" }
  | { cmd: "policy" }
  | { cmd: "scan_progress" }
  | { cmd: "validate"; project: string; environment?: string }
  | { cmd: "import_preview"; file: string; namespace: string; environment: string; keys?: string[] }
  | { cmd: "profile_preview"; project: string; profile: string; environment?: string }
  | { cmd: "backup_verify"; path: string }
  | { cmd: "init"; backend?: string }
  | { cmd: "root_add"; path: string }
  | { cmd: "root_remove"; path: string }
  | { cmd: "scan" }
  | { cmd: "finding_triage"; id: number; status: "open" | "accepted" | "false_positive" }
  | { cmd: "import"; file: string; namespace: string; environment: string; keys?: string[] }
  | { cmd: "bind"; project: string; worktree?: string; key: string; reference: string; environment?: string }
  | { cmd: "link"; reference: string; provider: string; external_id: string }
  | { cmd: "share"; namespace: string; project: string }
  | { cmd: "unshare"; namespace: string; project: string }
  | { cmd: "provider_add"; name: string; config: ProviderConfig }
  | { cmd: "provider_remove"; name: string }
  | { cmd: "provider_check"; name: string }
  | { cmd: "provider_sync"; name?: string }
  | { cmd: "leases_revoke" }
  | { cmd: "request_approve"; id: string; ttl_secs: number }
  | { cmd: "request_deny"; id: string }
  | { cmd: "session_revoke"; id: string }
  | { cmd: "profile_approve"; project: string; profile: string; environment?: string; sha256: string }
  | { cmd: "profile_revoke"; id: string }
  | { cmd: "policy_apply"; path: string }
  | { cmd: "backup_create"; directory: string };

export const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

/** Drop undefined fields: the Rust side has `deny_unknown_fields` but accepts missing options. */
function clean(req: Req): Req {
  return Object.fromEntries(Object.entries(req).filter(([, v]) => v !== undefined && v !== "")) as Req;
}

export async function call<T = any>(req: Req): Promise<T> {
  const r = clean(req);
  if (inTauri) return invoke<T>("api", { req: r });
  const res = await fetch("/__aegis", { method: "POST", body: JSON.stringify(r) });
  const data = await res.json();
  if (!res.ok) throw new Error(data?.error ?? "request failed");
  return data as T;
}

/** Native folder/file picker (desktop only; the test bridge types paths instead). */
export async function pickPath(opts: { directory: boolean; title: string }): Promise<string | null> {
  if (!inTauri) return null;
  const { open } = await import("@tauri-apps/plugin-dialog");
  const p = await open({ directory: opts.directory, multiple: false, title: opts.title });
  return typeof p === "string" ? p : null;
}

export const transport = inTauri ? "desktop IPC" : "test bridge";
