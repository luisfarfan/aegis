// One typed API, two transports: Tauri `invoke("api", { req })` in the desktop app, the CLI
// test bridge in `vite dev` (ADR 0008). `Req` mirrors the Rust enum in
// aegis_core::owner_api: anything else fails to deserialize there. Only `secret_value` with
// purpose "reveal" returns a value, to the owner who asked to see it (copy goes through the
// `copy_secret` command and never reaches the webview).
import { invoke } from "@tauri-apps/api/core";

export type ProviderConfig =
  | { kind: "dotenv"; path: string }
  | { kind: "sops"; path: string }
  | { kind: "aws-ssm"; region: string; profile?: string; path_prefix?: string; endpoint_url?: string }
  | { kind: "aws-secrets-manager"; region: string; profile?: string; name_prefix?: string; endpoint_url?: string }
  | { kind: "github"; owner: string; repo?: string; api_base?: string; token_env?: string }
  | { kind: "cloudflare"; account_id: string; api_base?: string; token_env?: string; scripts?: string[] }
  | { kind: "openbao"; address: string; mount?: string; path_prefix?: string; token_env?: string; namespace?: string };

export const SECRET_TYPES = ["generic", "api_key", "token", "password", "connection_string", "service_account_json", "certificate", "private_key", "file"] as const;
export type SecretType = (typeof SECRET_TYPES)[number];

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
  | { cmd: "policy_apply_content"; content: string }
  | { cmd: "secret_history"; reference: string }
  | { cmd: "secret_put"; reference: string; secret_type?: SecretType; value_b64: string; description?: string }
  | { cmd: "secret_rollback"; reference: string; to: number }
  | { cmd: "secret_delete"; reference: string; force: boolean }
  | { cmd: "secret_value"; reference: string; version?: number; purpose: "reveal" }
  | { cmd: "destinations"; reference?: string; provider?: string }
  | { cmd: "dest_add"; reference: string; provider: string; item: string }
  | { cmd: "dest_remove"; provider: string; item: string }
  | { cmd: "sync_plan"; reference?: string; provider?: string }
  | { cmd: "sync_apply"; reference?: string; provider?: string; overwrite_conflicts?: boolean }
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

export type StudioMode = { mode: "local" } | { mode: "owner"; socket: string; session: boolean };

/** Local vault, or the custodian's owner plane (separate-user installations). */
export async function studioMode(): Promise<StudioMode> {
  if (!inTauri) return { mode: "local" };
  return invoke<StudioMode>("studio_mode");
}

/** Values can be revealed and copied only in the desktop app. */
export const valuesAvailable = inTauri;

/** Put a value on the clipboard (concealed from history, cleared after `clearAfter` s). */
export async function copySecret(reference: string, version?: number, clearAfter = 30): Promise<{ clear_after: number }> {
  if (!inTauri) throw new Error("copying values needs the desktop app");
  return invoke("copy_secret", { reference, version: version ?? null, clearAfter });
}

/** base64 of a UTF-8 string (values typed into Studio). */
export function toB64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** base64 of a file's bytes (certificates, keys, credential files). */
export async function fileToB64(f: File): Promise<string> {
  const bytes = new Uint8Array(await f.arrayBuffer());
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** Native folder/file picker (desktop only; the test bridge types paths instead). */
export async function pickPath(opts: { directory: boolean; title: string }): Promise<string | null> {
  if (!inTauri) return null;
  const { open } = await import("@tauri-apps/plugin-dialog");
  const p = await open({ directory: opts.directory, multiple: false, title: opts.title });
  return typeof p === "string" ? p : null;
}

export const transport = inTauri ? "desktop IPC" : "test bridge";
