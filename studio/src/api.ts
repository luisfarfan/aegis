// One API, two transports: Tauri `invoke("api")` in the desktop app, the CLI test bridge in
// `vite dev` (ADR 0008). No command returns a secret value.
import { invoke } from "@tauri-apps/api/core";

export type Args = Record<string, string | undefined>;

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export async function api<T = any>(cmd: string, args: Args = {}): Promise<T> {
  if (inTauri) return invoke<T>("api", { cmd, args });
  const r = await fetch("/__aegis", { method: "POST", body: JSON.stringify({ cmd, args }) });
  const data = await r.json();
  if (!r.ok) throw new Error(data?.error ?? "request failed");
  return data as T;
}

export const transport = inTauri ? "desktop" : "test bridge";
