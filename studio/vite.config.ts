import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { spawn } from "node:child_process";

// Test bridge (ADR 0008, ADR 0017): only active in `vite dev` when AEGIS_STUDIO_BRIDGE=1. It
// answers the same typed requests as the Tauri `api` command by running the real
// `aegis --json` CLI against AEGIS_HOME (the certification lab), so both front ends exercise
// the same core functions. It is never part of a production build.
type Q = Record<string, unknown> & { cmd: string };
const s = (v: unknown) => (v === undefined || v === null ? undefined : String(v));
const opt = (flag: string, v: unknown) => (s(v) ? [flag, s(v)!] : []);
const keys = (q: Q) => ((q.keys as string[] | undefined) ?? []).flatMap((k) => ["--key", k]);
// The CLI wraps an import plan as {dry_run, items}; the Studio command returns the items.
const items = (o: unknown) => (o as { items: unknown }).items;
// Studio additionally refuses files no scan indexed (ops::indexed_dotenv); the CLI does not,
// so that refusal is certified by the native IPC test (src-tauri/src/api/tests.rs), not here.
type Spec = { args: string[]; stdin?: string; post?: (out: unknown) => unknown };
const COMMANDS: Record<string, (q: Q) => Spec | string[]> = {
  doctor: () => ["doctor"],
  overview: () => ({ args: ["status"], post: (o) => ({ ...(o as object), initialized: true }) }),
  roots: () => ["roots", "list"],
  projects: () => ["projects"],
  project: (q) => ["projects", s(q.project)!, ...opt("--env", q.environment)],
  search: (q) => ["search", s(q.query) || "", ...opt("--kind", q.kind), "--limit", "100"],
  secrets: (q) => ["secret", "list", ...opt("--provider", q.provider)],
  describe: (q) => ["describe", s(q.target)!],
  graph: (q) => ["graph", "export", "--limit", "800", ...opt("--focus", q.focus)],
  impact: (q) => ["graph", "impact", s(q.reference)!],
  providers: () => ["providers", "list"],
  leases: () => ["providers", "leases"],
  sessions: () => ["session", "list", "--all"],
  requests: () => ["access", "list"],
  profiles: () => ["profile", "list"],
  shares: () => ["secret", "shares"],
  findings: () => ["findings", "--limit", "2000"],
  security: () => ["security"],
  audit: (q) => ["audit", "list", "--limit", "200", ...opt("--action", q.action)],
  audit_verify: () => ["audit", "verify"],
  policy: () => ["policy", "show"],
  validate: (q) => ["validate", "--project", s(q.project)!, ...opt("--env", q.environment)],
  import_preview: (q) => ({ args: ["import", "dotenv", s(q.file)!, "--namespace", s(q.namespace)!, "--env", s(q.environment)!, ...keys(q), "--dry-run"], post: items }),
  profile_preview: (q) => ["profile", "approve", s(q.profile)!, "--project", s(q.project)!, ...opt("--env", q.environment), "--dry-run"],
  backup_verify: (q) => ["backup", "--verify", s(q.path)!],
  init: (q) => ["init", ...opt("--backend", q.backend)],
  root_add: (q) => ["roots", "add", s(q.path)!],
  root_remove: (q) => ["roots", "remove", s(q.path)!],
  finding_triage: (q) => ["findings", "--triage", s(q.id)!, "--status", s(q.status)!],
  import: (q) => ({ args: ["import", "dotenv", s(q.file)!, "--namespace", s(q.namespace)!, "--env", s(q.environment)!, ...keys(q), "--yes"], post: items }),
  bind: (q) => ["bind", s(q.key)!, s(q.reference)!, "--project", s(q.project)!, ...opt("--env", q.environment)],
  link: (q) => ["secret", "link", s(q.reference)!, "--provider", s(q.provider)!, "--id", s(q.external_id)!],
  share: (q) => ["secret", "share", s(q.namespace)!, "--with", s(q.project)!],
  unshare: (q) => ["secret", "unshare", s(q.namespace)!, "--with", s(q.project)!],
  provider_add: (q) => ({ args: ["providers", "add", s(q.name)!, "--config", "-"], stdin: JSON.stringify(q.config) }),
  provider_remove: (q) => ["providers", "remove", s(q.name)!],
  provider_check: (q) => ["providers", "check", s(q.name)!],
  provider_sync: (q) => ["providers", "sync", ...(s(q.name) ? [s(q.name)!] : [])],
  leases_revoke: () => ["providers", "leases", "--revoke"],
  request_approve: (q) => ["access", "approve", s(q.id)!, "--ttl", `${Number(q.ttl_secs)}s`, "--yes"],
  request_deny: (q) => ["access", "deny", s(q.id)!, "--yes"],
  session_revoke: (q) => ["session", "revoke", s(q.id)!],
  profile_approve: (q) => ["profile", "approve", s(q.profile)!, "--project", s(q.project)!, ...opt("--env", q.environment), "--expect-sha256", s(q.sha256)!, "--yes"],
  profile_revoke: (q) => ["profile", "revoke", s(q.id)!],
  policy_apply: (q) => ["policy", "apply", s(q.path)!],
  // Values: the bridge stores and manages versions but never returns a value (no
  // secret_value: reveal and copy exist only in the desktop app).
  secret_history: (q) => ["secret", "history", s(q.reference)!],
  destinations: (q) => ["dest", "list", ...opt("--ref", q.reference), ...opt("--provider", q.provider)],
  dest_add: (q) => ["dest", "add", s(q.reference)!, "--provider", s(q.provider)!, "--item", s(q.item)!],
  dest_remove: (q) => ["dest", "remove", "--provider", s(q.provider)!, "--item", s(q.item)!],
  sync_plan: (q) => ["sync", "plan", ...opt("--ref", q.reference), ...opt("--provider", q.provider)],
  sync_apply: (q) => ["sync", "apply", ...opt("--ref", q.reference), ...opt("--provider", q.provider), ...(q.overwrite_conflicts ? ["--overwrite-conflicts"] : []), "--yes"],
  secret_put: (q) => ({
    args: ["secret", "put", s(q.reference)!, ...opt("--type", q.secret_type), ...opt("--description", q.description)],
    stdin: Buffer.from(String(q.value_b64), "base64").toString("utf8"),
  }),
  secret_rollback: (q) => ["secret", "rollback", s(q.reference)!, "--to", String(q.to), "--yes"],
  secret_delete: (q) => ["secret", "delete", s(q.reference)!, ...(q.force ? ["--force"] : []), "--yes"],
  backup_create: (q) => {
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace("T", "-").replace(/\..*$/, "");
    const out = `${String(q.directory).replace(/\/$/, "")}/aegis-${stamp}.age`;
    return { args: ["backup", "--out", out], post: (m) => ({ path: out, manifest: m }) };
  },
};

function run(bin: string, args: string[], stdin: string | undefined, onStderr?: (line: string) => void): Promise<{ ok: boolean; out: string; err: string }> {
  return new Promise((resolve) => {
    const child = spawn(bin, ["--json", ...args], { env: process.env, stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout.on("data", (c) => (out += c));
    child.stderr.on("data", (c) => {
      err += c;
      if (onStderr) {
        const lines = err.split("\n");
        err = lines.pop() ?? "";
        lines.forEach(onStderr);
      }
    });
    child.on("close", (code) => resolve({ ok: code === 0, out, err }));
    child.stdin.end(stdin ?? "");
  });
}

function bridge(): Plugin {
  return {
    name: "aegis-test-bridge",
    apply: "serve",
    configureServer(server) {
      if (process.env.AEGIS_STUDIO_BRIDGE !== "1") return;
      const bin = process.env.AEGIS_BIN || "aegis";
      const idle = { phase: "idle", roots_total: 0, roots_done: 0, files_total: 0, files_done: 0 };
      let progress: Record<string, unknown> = idle;
      let scanning = false;
      server.middlewares.use("/__aegis", (req, res) => {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", async () => {
          res.setHeader("content-type", "application/json");
          const fail = (code: number, m: string) => {
            res.statusCode = code;
            res.end(JSON.stringify({ error: m }));
          };
          let q: Q;
          try {
            q = JSON.parse(body);
          } catch {
            return fail(400, "bad request");
          }
          if (q.cmd === "scan_progress") return res.end(JSON.stringify({ running: scanning, progress }));
          let r: { ok: boolean; out: string; err: string };
          let post: ((o: unknown) => unknown) | undefined;
          if (q.cmd === "scan") {
            if (scanning) return fail(500, "a scan is already running");
            scanning = true;
            progress = { ...idle, phase: "walking" };
            r = await run(bin, ["scan", "--progress"], undefined, (line) => {
              try {
                progress = JSON.parse(line).progress ?? progress;
              } catch {}
            });
            scanning = false;
            progress = { ...progress, phase: "done" };
          } else {
            const build = COMMANDS[q.cmd];
            if (!build) return fail(400, "unknown command");
            const spec = build(q);
            const { args, stdin, post: p } = Array.isArray(spec) ? { args: spec, stdin: undefined, post: undefined } : spec;
            post = p;
            r = await run(bin, args, stdin);
          }
          if (!r.ok) {
            if (q.cmd === "overview" && /not initialized/i.test(r.err)) return res.end(JSON.stringify({ initialized: false }));
            let m = "command failed";
            const last = r.err.trim().split("\n").pop() ?? "";
            try {
              m = JSON.parse(last).error.message;
            } catch {}
            return fail(500, m);
          }
          let out: unknown = null;
          try {
            out = r.out.trim() ? JSON.parse(r.out) : null;
          } catch {
            return fail(500, "unreadable output");
          }
          res.end(JSON.stringify(post ? post(out) : out));
        });
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), bridge()],
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: { target: "safari16", outDir: "dist" },
});
