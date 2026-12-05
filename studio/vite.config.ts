import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { execFile } from "node:child_process";

// Test bridge (ADR 0008): only active in `vite dev` when AEGIS_STUDIO_BRIDGE=1. It answers
// the same commands as the Tauri `api` command by running the real `aegis --json` CLI
// against AEGIS_HOME (the certification lab). It is never part of a production build.
const COMMANDS: Record<string, (a: Record<string, string | undefined>) => string[]> = {
  overview: () => ["status"],
  projects: () => ["projects"],
  project: (a) => ["projects", a.project!, ...(a.environment ? ["--env", a.environment] : [])],
  search: (a) => ["search", a.query || "", ...(a.kind ? ["--kind", a.kind] : []), "--limit", "100"],
  secrets: () => ["secret", "list"],
  describe: (a) => ["describe", a.target!],
  graph: (a) => ["graph", "export", "--limit", "800", ...(a.focus ? ["--focus", a.focus] : [])],
  impact: (a) => ["graph", "impact", a.ref!],
  providers: () => ["providers", "list"],
  sessions: () => ["session", "list", "--all"],
  requests: () => ["access", "list"],
  findings: () => ["findings"],
  security: () => ["security"],
  audit: () => ["audit", "list", "--limit", "200"],
  audit_verify: () => ["audit", "verify"],
  doctor: () => ["doctor"],
  policy: () => ["policy", "show"],
  revoke_session: (a) => ["session", "revoke", a.id!],
  deny_request: (a) => ["access", "deny", a.id!, "--yes"],
};

function bridge(): Plugin {
  return {
    name: "aegis-test-bridge",
    apply: "serve",
    configureServer(server) {
      if (process.env.AEGIS_STUDIO_BRIDGE !== "1") return;
      const bin = process.env.AEGIS_BIN || "aegis";
      server.middlewares.use("/__aegis", (req, res) => {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          let msg: { cmd: string; args?: Record<string, string> };
          try {
            msg = JSON.parse(body);
          } catch {
            res.statusCode = 400;
            return res.end(JSON.stringify({ error: "bad request" }));
          }
          const build = COMMANDS[msg.cmd];
          if (!build) {
            res.statusCode = 400;
            return res.end(JSON.stringify({ error: "unknown command" }));
          }
          execFile(bin, ["--json", ...build(msg.args || {})], { env: process.env, maxBuffer: 32 << 20 }, (err, stdout, stderr) => {
            res.setHeader("content-type", "application/json");
            if (err && !stdout) {
              let m = "command failed";
              try {
                m = JSON.parse(stderr).error.message;
              } catch {}
              res.statusCode = 500;
              return res.end(JSON.stringify({ error: m }));
            }
            res.end(stdout || "null");
          });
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
