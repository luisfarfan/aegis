// Native certification of AEGIS Studio (spec §11): drives the real Tauri application through
// tauri-driver + WebKitWebDriver (Linux), so every request goes over the real Tauri IPC to
// the real `api` command and the core. No bridge, no mock. Dependency-free: a minimal W3C
// WebDriver client over fetch.
//
// Usage (CI, under xvfb-run): node tests/native/webdriver.mjs APP_BINARY
// Env: AEGIS_HOME (the certification lab), AEGIS_BIN (the CLI, to read the audit),
//      AEGIS_CANARIES (fictitious values that must never appear), AEGIS_SCREENSHOTS.
import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const app = process.argv[2];
if (!app) throw new Error("usage: webdriver.mjs APP_BINARY");
const WD = "http://127.0.0.1:4444";
const shots = process.env.AEGIS_SCREENSHOTS || "test-results/native";
const canaries = process.env.AEGIS_CANARIES ? readFileSync(process.env.AEGIS_CANARIES, "utf8").split("\n").filter(Boolean) : [];
mkdirSync(shots, { recursive: true });

let passed = 0;
const fail = (m) => { throw new Error(m); };
const ok = (m) => { passed++; console.log(`PASS ${m}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const driver = spawn(process.env.TAURI_DRIVER || join(homedir(), ".cargo", "bin", "tauri-driver"), [], { stdio: ["ignore", "inherit", "inherit"] });
let sid = null;

async function wd(method, path, body) {
  const res = await fetch(WD + path, { method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const j = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${JSON.stringify(j.value ?? j).slice(0, 300)}`);
  return j.value;
}
const s = (p) => `/session/${sid}${p}`;
const exec = (script, args = []) => wd("POST", s("/execute/sync"), { script, args });
const execAsync = (script, args = []) => wd("POST", s("/execute/async"), { script, args });
async function until(what, fn, ms = 20_000) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      last = e;
    }
    await sleep(150);
  }
  fail(`timed out waiting for ${what}${last ? `: ${last.message}` : ""}`);
}
const h1 = () => exec(`return document.querySelector("h1")?.textContent ?? ""`);
const settled = () => until("data to load", async () => (await exec(`return document.querySelectorAll("[aria-busy=true]").length`)) === 0);
async function click(css) {
  const el = await wd("POST", s("/element"), { using: "css selector", value: css });
  await wd("POST", s(`/element/${Object.values(el)[0]}/click`), {});
}
async function clickButton(text) {
  const found = await exec(`const b=[...document.querySelectorAll("button")].find(b=>b.textContent.trim()===arguments[0]); if(b){b.setAttribute("data-wd","1");return true} return false`, [text]);
  if (!found) fail(`no button "${text}"`);
  await click('[data-wd="1"]');
  await exec(`document.querySelector('[data-wd="1"]')?.removeAttribute("data-wd")`);
}
async function noCanary(where) {
  const source = await wd("GET", s("/source"));
  const text = await exec(`return document.body.innerText`);
  for (const c of canaries) if (source.includes(c) || text.includes(c)) fail(`canary value present on ${where}`);
}
async function shot(name) {
  writeFileSync(join(shots, `${name}.png`), Buffer.from(await wd("GET", s("/screenshot")), "base64"));
}
function audit() {
  return JSON.parse(execFileSync(process.env.AEGIS_BIN || "aegis", ["--json", "audit", "list", "--limit", "20"], { encoding: "utf8" }));
}

try {
  await until("tauri-driver", async () => (await fetch(WD + "/status")).ok, 15_000);
  const session = await wd("POST", "/session", { capabilities: { alwaysMatch: { browserName: "wry", "tauri:options": { application: app } } } });
  sid = session.sessionId;
  ok("native session started");

  await until("the overview", async () => (await h1()) === "Overview", 30_000);
  ok("app opened on the overview of the lab vault (real IPC: overview)");

  const routes = [
    ["overview", "Overview"], ["search/STRIPE_SECRET_KEY", "Search"], ["discovery", "Discovery"], ["projects", "Projects"],
    ["secrets", "Secrets"], ["graph", "Dependency graph"], ["agents", "Agents"], ["policy", "Policy"], ["providers", "Providers"],
    ["security", "Security audit"], ["backup", "Backup & recovery"], ["health", "Isolation & health"],
  ];
  for (const [i, [route, title]] of routes.entries()) {
    await exec(`location.hash = "#/" + arguments[0]`, [route]);
    await until(`heading ${title}`, async () => (await h1()) === title);
    await settled();
    const err = await exec(`return [...document.querySelectorAll("[role=alert]")].map(e=>e.textContent).join(" | ")`);
    if (err) fail(`${route} shows an error: ${err}`);
    await noCanary(route);
    await shot(`native-${String(i + 1).padStart(2, "0")}-${route.split("/")[0]}`);
    ok(`${route}: renders through the native IPC, no error, no canary`);
  }

  await exec(`location.hash = "#/search/STRIPE_SECRET_KEY"`);
  const rows = await until("search results", async () => exec(`return document.querySelectorAll('[data-testid="search-results"] tbody tr').length`));
  ok(`search returns ${rows} results natively`);

  // A write through the native IPC, attributed to Studio in the audit chain.
  await exec(`location.hash = "#/discovery"`);
  await until("discovery", async () => (await h1()) === "Discovery");
  await settled();
  await clickButton("Scan now");
  await until("the scan result", async () => (await exec(`return document.querySelector('[data-testid="scan-result"]')?.textContent ?? ""`)).includes("files"), 120_000);
  await shot("native-scan-done");
  const ev = audit().find((e) => e.action === "inventory.scan");
  if (!ev) fail("no scan event in the audit log");
  if (JSON.stringify(ev).indexOf('"studio"') < 0) fail(`scan event not attributed to Studio: ${JSON.stringify(ev).slice(0, 300)}`);
  ok("scan from the native app is recorded in the audit with via=studio");

  // The IPC surface: only the typed `api` command; anything else is refused by the core.
  const r = await execAsync(`const done = arguments[arguments.length-1];
    const inv = window.__TAURI_INTERNALS__.invoke;
    const out = {};
    inv("api", { req: { cmd: "exec", argv: ["sh"] } }).then(()=>out.exec="accepted", e=>out.exec="refused: "+e)
      .then(() => inv("api", { req: { cmd: "overview", extra: 1 } })).then(()=>out.extra="accepted", e=>out.extra="refused: "+e)
      .then(() => inv("plugin:shell|execute", { program: "sh" })).then(()=>out.shell="accepted", e=>out.shell="refused: "+e)
      .then(() => done(out));`);
  for (const [k, v] of Object.entries(r)) if (!String(v).startsWith("refused")) fail(`${k} was accepted by the IPC`);
  ok(`IPC refuses unknown requests, unknown fields and unregistered commands (${JSON.stringify(r).slice(0, 160)})`);

  console.log(`NATIVE STUDIO CERTIFICATION PASSED (${passed} checks)`);
} catch (e) {
  console.error(`FAIL ${e.message}`);
  if (sid) await shot("native-failure").catch(() => {});
  process.exitCode = 1;
} finally {
  if (sid) await wd("DELETE", s("")).catch(() => {});
  driver.kill();
}
