// UI tests against the certification lab through the CLI test bridge (ADR 0008, ADR 0017).
// Run by lab/e2e.sh (step "studio") with AEGIS_HOME pointing at the lab and the agent
// markers unset, so Studio acts as the human. Every view is checked for its key content and
// for the absence of every canary value in both the visible text and the DOM; screenshots
// are evidence and show fictitious lab data only.
import { expect, test, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const canaries = process.env.AEGIS_CANARIES ? readFileSync(process.env.AEGIS_CANARIES, "utf8").split("\n").filter(Boolean) : [];
const shots = process.env.AEGIS_SCREENSHOTS || "test-results/screenshots";
const LAB = process.env.AEGIS_HOME ? dirname(process.env.AEGIS_HOME) : "";
mkdirSync(shots, { recursive: true });

const MARKERS = ["AEGIS_SESSION_TOKEN", "AEGIS_AGENT", "AI_AGENT", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "GEMINI_CLI", "CURSOR_AGENT"];
function human(...args: string[]): string {
  const env = { ...process.env };
  for (const m of MARKERS) delete env[m];
  return execFileSync(process.env.AEGIS_BIN || "aegis", ["--json", ...args], { env, encoding: "utf8" });
}
/** An MCP agent, through the lab's MCP client, holding a session token. */
function agentMcp(token: string, tool: string, args: object): unknown {
  const env = { ...process.env, AEGIS_SESSION_TOKEN: token, AEGIS_AGENT: "lab-studio-agent" };
  const out = execFileSync("python3", [fileURLToPath(new URL("../../lab/mcp_agent.py", import.meta.url)), process.env.AEGIS_BIN || "aegis", join(LAB, "evidence", "mcp-studio.jsonl"), tool, JSON.stringify(args)], { env, encoding: "utf8" });
  return JSON.parse(out);
}

async function noCanary(page: Page) {
  const text = await page.locator("body").innerText();
  const html = await page.content();
  for (const c of canaries) {
    expect(text.includes(c), `canary visible on ${page.url()}`).toBe(false);
    expect(html.includes(c), `canary in DOM on ${page.url()}`).toBe(false);
  }
}
async function settled(page: Page) {
  await expect(page.locator("[aria-busy=true]")).toHaveCount(0, { timeout: 20_000 });
}
async function visit(page: Page, hash: string, heading: string | RegExp, shot?: string) {
  await page.goto("/#/" + hash);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(heading);
  await settled(page);
  await noCanary(page);
  if (shot) await page.screenshot({ path: `${shots}/${shot}.png`, fullPage: true });
}
const note = (page: Page) => page.getByTestId("notes");
const dialog = (page: Page, name: string | RegExp) => page.getByRole("dialog", { name });

test("overview shows the inventory ledger and what needs attention", async ({ page }) => {
  await visit(page, "overview", "Overview", "01-overview");
  const ledger = page.getByTestId("overview-ledger");
  await expect(ledger).toContainText("Projects");
  await expect(ledger.locator("dd").first()).not.toHaveText("0");
  await expect(page.getByTestId("attention")).toContainText("references that point nowhere");
});

test("the command bar searches everything from any page", async ({ page }) => {
  await visit(page, "providers", "Providers");
  await page.keyboard.press("ControlOrMeta+k");
  await expect(page.locator("#cmdk")).toBeFocused();
  await page.keyboard.type("STRIPE_SECRET");
  const list = page.getByTestId("cmdk-results");
  await expect(list.getByRole("option").first()).toBeVisible();
  await noCanary(page);
  await page.screenshot({ path: `${shots}/02-command-bar.png` });
  await page.keyboard.press("ControlOrMeta+Enter");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Search");
  await expect(page.getByTestId("search-results")).toContainText("STRIPE_SECRET_KEY");
});

test("global search finds variables and secret references, never values", async ({ page }) => {
  await visit(page, "search/STRIPE_SECRET_KEY", "Search", "03-search");
  const rows = page.getByTestId("search-results").locator("tbody tr");
  await expect(rows.first()).toBeVisible();
  expect(await rows.count()).toBeGreaterThan(5);
  await page.getByLabel("Search the inventory").fill("aegis proxima stripe");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.getByTestId("search-results")).toContainText("aegis://proxima/development/stripe/secret-key");
  await expect(page.getByTestId("search-summary")).toBeVisible();
  await noCanary(page);
  // no hit is an empty state, not an error
  await page.getByLabel("Search the inventory").fill("zz-nothing-matches-this");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.getByText(/No match/i)).toBeVisible();
});

test("discovery: authorized directories, scan with progress, findings review", async ({ page }) => {
  await visit(page, "discovery", "Discovery", "04-discovery");
  await expect(page.getByTestId("roots")).toContainText("code");
  // refusals come back as readable errors
  await page.getByRole("button", { name: "Add a directory" }).click();
  await page.locator("#root-path").fill("/");
  await page.getByRole("button", { name: "Add directory" }).click();
  await expect(note(page)).toContainText(/refus|not allowed|too broad|cannot/i);
  await page.getByRole("button", { name: "Cancel" }).click();
  // a scan reports progress, then its result
  await page.getByRole("button", { name: "Scan now" }).click();
  await expect(page.getByTestId("scan-result")).toContainText("files", { timeout: 60_000 });
  await expect(note(page)).toContainText("Scan finished");
  // review: mark a finding as not a secret, find it under that tab, reopen it
  const findings = page.getByTestId("findings");
  const first = findings.locator("tbody tr").first();
  const where = (await first.locator("td").nth(2).innerText()).trim();
  await first.getByRole("button", { name: "Not a secret" }).click();
  await expect(note(page)).toContainText("marked as not a secret");
  await page.getByRole("tab", { name: /Not a secret/ }).click();
  const row = findings.locator("tbody tr", { hasText: where }).first();
  await expect(row).toContainText("not a secret");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/05-findings-review.png`, fullPage: true });
  await row.getByRole("button", { name: "Reopen" }).click();
  await expect(note(page)).toContainText("reopened");
});

test("import a discovered .env into the vault: preview, choose keys, confirm", async ({ page }) => {
  await visit(page, "projects", "Projects");
  await page.getByTestId("projects").getByText("proxima-billing", { exact: true }).click();
  await settled(page);
  await page.getByRole("row", { name: /\.env/ }).getByRole("button", { name: "Import…" }).first().click();
  const sheet = dialog(page, "Import into the vault");
  await sheet.getByLabel("Namespace").fill("studio-import");
  const plan = sheet.getByTestId("import-plan");
  await expect(plan).toContainText("aegis://studio-import/");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/06-import-preview.png` });
  // import one key only
  const boxes = plan.getByRole("checkbox");
  const n = await boxes.count();
  for (let i = 1; i < n; i++) await boxes.nth(i).uncheck();
  await sheet.getByRole("button", { name: "Import 1 key" }).click();
  await expect(note(page)).toContainText("Imported 1 key into the vault.");
  await noCanary(page);
  const listed = JSON.parse(human("secret", "list", "--namespace", "studio-import")) as unknown[];
  expect(listed.length).toBe(1);
  // the audit records that Studio did it
  // audited (through this bridge the CLI records via=cli; the native IPC test certifies via=studio)
  const audit = JSON.parse(human("audit", "list", "--action", "secret.import", "--limit", "5")) as unknown[];
  expect(audit.length).toBeGreaterThan(0);
});

test("projects: requirements, validation and binding a reference", async ({ page }) => {
  await visit(page, "projects", "Projects", "07-projects");
  await expect(page.getByTestId("projects")).toContainText("proxima-api");
  await page.getByTestId("projects").getByText("proxima-api", { exact: true }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("proxima-api");
  await expect(page.getByTestId("requirements")).toContainText("STRIPE_SECRET_KEY");
  await expect(page.getByText("on feature/checkout")).toBeVisible();
  await noCanary(page);
  await page.screenshot({ path: `${shots}/08-project-detail.png`, fullPage: true });
  // bind a variable of svc-007 to a reference that exists
  await visit(page, "projects", "Projects");
  await page.getByTestId("projects").getByText("svc-007", { exact: true }).click();
  await settled(page);
  await page.getByRole("button", { name: "Bind another variable" }).click();
  const sheet = dialog(page, /Bind/);
  await sheet.getByLabel("Variable").fill("LLM_API_KEY");
  await sheet.getByLabel("Reference").fill("aegis://shared/dev/llm/api-key");
  await sheet.getByRole("button", { name: "Bind", exact: true }).click();
  await expect(note(page)).toContainText("LLM_API_KEY now comes from aegis://shared/dev/llm/api-key");
  await expect(page.getByTestId("requirements")).toContainText("aegis://shared/development/llm/api-key");
  await page.getByRole("button", { name: "Validate aegis.yaml" }).click();
  await expect(page.getByTestId("validation")).toContainText("entries checked");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/09-bind-validate.png`, fullPage: true });
});

test("shares: share a namespace with a project, then withdraw it", async ({ page }) => {
  await visit(page, "secrets", "Secrets");
  await page.getByRole("button", { name: "Share a namespace…" }).click();
  const sheet = dialog(page, "Share a namespace");
  await sheet.getByLabel("Namespace").fill("studio-import");
  await sheet.getByLabel("With project").fill("svc-007");
  await sheet.getByRole("button", { name: "Share", exact: true }).click();
  const shares = page.getByTestId("shares");
  const row = shares.locator("tr", { hasText: "studio-import" });
  await expect(row).toContainText("svc-007");
  await row.getByRole("button", { name: "Withdraw" }).click();
  await dialog(page, "Withdraw this share?").getByRole("button", { name: "Withdraw" }).click();
  await expect(note(page)).toContainText("Share withdrawn.");
  await expect(shares.locator("tr", { hasText: "studio-import" })).toHaveCount(0);
  // svc-007 now binds a reference of the "shared" namespace: share it so the project resolves
  await page.getByRole("button", { name: "Share a namespace…" }).click();
  const again = dialog(page, "Share a namespace");
  await again.getByLabel("Namespace").fill("shared");
  await again.getByLabel("With project").fill("svc-007");
  await again.getByRole("button", { name: "Share", exact: true }).click();
  await expect(shares.locator("tr", { hasText: "shared" }).filter({ hasText: "svc-007" }).first()).toBeVisible();
  await noCanary(page);
  await page.screenshot({ path: `${shots}/10-shares.png`, fullPage: true });
});

test("profile review: a human approves the snapshot agents may run", async ({ page }) => {
  await visit(page, "projects", "Projects");
  await page.getByTestId("projects").getByText("svc-007", { exact: true }).click();
  await settled(page);
  await page.getByTestId("profiles").getByRole("button", { name: "Review for agents…" }).click();
  const sheet = dialog(page, /smoke/);
  await expect(sheet).toContainText("STRIPE_SECRET_KEY");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/10b-profile-review.png` });
  await sheet.getByRole("button", { name: "Approve for agents" }).click();
  await dialog(page, "Approve this profile?").getByRole("button", { name: "Approve" }).click();
  await expect(note(page)).toContainText(/approved/i);
  await visit(page, "agents", "Agents");
  await expect(page.getByTestId("approved-profiles")).toContainText("smoke");
});

test("secret explorer shows metadata, consumers and sealed values", async ({ page }) => {
  await visit(page, "secrets", "Secrets", "11-secrets");
  await expect(page.getByTestId("secrets")).toContainText("aegis://proxima/development/stripe/secret-key");
  await page.goto("/#/secrets/aegis://proxima/development/stripe/secret-key");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("STRIPE_SECRET_KEY");
  await expect(page.getByTestId("impact")).toContainText("svc-007");
  await expect(page.getByRole("img", { name: "value sealed" }).first()).toBeVisible();
  await noCanary(page);
  await page.screenshot({ path: `${shots}/12-secret-detail.png`, fullPage: true });
  await page.goto("/#/secrets/var:STRIPE_SECRET_KEY");
  await expect(page.getByTestId("occurrences")).toContainText(".env");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/13-variable.png`, fullPage: true });
});

test("values: store a typed secret, a new version, restore and delete it", async ({ page }) => {
  // Synthetic value, unique to this test; the bridge stores it and never returns it.
  const v1 = "lab-studio-value-" + "one-7f3a";
  const v2 = "lab-studio-value-" + "two-91c2";
  const ref = "aegis://studio-lab/development/token";
  try { human("secret", "delete", ref, "--force", "--yes"); } catch { /* not there: a fresh lab */ }
  await visit(page, "secrets", "Secrets");
  await page.getByRole("button", { name: "New secret…" }).click();
  const put = dialog(page, "New secret");
  await put.getByLabel("Reference").fill(ref);
  await put.getByLabel("Type").selectOption("token");
  await put.getByLabel("Value").fill(v1);
  await put.getByRole("button", { name: "Store" }).click();
  await expect(note(page)).toContainText("version 1");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("TOKEN");
  await expect(page.locator("dl.facts")).toContainText("Typetoken");
  // the bridge has no reveal or copy: those exist only in the desktop app
  await expect(page.getByRole("button", { name: "Show…" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Copy" })).toHaveCount(0);

  await page.getByRole("button", { name: "New value…" }).click();
  const again = dialog(page, "Store a new value");
  await again.getByLabel("Value").fill(v2);
  await again.getByRole("button", { name: "Store" }).click();
  await expect(note(page)).toContainText("version 2");
  await expect(page.getByTestId("versions").locator("tbody tr")).toHaveCount(2);

  await page.getByTestId("versions").getByRole("button", { name: "Restore" }).click();
  await dialog(page, "Restore version 1?").getByRole("button", { name: "Restore" }).click();
  await expect(note(page)).toContainText("Version 1 restored");
  await expect(page.getByTestId("versions").locator("tbody tr")).toHaveCount(3);
  await expect(page.getByTestId("versions")).toContainText("restored from version 1");
  const html = await page.content();
  expect(html.includes(v1) || html.includes(v2), "a stored value reached the DOM").toBe(false);
  await noCanary(page);
  await page.screenshot({ path: `${shots}/12b-secret-versions.png`, fullPage: true });

  await page.getByRole("button", { name: "Delete…" }).click();
  await dialog(page, `Delete ${ref}?`).getByRole("button", { name: "Delete permanently" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Secrets");
  await expect(page.getByTestId("secrets")).not.toContainText(ref);
});

test("dependency graph renders nodes and links", async ({ page }) => {
  await visit(page, "graph/name:STRIPE_SECRET_KEY", "Dependency graph");
  const svg = page.getByTestId("graph");
  await expect(svg.locator("g.node").first()).toBeVisible();
  expect(await svg.locator("line.edge").count()).toBeGreaterThan(3);
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${shots}/14-graph-focus.png`, fullPage: true });
});

test("providers: honest capabilities; add, check and remove a provider", async ({ page }) => {
  await visit(page, "providers", "Providers", "15-providers");
  const t = page.getByTestId("providers");
  for (const p of ["aegis-vault", "openbao", "github", "aws-ssm", "sops"]) await expect(t).toContainText(p);
  await expect(t.locator("td.cap").filter({ hasText: "yes" }).first()).toBeVisible();
  // a remote address over plain http is refused by the core
  await page.getByRole("button", { name: "Add a provider…" }).click();
  let sheet = dialog(page, "Add a provider");
  await sheet.getByLabel("Name", { exact: true }).fill("studio-bad");
  await sheet.getByLabel("Address").fill("http://bao.example.invalid:8200");
  await sheet.getByRole("button", { name: "Add provider" }).click();
  await expect(note(page)).toContainText(/https/);
  await sheet.getByRole("button", { name: "Cancel" }).click();
  // a dotenv provider: add, check, remove
  await page.getByRole("button", { name: "Add a provider…" }).click();
  sheet = dialog(page, "Add a provider");
  await sheet.getByLabel("Kind").selectOption("dotenv");
  await sheet.getByLabel("Name", { exact: true }).fill("studio-dotenv");
  await sheet.getByLabel("File").fill(join(LAB, "code", "fleet", "svc-001", ".env.example"));
  await sheet.getByRole("button", { name: "Add provider" }).click();
  await expect(note(page)).toContainText("Added studio-dotenv");
  const row = t.locator("tr", { hasText: "studio-dotenv" });
  await row.getByRole("button", { name: "Check" }).click();
  await expect(note(page)).toContainText("studio-dotenv: reachable");
  await noCanary(page);
  await row.getByRole("button", { name: "Remove" }).click();
  await dialog(page, "Remove studio-dotenv?").getByRole("button", { name: "Remove provider" }).click();
  await expect(note(page)).toContainText("Removed studio-dotenv.");
  await expect(t.locator("tr", { hasText: "studio-dotenv" })).toHaveCount(0);
});

test("agents: approve one operation with a TTL, deny another, revoke the session", async ({ page }) => {
  const token = (JSON.parse(human("session", "create", "--agent", "lab-studio-agent", "--ttl", "30m", "--env", "development")) as { token: string }).token;
  const ask = (op: string) =>
    (agentMcp(token, "secrets_request_access", { target_kind: "service", target: "llm-sim", operation: "service.invoke", service_operation: op, environment: "development", reason: "studio certification" }) as { request: { id: string } }).request.id;
  const approveId = ask("list_models");
  const denyId = ask("summarize");
  await visit(page, "agents", "Agents");
  const pending = page.getByTestId("pending-requests");
  await expect(pending).toContainText("lab-studio-agent");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/16-agent-requests.png`, fullPage: true });
  const a = pending.locator("li", { hasText: "list_models" });
  await a.getByLabel("Approval lasts").selectOption({ label: "for 15 minutes" });
  await a.getByRole("button", { name: "Approve" }).click();
  const confirm = dialog(page, "Approve this request?");
  await expect(confirm).toContainText("15 minutes");
  await confirm.getByRole("button", { name: "Approve" }).click();
  await expect(note(page)).toContainText("Approved.");
  await pending.locator("li", { hasText: "summarize" }).getByRole("button", { name: "Deny" }).click();
  await expect(note(page)).toContainText("Denied.");
  const decided = page.getByTestId("decided-requests");
  await expect(decided).toContainText("approved");
  await expect(decided).toContainText("denied");
  const reqs = JSON.parse(human("access", "list")) as { id: string; status: string; expires_at?: string }[];
  const approved = reqs.find((r) => r.id === approveId)!;
  expect(approved.status).toBe("approved");
  const ttl = (Date.parse(approved.expires_at!) - Date.now()) / 1000;
  expect(ttl).toBeGreaterThan(14 * 60 - 30);
  expect(ttl).toBeLessThan(15 * 60 + 30);
  expect(reqs.find((r) => r.id === denyId)!.status).toBe("denied");
  // revoke the session
  const row = page.getByTestId("sessions").locator("tr", { hasText: "lab-studio-agent" }).filter({ hasText: "active" }).first();
  await row.getByRole("button", { name: "Revoke" }).click();
  await dialog(page, /Revoke lab-studio-agent/).getByRole("button", { name: "Revoke now" }).click();
  await expect(note(page)).toContainText("Session revoked.");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/17-agents-after.png`, fullPage: true });
  expect(() => agentMcp(token, "secrets_search", { query: "stripe" })).toThrow();
});

test("policy shows the active rules", async ({ page }) => {
  await visit(page, "policy", "Policy", "18-policy");
  await expect(page.getByTestId("policy-rules")).toContainText("lab-agents-llm");
  await expect(page.getByTestId("policy-rules")).toContainText("no-production-for-agents");
});

test("security audit shows findings, duplicates and a verified audit chain", async ({ page }) => {
  await visit(page, "security", "Security audit", "19-security");
  await expect(page.getByTestId("findings")).toContainText(".env");
  await expect(page.getByTestId("duplicates")).toBeVisible();
  await expect(page.getByTestId("chain")).toContainText("hash chain verified");
  await expect(page.getByTestId("audit")).toContainText("service.invoke");
});

test("backup: create an encrypted backup and check it", async ({ page }) => {
  const dir = join(LAB, "studio-backups");
  mkdirSync(dir, { recursive: true });
  await visit(page, "backup", "Backup & recovery");
  await page.getByLabel("Save into folder").fill(dir);
  await page.getByRole("button", { name: "Create backup…" }).click();
  await dialog(page, "Create a backup?").getByRole("button", { name: "Create backup" }).click();
  await expect(page.getByTestId("backup-made")).toContainText("secrets");
  await page.getByRole("button", { name: "Check backup" }).click();
  await expect(page.getByTestId("backup-check")).toContainText("intact");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/20-backup.png`, fullPage: true });
  // a file that is not a backup is reported, not crashed on
  await page.getByLabel("Backup file").fill(join(LAB, "canaries.txt"));
  await page.getByRole("button", { name: "Check backup" }).click();
  await expect(note(page)).toBeVisible();
  await expect(page.getByTestId("backup-check")).toHaveCount(0);
});

test("isolation and health are diagnosed", async ({ page }) => {
  await visit(page, "health", "Isolation & health", "21-health");
  await expect(page.getByTestId("isolation")).toBeVisible();
  await expect(page.getByTestId("doctor")).toContainText("Agent isolation");
});

test("old routes still land somewhere sensible", async ({ page }) => {
  await page.goto("/#/sessions");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Agents");
  await page.goto("/#/settings");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Isolation & health");
  await page.goto("/#/does-not-exist");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Overview");
});

test("keyboard navigation reaches every section", async ({ page }) => {
  await visit(page, "overview", "Overview");
  const links = page.getByRole("navigation", { name: "Sections" }).getByRole("link");
  expect(await links.count()).toBe(12);
  await links.nth(1).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Search");
});

test("the bridge accepts only typed requests", async ({ page }) => {
  await visit(page, "overview", "Overview");
  const r = await page.evaluate(async () => {
    const send = async (b: unknown) => (await fetch("/__aegis", { method: "POST", body: JSON.stringify(b) })).status;
    return [
      await send({ cmd: "exec", argv: ["sh"] }),
      await send({ cmd: "get_secret", reference: "aegis://x/y/z" }),
      await send({ cmd: "secret_value", reference: "aegis://proxima/development/stripe/secret-key", purpose: "reveal" }),
    ];
  });
  expect(r).toEqual([400, 400, 400]);
});
