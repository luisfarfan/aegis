// UI tests against the certification lab through the CLI test bridge (ADR 0008).
// Run by lab/e2e.sh (step 20) with AEGIS_HOME pointing at the lab. Every view is checked
// for its key content and for the absence of every canary value; screenshots are evidence.
import { expect, test, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";

const canaries = process.env.AEGIS_CANARIES ? readFileSync(process.env.AEGIS_CANARIES, "utf8").split("\n").filter(Boolean) : [];
const shots = process.env.AEGIS_SCREENSHOTS || "test-results/screenshots";
mkdirSync(shots, { recursive: true });

const MARKERS = ["AEGIS_SESSION_TOKEN", "AEGIS_AGENT", "AI_AGENT", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "GEMINI_CLI", "CURSOR_AGENT"];
function aegisAsHuman(...args: string[]): string {
  const env = { ...process.env };
  for (const m of MARKERS) delete env[m];
  return execFileSync(process.env.AEGIS_BIN || "aegis", ["--json", ...args], { env, encoding: "utf8" });
}

async function noCanary(page: Page) {
  const text = await page.locator("body").innerText();
  const html = await page.content();
  for (const c of canaries) {
    expect(text.includes(c), `canary visible on ${page.url()}`).toBe(false);
    expect(html.includes(c), `canary in DOM on ${page.url()}`).toBe(false);
  }
}

async function visit(page: Page, hash: string, heading: string | RegExp, shot: string) {
  await page.goto("/#/" + hash);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(heading);
  await expect(page.locator("[aria-busy=true]")).toHaveCount(0, { timeout: 15_000 });
  await noCanary(page);
  await page.screenshot({ path: `${shots}/${shot}.png`, fullPage: true });
}

test("overview shows the inventory ledger and what needs attention", async ({ page }) => {
  await visit(page, "overview", "Overview", "01-overview");
  const ledger = page.getByTestId("overview-ledger");
  await expect(ledger).toContainText("Projects");
  await expect(ledger.locator("dd").first()).not.toHaveText("0");
  await expect(page.getByTestId("attention")).toContainText("references that point nowhere");
});

test("global search finds variables and secret references, never values", async ({ page }) => {
  await visit(page, "search/STRIPE_SECRET_KEY", "Search", "02-search");
  const rows = page.getByTestId("search-results").locator("tbody tr");
  await expect(rows.first()).toBeVisible();
  expect(await rows.count()).toBeGreaterThan(5);
  await page.getByLabel("Search the inventory").fill("aegis proxima stripe");
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page.getByTestId("search-results")).toContainText("aegis://proxima/development/stripe/secret-key");
  await noCanary(page);
});

test("projects list and detail show worktrees and requirements", async ({ page }) => {
  await visit(page, "projects", "Projects", "03-projects");
  await expect(page.getByTestId("projects")).toContainText("proxima-api");
  await page.getByTestId("projects").getByText("proxima-api", { exact: true }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("proxima-api");
  await expect(page.getByTestId("requirements")).toContainText("STRIPE_SECRET_KEY");
  await expect(page.getByText("on feature/checkout")).toBeVisible();
  await noCanary(page);
  await page.screenshot({ path: `${shots}/04-project-detail.png`, fullPage: true });
});

test("secret explorer shows metadata, consumers and sealed values", async ({ page }) => {
  await visit(page, "secrets", "Secrets", "05-secrets");
  await expect(page.getByTestId("secrets")).toContainText("aegis://proxima/development/stripe/secret-key");
  await page.goto("/#/secrets/aegis://proxima/development/stripe/secret-key");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("STRIPE_SECRET_KEY");
  await expect(page.getByTestId("impact")).toContainText("svc-007");
  await expect(page.getByRole("img", { name: "value sealed" }).first()).toBeVisible();
  await noCanary(page);
  await page.screenshot({ path: `${shots}/06-secret-detail.png`, fullPage: true });
  await page.goto("/#/secrets/var:STRIPE_SECRET_KEY");
  await expect(page.getByTestId("occurrences")).toContainText(".env");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/07-variable.png`, fullPage: true });
});

test("dependency graph renders nodes and links", async ({ page }) => {
  await visit(page, "graph/name:STRIPE_SECRET_KEY", "Dependency graph", "08-graph-focus");
  const svg = page.getByTestId("graph");
  await expect(svg.locator("g.node").first()).toBeVisible();
  expect(await svg.locator("line.edge").count()).toBeGreaterThan(3);
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${shots}/08-graph-focus.png`, fullPage: true });
});

test("providers show honest capabilities", async ({ page }) => {
  await visit(page, "providers", "Providers", "09-providers");
  const t = page.getByTestId("providers");
  for (const p of ["aegis-vault", "openbao", "github", "aws-ssm", "sops"]) await expect(t).toContainText(p);
  await expect(t.locator("td.cap").filter({ hasText: "yes" }).first()).toBeVisible();
});

test("agent sessions: revoke a session from Studio", async ({ page }) => {
  const s = JSON.parse(aegisAsHuman("session", "create", "--agent", "studio-check", "--ttl", "30m"));
  await visit(page, "sessions", "Agent sessions", "10-sessions");
  const row = page.getByTestId("sessions").locator("tr", { hasText: s.session.id });
  await expect(row).toContainText("active");
  page.once("dialog", (d) => d.accept());
  await row.getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByRole("status")).toHaveText("Session revoked.");
  await expect(row).toContainText("revoked");
  await expect(page.getByTestId("sessions")).toContainText("lab-agent");
  await noCanary(page);
  await page.screenshot({ path: `${shots}/11-sessions-after-revoke.png`, fullPage: true });
});

test("security audit shows findings, duplicates and a verified audit chain", async ({ page }) => {
  await visit(page, "security", "Security audit", "12-security");
  await expect(page.getByTestId("findings")).toContainText(".env");
  await expect(page.getByTestId("duplicates")).toBeVisible();
  await expect(page.getByTestId("chain")).toContainText("hash chain verified");
  await expect(page.getByTestId("audit")).toContainText("service.invoke");
});

test("settings shows health and the active policy", async ({ page }) => {
  await visit(page, "settings", "Settings", "13-settings");
  await expect(page.getByTestId("doctor")).toContainText("agent_isolation");
  await expect(page.getByText("lab-agents-llm")).toBeVisible();
});

test("keyboard navigation reaches every section", async ({ page }) => {
  await page.goto("/#/overview");
  const links = page.getByRole("navigation", { name: "Sections" }).getByRole("link");
  expect(await links.count()).toBe(9);
  await links.nth(1).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Search");
});
