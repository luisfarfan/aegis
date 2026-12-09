// First run against an empty AEGIS_HOME: create the vault, authorize a directory, scan.
// The identity-file backend is used so the test never touches the system keychain.
import { expect, test } from "@playwright/test";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

const canaries = process.env.AEGIS_CANARIES ? readFileSync(process.env.AEGIS_CANARIES, "utf8").split("\n").filter(Boolean) : [];
const shots = process.env.AEGIS_SCREENSHOTS || "test-results/screenshots";
const LAB = process.env.AEGIS_HOME ? dirname(process.env.AEGIS_HOME) : "";
mkdirSync(shots, { recursive: true });

test("onboarding: create the vault, choose a directory, first scan", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Keep secrets out of your code and away from agents");
  await page.screenshot({ path: `${shots}/00a-onboarding-welcome.png` });
  // every other section is unavailable until the vault exists
  const r = await page.evaluate(async () => (await fetch("/__aegis", { method: "POST", body: JSON.stringify({ cmd: "projects" }) })).status);
  expect(r).toBe(500);
  await page.getByLabel(/Identity file/).check();
  await page.getByRole("button", { name: "Create the vault" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Which directories may AEGIS read?");
  // the home directory and / are refused with a readable message
  await page.getByLabel("Directory").fill("/");
  await page.getByRole("button", { name: "Add directory" }).click();
  await expect(page.getByTestId("notes")).toBeVisible();
  await page.getByLabel("Directory").fill(join(LAB, "code", "forma-sim"));
  await page.getByRole("button", { name: "Add directory" }).click();
  await expect(page.getByTestId("ob-roots")).toContainText("forma-sim");
  await page.screenshot({ path: `${shots}/00b-onboarding-roots.png` });
  await page.getByRole("button", { name: "Scan this directory" }).click();
  await expect(page.getByTestId("ob-result")).toContainText("files read", { timeout: 30_000 });
  await page.screenshot({ path: `${shots}/00c-onboarding-scanned.png` });
  await page.getByRole("button", { name: "Open the overview" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Overview");
  // empty states point at the next step
  await page.goto("/#/agents");
  await expect(page.getByText("No requests are waiting.")).toBeVisible();
  await expect(page.getByText(/No sessions yet/)).toBeVisible();
  await page.goto("/#/policy");
  await expect(page.getByText(/No policy applied/)).toBeVisible();
  const text = await page.locator("body").innerText();
  const html = await page.content();
  for (const c of canaries) expect(text.includes(c) || html.includes(c)).toBe(false);
  await page.screenshot({ path: `${shots}/00d-empty-agents.png`, fullPage: true });
});
