import { defineConfig } from "@playwright/test";
import { resolve } from "node:path";

// Two bridges: the certification lab (AEGIS_HOME) and a fresh, empty home for onboarding.
const fresh = process.env.AEGIS_ONBOARD_HOME || resolve("test-results/onboard-home");

export default defineConfig({
  testDir: "tests",
  timeout: 60_000,
  workers: 1,
  use: { baseURL: "http://localhost:1420", viewport: { width: 1360, height: 860 } },
  projects: [
    { name: "lab", testMatch: "studio.spec.ts" },
    { name: "onboarding", testMatch: "onboarding.spec.ts", use: { baseURL: "http://localhost:1421" } },
  ],
  webServer: [
    {
      command: "npx vite --port 1420 --strictPort",
      url: "http://localhost:1420",
      reuseExistingServer: false,
      env: { AEGIS_STUDIO_BRIDGE: "1" },
    },
    {
      command: `rm -rf '${fresh}' && npx vite --port 1421 --strictPort`,
      url: "http://localhost:1421",
      reuseExistingServer: false,
      env: { AEGIS_STUDIO_BRIDGE: "1", AEGIS_HOME: fresh },
    },
  ],
});
