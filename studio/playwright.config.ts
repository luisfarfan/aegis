import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "tests",
  timeout: 30_000,
  use: { baseURL: "http://localhost:1420", viewport: { width: 1360, height: 860 } },
  webServer: {
    command: "npx vite --port 1420 --strictPort",
    url: "http://localhost:1420",
    reuseExistingServer: false,
    env: { AEGIS_STUDIO_BRIDGE: "1" },
  },
});
