import { readFileSync } from "node:fs";
import { defineConfig, devices } from "@playwright/test";

/**
 * Next loads `.env.local` for the browser bundle, but the Playwright process
 * itself does not — so a node-side check (the contract spec's fetch of
 * `/openapi.json`) would silently aim at localhost while the UI under test
 * talks to the tailnet node. Load it here so both halves agree on which
 * backend "live" means.
 */
for (const file of [".env.local", ".env"]) {
  try {
    for (const line of readFileSync(file, "utf8").split("\n")) {
      const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
      if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
    }
  } catch {
    /* absent is fine — CI sets these in the job environment */
  }
}

/**
 * LIVE integration config — drives the real backend (whatever
 * NEXT_PUBLIC_API_BASE_URL points at, e.g. the aciro-server tailnet node)
 * through the actual UI. Separate from the hermetic mock suite because it
 * needs a live backend and is meant to be *watched*.
 *
 *   npm run test:e2e:live            # headed, slow enough to follow
 *   npm run test:e2e:live -- --headed=false   # headless (still records video)
 *
 * Records video + trace under test-results/ so the run is re-watchable.
 */
export default defineConfig({
  testDir: "e2e/live",
  forbidOnly: !!process.env.CI,
  reporter: [["list"]],
  timeout: 60_000,
  use: {
    baseURL: "http://localhost:3000",
    headless: false,
    trace: "on",
    video: "on",
    launchOptions: { slowMo: 350 }, // slow enough to follow along by eye
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "npm run dev",
    url: "http://localhost:3000",
    reuseExistingServer: true,
    timeout: 120_000,
  },
});
