import { defineConfig, devices } from "@playwright/test";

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
