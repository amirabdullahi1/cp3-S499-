import { defineConfig, devices } from "@playwright/test";

/**
 * Playwright config for the WCAG AA accessibility bucket (REQ-T6).
 *
 * `reuseExistingServer: true` means a dev server already running on :3000 is
 * used as-is (never killed or restarted); Playwright only starts `npm run dev`
 * itself when nothing is listening there (e.g. in CI).
 */
export default defineConfig({
  testDir: "e2e",
  testIgnore: "**/live/**", // the live-backend suite runs via playwright.live.config.ts
  forbidOnly: !!process.env.CI,
  reporter: [["list"]],
  use: {
    baseURL: "http://localhost:3000",
    trace: "on-first-retry",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: {
    command: "npm run dev",
    url: "http://localhost:3000",
    reuseExistingServer: true,
    timeout: 120_000,
  },
});
