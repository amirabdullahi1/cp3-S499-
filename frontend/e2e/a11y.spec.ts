/**
 * WCAG 2.x A/AA accessibility bucket over the four screens (REQ-T6).
 *
 * Each test navigates, waits for the page's h1 (hydration marker), lets the
 * initial fetches settle into data or error StateBlocks, then runs axe with
 * the WCAG A/AA tag set. A dead backend is fine — error states are still
 * scannable — only axe violations fail a test.
 */
import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

const SCREENS = [
  { path: "/threat-map", heading: "Threat Map" },
  { path: "/reasoning", heading: "Reasoning Dashboard" },
  { path: "/chat-query", heading: "Chat Query" },
  { path: "/admin", heading: "Admin Panel" },
] as const;

/** Both polarities are graded surfaces, so both are scanned. Light mode exists
 * for users who cannot read light-on-dark; shipping it with contrast failures
 * would defeat the point of adding it. Seeded via localStorage before
 * navigation so the boot script applies it on the very first paint. */
const THEMES = ["dark", "light"] as const;

async function useTheme(page: Page, theme: (typeof THEMES)[number]) {
  await page.addInitScript(
    ([key, value]) => window.localStorage.setItem(key, value),
    ["aciro-theme", theme] as const,
  );
}

/** Wait until the initial loading spinners resolve (to data OR to an error
 * StateBlock). Tolerant: if something keeps spinning we scan anyway — a
 * spinner is valid UI, and only axe violations may fail the test. */
async function settle(page: Page) {
  await page
    .waitForFunction(
      () => document.querySelectorAll(".animate-spin").length === 0,
      undefined,
      { timeout: 15_000 },
    )
    .catch(() => {});
}

for (const theme of THEMES) {
  for (const { path, heading } of SCREENS) {
    test(`${path} has no WCAG A/AA violations (${theme})`, async ({ page }) => {
      await useTheme(page, theme);
      await page.goto(path);
      await expect(
        page.getByRole("heading", { level: 1, name: heading }),
      ).toBeVisible();
      expect(
        await page.evaluate(() => document.documentElement.dataset.theme),
      ).toBe(theme);
      await settle(page);

      const results = await new AxeBuilder({ page })
        .withTags(WCAG_TAGS)
        .analyze();

      expect(results.violations).toEqual([]);
    });
  }
}

test("keyboard smoke: first Tab on /threat-map focuses the skip link", async ({
  page,
}) => {
  await page.goto("/threat-map");
  await expect(
    page.getByRole("heading", { level: 1, name: "Threat Map" }),
  ).toBeVisible();

  await page.keyboard.press("Tab");

  const skipLink = page.getByRole("link", { name: "Skip to main content" });
  await expect(skipLink).toBeFocused();
  await expect(skipLink).toHaveAttribute("href", "#main");
});

for (const theme of THEMES) {
  test(`/playbook (PDF.js viewer) has no WCAG A/AA violations (${theme})`, async ({
    page,
  }) => {
    // The viewer route with no file: the empty state must still be accessible
    // (the PDF canvas itself is third-party and scanned separately by hand).
    await useTheme(page, theme);
    await page.goto("/playbook");
    await expect(
      page.getByRole("heading", { level: 1, name: "Playbook" }),
    ).toBeVisible();
    const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
    expect(results.violations).toEqual([]);
  });
}
