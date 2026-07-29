/**
 * Item 5.1 — the Sprint 3 demo path, frontend legs, stitched into one flow:
 * trigger the chaos engine (Admin) → detections populate the Threat Map →
 * drill into a Reasoning trace → round-trip a cited event id. Plus a nav smoke
 * proving every primary route is reachable from the Navbar.
 */
import { expect, test } from "@playwright/test";
import { mockApi } from "./support/mock";

test("5.1: trigger → threat map → trace → event round-trip", async ({ page }) => {
  // The whole demo path in one test: three routes, each an on-demand compile
  // under `next dev`, plus a corpus trigger. That does not fit the 30s default
  // when the suite runs its workers in parallel.
  test.slow();
  await mockApi(page);

  // 1. Admin: trigger a fresh corpus and see it acknowledged.
  await page.goto("/admin");
  await page.getByLabel("Seed").fill("31337");
  await page.getByRole("button", { name: "Generate Corpus" }).click();
  await expect(page.locator("dl").filter({ hasText: "seed" })).toContainText("31337");

  // 2. Threat Map: detections are listed.
  await page.getByRole("link", { name: "Threat Map" }).click();
  await expect(page).toHaveURL(/\/threat-map$/);
  await expect(page.locator("tbody tr").first()).toBeVisible();
  // The footer count only appears once the page of rows is final, so this also
  // rules out clicking a row that is about to be re-rendered.
  await expect(page.getByText(/Showing 1–\d+ of \d+/)).toBeVisible();

  // 3. Drill into the first incident's Reasoning trace.
  await page.locator("tbody tr td:first-child a").first().click();
  // Generous on purpose. The suite runs against `next dev`, which compiles a
  // route the first time it is requested; under parallel workers that first
  // hit on /reasoning/[id] can exceed the 5s default. App Router does not
  // change the URL until the server responds, so a slow compile looks exactly
  // like a click that never navigated — which is how this read as a flake.
  await expect(page).toHaveURL(/\/reasoning\/INC-/, { timeout: 30_000 });
  await expect(page.getByRole("heading", { name: "Plain-Language Summary" })).toBeVisible();

  // 4. Round-trip a cited event id to its raw record.
  await page.getByRole("button", { name: /ATK-0031/ }).first().click();
  await expect(
    page.getByRole("definition").filter({ hasText: "login_success" }),
  ).toBeVisible();
});

test("nav: every primary route is reachable and titled", async ({ page }) => {
  await mockApi(page);
  const routes = [
    { link: "Threat Map", url: /\/threat-map$/, title: "Threat Map — ACIRO" },
    { link: "Reasoning", url: /\/reasoning$/, title: "Reasoning Dashboard — ACIRO" },
    { link: "Chat Query", url: /\/chat-query$/, title: "Chat Query — ACIRO" },
    { link: "Admin", url: /\/admin$/, title: "Admin Panel — ACIRO" },
  ];
  await page.goto("/threat-map");
  for (const r of routes) {
    await page.getByRole("navigation", { name: "Primary" }).getByRole("link", { name: r.link }).click();
    // waitForURL, not a bare assertion: a click that lands before the app has
    // hydrated is swallowed by React without navigating, and the retry window
    // has to cover hydration on a cold dev server.
    await page.waitForURL(r.url, { timeout: 15_000 });
    await expect(page).toHaveTitle(r.title);
  }
});
