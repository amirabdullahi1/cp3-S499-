/**
 * Threat Map — REQ-1 (incident listing, filter by attack type + severity,
 * pagination, severity counts) and REQ-2 (incident → Reasoning navigation).
 */
import { expect, test } from "@playwright/test";
import { mockApi } from "./support/mock";

test.beforeEach(async ({ page }) => {
  await mockApi(page); // 120 incidents: 30 per attack type, 30 per severity
});

test("REQ-1: lists incidents with corpus count and a full first page", async ({ page }) => {
  await page.goto("/threat-map");
  await expect(page.getByRole("heading", { level: 1, name: "Threat Map" })).toBeVisible();

  await expect(page.getByText("120 incidents detected in corpus")).toBeVisible();
  // The index opens at 25 rows (the reader can raise it; see below).
  await expect(page.locator("tbody tr")).toHaveCount(25);
  await expect(page.getByText("Showing 1–25 of 120")).toBeVisible();
});

test("REQ-1: filters by severity", async ({ page }) => {
  await page.goto("/threat-map");
  await page.getByLabel("Filter by severity").selectOption("critical");

  // 30 of 120 are critical → 25 on the first page, so the pager is shown.
  await expect(page.getByText("30 matches")).toBeVisible();
  await expect(page.locator("tbody tr")).toHaveCount(25);
  await expect(page.getByRole("navigation", { name: "Incident index pages" })).toBeVisible();
});

test("REQ-1: filters by attack type", async ({ page }) => {
  await page.goto("/threat-map");
  await page.getByLabel("Filter by attack type").selectOption("brute_force_authentication");

  await expect(page.getByText("30 matches")).toBeVisible();
  await expect(page.locator("tbody tr")).toHaveCount(25);
  // Every visible incident id belongs to the selected attack type.
  const ids = await page.locator("tbody tr td:first-child").allInnerTexts();
  expect(ids.every((t) => t.includes("brute_force"))).toBe(true);
});

test("REQ-1: paginates with Prev/Next and correct ranges", async ({ page }) => {
  await page.goto("/threat-map");
  const pager = page.getByRole("navigation", { name: "Incident index pages" });
  await expect(pager).toBeVisible();

  await expect(pager.getByRole("button", { name: "‹ Prev" })).toBeDisabled();
  await pager.getByRole("button", { name: "Next ›" }).click();

  await expect(page.getByText("Showing 26–50 of 120")).toBeVisible();
  await expect(pager.getByRole("button", { name: "‹ Prev" })).toBeEnabled();

  // First row of page 2 is record index 25.
  await expect(page.locator("tbody tr td:first-child").first()).toContainText("0025");
});

test("REQ-2: clicking an incident opens its Reasoning trace", async ({ page }) => {
  await page.goto("/threat-map");
  const firstId = (await page.locator("tbody tr td:first-child").first().innerText()).trim();

  await page.locator("tbody tr td:first-child a").first().click();

  await expect(page).toHaveURL(new RegExp(`/reasoning/${firstId}`));
});

test("live region and pause control are present (4.1.3 / 2.2.2)", async ({ page }) => {
  await page.goto("/threat-map");
  await expect(page.getByRole("heading", { level: 1, name: "Threat Map" })).toBeVisible();

  const pause = page.getByRole("button", { name: "Pause live updates" });
  await expect(pause).toHaveAttribute("aria-pressed", "false");
  await pause.click();
  await expect(page.getByRole("button", { name: "Resume live updates" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
});

test("error state is announced when the backend is down (4.1.3)", async ({ page }) => {
  await mockApi(page, { failWith: 503 });
  await page.goto("/threat-map");

  await expect(page.getByRole("main").getByRole("alert")).toContainText(
    /cannot reach|failed/i,
  );
});

test("REQ-1: rows per page is adjustable and re-pages from the start", async ({ page }) => {
  await page.goto("/threat-map");
  await expect(page.locator("tbody tr")).toHaveCount(25);

  await page.getByLabel("Rows per page").selectOption("100");
  await expect(page.locator("tbody tr")).toHaveCount(100);
  await expect(page.getByText("Showing 1–100 of 120")).toBeVisible();

  // Changing the size returns to the first page rather than a stale offset.
  await page.getByLabel("Rows per page").selectOption("50");
  await expect(page.getByText("Showing 1–50 of 120")).toBeVisible();
});

test.describe("date filter", () => {
  // The fixture stamps incidents in UTC; pin the zone so day bucketing (which
  // is local, as an analyst reads it) maps onto known fixture rows.
  test.use({ timezoneId: "UTC" });

  test("one click filters to a single day; a second click extends to a range", async ({
    page,
  }) => {
    await page.goto("/threat-map");
    await page.getByRole("button", { name: /Filter by date/ }).click();

    const dialog = page.getByRole("dialog", { name: "Filter incidents by date" });
    await expect(dialog).toBeVisible();

    // Addressed by date attribute, not accessible name: that name comes from
    // toLocaleDateString and is locale-dependent ("Monday, July 20, 2026"
    // under en-US vs "Monday, 20 July 2026" under en-GB), so matching on it
    // made the test pass or fail on the runner's locale, not the behaviour.
    // 2026-07-20 holds exactly 4 of the 120 fixture incidents.
    await dialog.locator('[data-day="2026-07-20"]').click();
    await expect(page.getByText("4 matches")).toBeVisible();
    await expect(page.locator("tbody tr")).toHaveCount(4);

    // Second click extends the selection rather than replacing it.
    await dialog.locator('[data-day="2026-07-21"]').click();
    await expect(page.getByText("8 matches")).toBeVisible();
    await expect(page.locator("tbody tr")).toHaveCount(8);
  });

  test("the date filter is clearable and keyboard operable", async ({ page }) => {
    await page.goto("/threat-map");
    await page.getByRole("button", { name: /Filter by date/ }).click();
    const dialog = page.getByRole("dialog", { name: "Filter incidents by date" });

    // Roving focus: arrows move within the grid, Enter selects.
    await dialog.locator('[data-day="2026-07-20"]').focus();
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("Enter");
    await expect(page.getByText("4 matches")).toBeVisible();

    // Escape closes and returns focus to the trigger.
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(page.getByRole("button", { name: /Filter by date/ })).toBeFocused();

    await page.getByRole("button", { name: "Clear the date filter" }).click();
    await expect(page.getByText("120 matches")).toBeVisible();
  });
});
