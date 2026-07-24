/**
 * Reasoning Dashboard — REQ-4 (full trace: IoCs, summary, confidence,
 * citation, bias-check status), REQ-5 (recommended action is one of the four
 * enum values, suggestion only) and Item 4.2 (event-id → raw-record round-trip).
 */
import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { ACTION_ENUM, mockApi } from "./support/mock";

const INCIDENT = "INC-brute_force_authentication-0000";
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

test.beforeEach(async ({ page }) => {
  await mockApi(page);
});

test("REQ-4: index lists incidents with reasoning traces", async ({ page }) => {
  await page.goto("/reasoning");
  await expect(page.getByRole("heading", { level: 1, name: "Reasoning Dashboard" })).toBeVisible();
  await expect(page.locator("tbody tr").first()).toBeVisible();
  await expect(page.getByRole("table")).toContainText("INC-");
});

test("REQ-4: detail shows all five trace elements", async ({ page }) => {
  await page.goto(`/reasoning/${INCIDENT}`);

  // 1. incident header (h1) + 2. plain-language summary
  await expect(page.getByRole("heading", { level: 1, name: INCIDENT })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Plain-Language Summary" })).toBeVisible();
  await expect(page.getByText(/brute-force credential attack/i)).toBeVisible();

  // 3. triggering IoCs table cites event_ids
  await expect(page.getByRole("heading", { name: /Triggering IoCs/i })).toBeVisible();
  await expect(page.getByRole("table")).toContainText("ATK-0031");

  // 4. playbook citation with a real page number
  await expect(page.getByRole("heading", { name: "Playbook Citation" })).toBeVisible();
  await expect(page.getByText("Credential Access — Brute Force")).toBeVisible();
  await expect(page.getByText(/page\s*12/i)).toBeVisible();

  // 5. contextual metadata names the ignored demographic fields (bias status)
  await expect(page.getByRole("heading", { name: "Contextual Metadata" })).toBeVisible();
  await expect(page.getByText(/excluded from detection/i)).toBeVisible();

  // confidence meter is exposed as a named progressbar
  await expect(page.getByRole("progressbar", { name: "Confidence" })).toBeVisible();
});

test("REQ-5: recommended action is one of the four enum values", async ({ page }) => {
  await page.goto(`/reasoning/${INCIDENT}`);
  // ActionChip renders a humanised label; assert the underlying value maps to the enum.
  const labels = ACTION_ENUM.map((a) =>
    a.split("_").map((w) => w[0] + w.slice(1).toLowerCase()).join(" "),
  );
  const chip = page.getByText(new RegExp(labels.join("|"), "i")).first();
  await expect(chip).toBeVisible();
});

test("Item 4.2: clicking a cited event id reveals the raw record", async ({ page }) => {
  await page.goto(`/reasoning/${INCIDENT}`);

  const eventBtn = page.getByRole("button", { name: /ATK-0031/ }).first();
  await expect(eventBtn).toHaveAttribute("aria-expanded", "false");
  await eventBtn.click();
  await expect(eventBtn).toHaveAttribute("aria-expanded", "true");

  // The raw record round-trips: fields shown verbatim in the record's <dl>;
  // user_id is bias-sanitised.
  await expect(
    page.getByRole("definition").filter({ hasText: "login_success" }),
  ).toBeVisible();
  await expect(page.getByText("u0012_[redacted]")).toBeVisible();
});

test("REQ-7: the reasoning detail page has no WCAG A/AA violations", async ({ page }) => {
  await page.goto(`/reasoning/${INCIDENT}`);
  await expect(page.getByRole("heading", { level: 1, name: INCIDENT })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  expect(results.violations).toEqual([]);
});

test("404: unknown incident shows a not-found state, not a crash", async ({ page }) => {
  await mockApi(page, { failWith: 404 });
  await page.goto("/reasoning/INC-does-not-exist");
  await expect(page.getByText("Incident not found")).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to Threat Map" })).toBeVisible();
});
