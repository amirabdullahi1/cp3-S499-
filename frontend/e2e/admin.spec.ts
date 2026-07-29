/**
 * Admin Panel — REQ-6 (load the log corpus; read-only Bias Proxy List) plus
 * the Item 1.1 hardening: client-side seed validation, the persistent result
 * panel, and the accessible toast.
 */
import { expect, test } from "@playwright/test";
import { mockApi } from "./support/mock";

test.beforeEach(async ({ page }) => {
  await mockApi(page);
});

test("REQ-6: the Bias Proxy List renders read-only with all five proxies", async ({ page }) => {
  await page.goto("/admin");
  await expect(page.getByRole("heading", { level: 1, name: "Admin Panel" })).toBeVisible();

  const list = page.getByRole("list").filter({ hasText: "department" });
  for (const proxy of ["department", "seniority", "job_title", "location", "nationality"]) {
    await expect(list.getByText(proxy, { exact: true })).toBeVisible();
  }
  // Read-only: no inputs/buttons inside the bias list region.
  await expect(list.getByRole("textbox")).toHaveCount(0);
});

test("Item 1.1: an invalid seed is rejected client-side with a message", async ({ page }) => {
  // Record bodies rather than a bare "was it called": ApiHealthCard probes
  // this endpoint on mount as a contract check, so the call alone no longer
  // tells us whether the form submitted.
  const chaosBodies: Record<string, unknown>[] = [];
  await page.route("**/api/chaos-engine", (route, req) => {
    chaosBodies.push((req.postDataJSON() ?? {}) as Record<string, unknown>);
    return route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
  });
  await page.goto("/admin");

  await page.getByLabel("Seed").fill("abc123");
  await page.getByRole("button", { name: "Generate Corpus" }).click();

  // Scoped to the Chaos Engine panel, not all of main: ApiHealthCard also
  // renders a role="alert", so a page-wide query is now ambiguous.
  await expect(
    page.getByRole("region", { name: "Chaos Engine" }).getByRole("alert"),
  ).toContainText(/seed must be a whole number/i);
  // The invalid seed never reached the API — validation blocked it.
  expect(chaosBodies.some((b) => b.seed === "abc123")).toBe(false);
});

test("Item 1.1: a valid trigger echoes seed/count in a persistent result panel", async ({ page }) => {
  await page.goto("/admin");

  await page.getByLabel("Seed").fill("31337");
  await page.getByLabel("Event Set Size").fill("10000");
  await page.getByRole("button", { name: "Generate Corpus" }).click();

  const panel = page.locator("dl").filter({ hasText: "seed" });
  await expect(panel).toContainText("31337");
  await expect(panel).toContainText("10000");
  await expect(panel).toContainText("completed");
});

test("toast: error uses role=alert and can be dismissed", async ({ page }) => {
  // Detector call fails → error toast.
  await page.route("**/api/detectors", (route) =>
    route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ detail: "boom" }) }),
  );
  await page.goto("/admin");
  await page.getByRole("button", { name: "Apply Threshold" }).click();

  const toast = page.locator(".fixed.bottom-6");
  await expect(toast).toBeVisible();
  await expect(toast).toHaveAttribute("role", "alert");
  await toast.getByRole("button", { name: "Dismiss notification" }).click();
  await expect(toast).toHaveCount(0);
});
