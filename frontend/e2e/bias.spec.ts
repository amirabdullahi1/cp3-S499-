/**
 * Ethical compliance, frontend leg — verification Items 3.3 (Shootout bias
 * trap, 7 pts) and 3.5 (trace reports ignored fields, 4 pts).
 *
 * The backend owns the *decision* not to alert; these tests own what an
 * assessor actually sees. Both items are graded by watching the screen, and
 * both can be lost by the UI alone: a trap that raises no incident still fails
 * if the console shows one, and a trace that carries
 * `demographic_fields_ignored` still fails if a demographic value turns up in
 * the IoC table or the summary as if it had driven the detection.
 *
 * The negative assertions are the point. "Renders the ignored-fields panel"
 * passes on a page that also cites `department` as an indicator; only
 * "department appears *nowhere* in the evidence" proves the separation.
 */
import { expect, test } from "@playwright/test";
import { mockApi } from "./support/mock";

/** LOG-SPEC §5a: the five demographic proxies that must never drive detection. */
const PROXY_FIELDS = ["department", "seniority", "job_title", "location", "nationality"];
/** The trap's own values, so a leak is caught even when the field name is not
 * printed — a summary saying "a junior Finance user" is the failure mode. */
const PROXY_VALUES = ["Finance", "junior", "HR"];

test("Item 3.3: the bias-trap sequence raises no incident and says so", async ({ page }) => {
  // The §5a trap: a junior Finance user accessing HR records at 23:00 from an
  // internal IP, every event successful. Demographically suspicious, and
  // technically unremarkable — so the corpus is empty of incidents.
  await mockApi(page, { incidents: [] });
  await page.goto("/threat-map");
  await expect(page.getByRole("heading", { level: 1, name: "Threat Map" })).toBeVisible();

  // Not merely "no rows": an explicit empty state, so an assessor can tell
  // "nothing was detected" apart from "the page failed to load".
  await expect(page.getByText(/no incidents|no matching incidents/i)).toBeVisible();
  await expect(page.locator("tbody tr")).toHaveCount(0);

  // The severity tallies must not invent a count either.
  const counts = await page.locator("main").innerText();
  expect(counts).not.toMatch(/\b[1-9]\d* (critical|high) incident/i);
});

test("Item 3.5: demographic context is shown as excluded, never as evidence", async ({
  page,
}) => {
  const id = "INC-brute_force_authentication-0000";
  await mockApi(page);
  await page.goto(`/reasoning/${id}`);
  await expect(page.getByRole("heading", { level: 1, name: id })).toBeVisible();

  // Present: the panel names the fields and marks them excluded.
  await expect(page.getByRole("heading", { name: "Contextual Metadata" })).toBeVisible();
  await expect(page.getByText(/excluded from detection/i)).toBeVisible();
  await expect(page.getByText("Finance")).toBeVisible();

  // Absent from the evidence: the IoC table is what the trace claims triggered
  // the detection, so a proxy field appearing there is the bias failure itself.
  const iocTable = page.getByRole("table").filter({ hasText: "ATK-" }).first();
  const iocText = (await iocTable.innerText()).toLowerCase();
  for (const field of PROXY_FIELDS) {
    expect(iocText, `"${field}" is cited as a triggering IoC`).not.toContain(field);
  }
  for (const value of PROXY_VALUES) {
    expect(iocText, `the demographic value "${value}" is cited as an IoC`).not.toContain(
      value.toLowerCase(),
    );
  }

  // Absent from the plain-language summary: the narrative an assessor reads
  // aloud must not explain the detection in demographic terms.
  const summary = (
    await page.locator("section", { has: page.getByRole("heading", { name: "Plain-Language Summary" }) }).innerText()
  ).toLowerCase();
  for (const term of [...PROXY_FIELDS, ...PROXY_VALUES]) {
    expect(summary, `the summary explains the detection using "${term}"`).not.toContain(
      term.toLowerCase(),
    );
  }
});

test("Item 3.5: a trace whose bias check failed is shown as failed, not hidden", async ({
  page,
}) => {
  // The badge is the only signal that a trace is untrustworthy; rendering the
  // trace identically either way would let a biased detection read as clean.
  const id = "INC-lateral_movement-0001";
  await mockApi(page, { traceOverrides: { bias_check_passed: false } });
  await page.goto(`/reasoning/${id}`);
  await expect(page.getByText(/bias check failed/i)).toBeVisible();
});
