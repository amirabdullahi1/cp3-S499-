/**
 * LIVE demo-path integration — runs against the REAL backend (no mocks) and
 * walks the Sprint 3 Final System Verification demo path through the actual UI,
 * asserting the backend's real responses satisfy the frontend-facing spec.
 * Meant to be watched (headed, slowMo) — see playwright.live.config.ts.
 *
 * Resilient to real data: discovers ids at runtime, tolerates the known backend
 * quirks (playbook page mocked as 0; re-seed not re-ingesting) rather than
 * asserting on them — those are tracked as backend flags, not frontend bugs.
 */
import { expect, test } from "@playwright/test";

const ACTION_LABELS = [/Revoke Access/i, /Block Ip/i, /Escalate To Human/i, /Monitor Only/i];

test.describe.configure({ mode: "serial" });

test("1.3 / 5.1: detections populate the Threat Map from the live backend", async ({ page }) => {
  await page.goto("/threat-map");
  await expect(page.getByRole("heading", { level: 1, name: "Threat Map" })).toBeVisible();
  await expect(page.getByText(/API Online/)).toBeVisible();

  // Real incidents render (or a legitimate empty state if the corpus is empty).
  const rows = page.locator("tbody tr");
  await expect(rows.first()).toBeVisible({ timeout: 20_000 });
  const firstId = (await rows.first().locator("td:first-child").innerText()).trim();
  expect(firstId).toMatch(/^INC-/);
  console.log(`Threat Map: ${await rows.count()} incidents; first = ${firstId}`);
});

test("4.1 / REQ-4: a live reasoning trace has all five elements", async ({ page }) => {
  await page.goto("/reasoning");
  await page.locator("tbody tr td:first-child a").first().click();
  await expect(page).toHaveURL(/\/reasoning\/INC-/);

  // 1 summary, 2 IoCs with event ids, 3 playbook citation, 4 contextual
  // metadata (ignored demographic fields), 5 recommended action + confidence.
  await expect(page.getByRole("heading", { name: "Plain-Language Summary" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Triggering IoCs/i })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Playbook Citation" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Contextual Metadata" })).toBeVisible();
  await expect(page.getByRole("progressbar", { name: "Confidence" })).toBeVisible();

  const action = page.getByText(new RegExp(ACTION_LABELS.map((r) => r.source).join("|"), "i")).first();
  await expect(action).toBeVisible();
  console.log(`Trace action chip: ${(await action.innerText()).trim()}`);
});

test("4.2: clicking a cited event id round-trips to the raw record", async ({ page }) => {
  await page.goto("/reasoning");
  await page.locator("tbody tr td:first-child a").first().click();
  await expect(page.getByRole("heading", { name: /Triggering IoCs/i })).toBeVisible();

  const eventBtn = page.locator("table button[aria-expanded]").first();
  const eventId = (await eventBtn.innerText()).trim();
  await eventBtn.click();
  await expect(eventBtn).toHaveAttribute("aria-expanded", "true");
  // The expanded panel shows the raw record (a definition list of fields).
  await expect(page.getByRole("definition").first()).toBeVisible({ timeout: 15_000 });
  console.log(`Event round-trip: ${eventId} → raw record shown`);
});

test("4.5 / REQ-3: a US1 query returns a live answer", async ({ page }) => {
  await page.goto("/chat-query");
  await page.getByRole("textbox", { name: "Query the log corpus" }).fill(
    "Show failed logins for user u0012",
  );
  await page.getByRole("button", { name: "Send" }).click();

  // A real response OR a graceful error bubble must appear (never a silent hang).
  const log = page.getByRole("log", { name: "Conversation" });
  await expect(log).toBeVisible();
  await expect(async () => {
    const text = await log.innerText();
    expect(text.length).toBeGreaterThan("Show failed logins for user u0012".length + 5);
  }).toPass({ timeout: 30_000 });
  console.log(`Chat response received (${(await log.innerText()).length} chars).`);
});

test("REQ-6: the Admin bias-proxy list loads from the live backend", async ({ page }) => {
  await page.goto("/admin");
  await expect(page.getByRole("heading", { level: 1, name: "Admin Panel" })).toBeVisible();
  const list = page.getByRole("list").filter({ hasText: "department" });
  for (const proxy of ["department", "seniority", "job_title", "location", "nationality"]) {
    await expect(list.getByText(proxy, { exact: true })).toBeVisible();
  }
});

test("1.1: chaos trigger accepts an assessor seed and echoes it", async ({ page }) => {
  await page.goto("/admin");
  await page.getByLabel("Seed").fill("31337");
  await page.getByLabel("Event Set Size").fill("2000");
  await page.getByRole("button", { name: "Generate Corpus" }).click();

  // The persistent result panel echoes the seed we supplied (proves the live
  // POST /api/chaos-engine round-tripped it, not a canned value).
  await expect(page.locator("dl").filter({ hasText: "seed" })).toContainText("31337", {
    timeout: 60_000,
  });
});

test("2.1 / 2.5: the live trace shows RAG provenance and deep-links into the playbook", async ({
  page,
}) => {
  // Discover a real incident, then assert the RAG citation the live backend
  // actually serves — not a mocked one.
  await page.goto("/reasoning");
  const firstTrace = page.getByRole("link", { name: /^INC-/ }).first();
  await expect(firstTrace).toBeVisible();
  await firstTrace.click();
  await expect(page.getByRole("heading", { name: "Playbook Citation" })).toBeVisible();

  // Item 2.1: the retrieval similarity is visible, proving the citation was
  // retrieved rather than taken from the hardcoded fallback table.
  const similarity = page.getByText(/similarity \d\.\d\d/);
  await expect(
    similarity,
    "no similarity shown — backend is serving the static fallback citation " +
      "(playbook_citation.score missing). Redeploy the backend with the RAG " +
      "score wiring.",
  ).toBeVisible();

  // Item 2.5: one click opens the source PDF at the cited page.
  const pdfLink = page.getByRole("link", { name: /Open playbook at page/ });
  await expect(pdfLink).toBeVisible();
  const href = await pdfLink.getAttribute("href");
  expect(href).toMatch(/^https?:\/\//);           // absolute -> hits the API, not Next
  expect(href).toContain("/api/playbooks/");
  expect(href).toMatch(/#page=[1-9]\d*$/);        // a real page, never 0

  // The PDF must actually be served (200 + application/pdf), otherwise the
  // "click to open" demo step dead-ends on a 404.
  const res = await page.request.get(href!.split("#")[0]);
  expect(res.status()).toBe(200);
  expect(res.headers()["content-type"]).toContain("pdf");
});
