/**
 * Chat Query — REQ-3 (plain-English query → summary + matched events with
 * event_id/timestamp/source_ip/user_id + cited playbook; §3.3.3 alt flows:
 * empty-query validation, no-match indication) and demo Items 4.3 (Tier-3
 * causal chain), 4.4 (hallucination refusal), 4.5 (US1 round-trip), plus the
 * multi-turn history param (ported ahead of the AI-orchestration backend half;
 * the deployed backend ignores it until that merges — this asserts the frontend
 * SENDS it correctly).
 */
import { expect, test } from "@playwright/test";
import { mockApi } from "./support/mock";

test("REQ-3 / §3.3.3 Alt Flow 4: empty query shows a validation message", async ({ page }) => {
  await mockApi(page);
  await page.goto("/chat-query");
  const box = page.getByRole("textbox", { name: "Query the log corpus" });
  await box.click();
  await box.press("Enter");

  await expect(page.getByRole("main").getByRole("alert")).toContainText(/enter a query/i);
});

test("REQ-3 / Item 4.5: US1 round-trip renders all four event fields + summary + playbook", async ({ page }) => {
  await mockApi(page, {
    query: {
      summary: "Found 1 failed login for u0012_fin.",
      matched_events: [
        { event_id: "ATK-0031", timestamp: "2026-07-14T01:20:00Z", source_ip: "185.44.12.3", user_id: "u0012_fin" },
      ],
      playbook_section: "Credential Access — Brute Force (p.12)",
    },
  });
  await page.goto("/chat-query");

  await page.getByRole("textbox", { name: "Query the log corpus" }).fill(
    "Were there any failed logins for u0012_fin last night?",
  );
  await page.getByRole("button", { name: "Send" }).click();

  const log = page.getByRole("log", { name: "Conversation" });
  await expect(log).toContainText("Found 1 failed login");
  // all four required columns
  for (const col of ["Event ID", "Timestamp", "Source IP", "User"]) {
    await expect(log.getByRole("columnheader", { name: col })).toBeVisible();
  }
  await expect(log).toContainText("ATK-0031");
  await expect(log).toContainText("185.44.12.3");
  await expect(log).toContainText("u0012_fin");
  await expect(log).toContainText("Credential Access — Brute Force");
});

test("REQ-3 / Alt Flow 1: no matching events shows an explicit line", async ({ page }) => {
  await mockApi(page, {
    query: { summary: "Nothing matched.", matched_events: [], playbook_section: "Some section" },
  });
  await page.goto("/chat-query");
  await page.getByRole("textbox", { name: "Query the log corpus" }).fill("nonsense query xyz");
  await page.getByRole("button", { name: "Send" }).click();

  await expect(page.getByText("No matching events were identified for this query.")).toBeVisible();
});

test("Item 4.4: out-of-playbook query shows an explicit no-match refusal", async ({ page }) => {
  await mockApi(page, {
    query: { summary: "No relevant playbook section found.", matched_events: [], playbook_section: null },
  });
  await page.goto("/chat-query");
  await page.getByRole("textbox", { name: "Query the log corpus" }).fill("SQL injection on the login form");
  await page.getByRole("button", { name: "Send" }).click();

  await expect(page.getByText("No matching playbook section found.")).toBeVisible();
});

test("Item 4.3: Tier-3 causal chain renders as walkable numbered steps", async ({ page }) => {
  await mockApi(page, {
    query: {
      summary: "Yes — the successful login followed a brute-force from the same IP.",
      matched_events: [],
      playbook_section: "Credential Stuffing §4.2",
      chain: [
        { step: 1, description: "15 failed logins from 185.44.12.3 in 5 minutes", event_ids: ["ATK-0031", "ATK-0045"] },
        { step: 2, description: "Successful login from the same IP", event_ids: ["ATK-0046"] },
        { step: 3, description: "Sensitive file access by the account", event_ids: ["EVT-1201"] },
      ],
    },
  });
  await page.goto("/chat-query");
  await page.getByRole("textbox", { name: "Query the log corpus" }).fill(
    "Did the successful login follow a brute-force, and did that user access sensitive files?",
  );
  await page.getByRole("button", { name: "Send" }).click();

  await expect(page.getByText("Reasoning Chain")).toBeVisible();
  const steps = page.getByRole("log").locator("ol[role='list'] > li");
  await expect(steps).toHaveCount(3);
  await expect(steps.first()).toContainText("15 failed logins");
  await expect(steps.first()).toContainText("ATK-0031");
});

test("multi-turn: the second query sends prior turns as history", async ({ page }) => {
  const queryLog: Array<{ text: string; history?: unknown }> = [];
  await mockApi(page, {
    queryLog,
    query: (body: { text: string }) => ({
      summary: `Answer to: ${body.text}`,
      matched_events: [],
      playbook_section: null,
    }),
  });
  await page.goto("/chat-query");
  const box = page.getByRole("textbox", { name: "Query the log corpus" });

  await box.fill("first question");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByRole("log")).toContainText("Answer to: first question");

  await box.fill("second question");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByRole("log")).toContainText("Answer to: second question");

  expect(queryLog).toHaveLength(2);
  // First call: no history. Second call: carries the first exchange.
  expect(queryLog[0].history).toBeUndefined();
  const hist = queryLog[1].history as Array<{ role: string; content: string }>;
  expect(hist.some((m) => m.role === "user" && m.content === "first question")).toBe(true);
  expect(hist.some((m) => m.role === "assistant")).toBe(true);
});

test("REQ-3 / Alt Flow 3: a query error is announced and the input is preserved for retry", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/query", (route) =>
    route.fulfill({
      status: 502,
      contentType: "application/json",
      body: JSON.stringify({ detail: "LLM upstream error" }),
    }),
  );
  await page.goto("/chat-query");
  const box = page.getByRole("textbox", { name: "Query the log corpus" });
  await box.fill("show me failed logins for u0012");
  await page.getByRole("button", { name: "Send" }).click();

  // Error bubble is announced in the conversation log...
  await expect(page.getByRole("log")).toContainText(/LLM upstream error|Query failed/i);
  // ...and the failed query is restored to the composer so retry is one keypress.
  await expect(box).toHaveValue("show me failed logins for u0012");
});

test("Clear chat empties the conversation and returns focus to the composer", async ({ page }) => {
  await mockApi(page);
  await page.goto("/chat-query");
  await page.getByRole("textbox", { name: "Query the log corpus" }).fill("hello");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByRole("log")).toContainText("hello");

  await page.getByRole("button", { name: "Clear chat" }).click();
  await expect(page.getByRole("log")).toHaveCount(0);
  await expect(page.getByRole("textbox", { name: "Query the log corpus" })).toBeFocused();
});

test("playbook citation deep-links into the source PDF at the cited page", async ({ page }) => {
  await mockApi(page);
  await page.goto("/chat-query");
  await page.getByRole("textbox", { name: "Query the log corpus" }).fill("brute force");
  await page.getByRole("button", { name: "Send" }).click();

  const pdfLink = page.getByRole("link", { name: /Credential Access/ });
  await expect(pdfLink).toBeVisible();
  const href = await pdfLink.getAttribute("href");
  // Routed through the in-app PDF.js viewer so the passage is highlighted.
  expect(href).toMatch(/^\/playbook\?/);
  const q = new URLSearchParams(href!.split("?")[1]);
  expect(q.get("page")).toBe("12");
  expect(q.get("file")).toMatch(/^https?:\/\/.*\/api\/playbooks\/ACIRO%20Security%20Playbook\.pdf$/);
});
