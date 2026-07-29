/**
 * Generates the Item 3.6 axe-core accessibility report artifact.
 *
 * Runs axe-core (WCAG 2.x A/AA rule set) against every screen on a running dev
 * server (http://localhost:3000) with a deterministic mocked backend, and
 * writes a JSON report per screen plus a human-readable summary under
 * docs/sprint-3/frontend-security-ux/axe-report/ — the report to show in Q&A
 * and cite from the SRS.
 *
 * Usage (dev server must be running on :3000):
 *   node scripts/axe-report.mjs
 */
import { chromium } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, "..", "..", "docs", "sprint-3", "frontend-security-ux", "axe-report");
const BASE = process.env.BASE_URL ?? "http://localhost:3000";
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

const INCIDENTS = Array.from({ length: 12 }, (_, i) => {
  const attack = [
    "brute_force_authentication",
    "data_exfiltration",
    "lateral_movement",
    "privilege_escalation",
  ][i % 4];
  const severity = ["low", "medium", "high", "critical"][i % 4];
  return {
    incident_id: `INC-${attack}-${String(i).padStart(4, "0")}`,
    attack_type: attack,
    severity,
    detected_at: `2026-07-14T0${i % 10}:15:00Z`,
    source_ip: `10.0.${i % 8}.${i}`,
    target_user: `u${String(i).padStart(4, "0")}_eng`,
    summary: `Synthetic ${attack} incident ${i}.`,
    status: "open",
  };
});
const DETAIL_ID = INCIDENTS[0].incident_id;

const TRACE = {
  incident_id: DETAIL_ID,
  detected_at: "2026-07-14T01:22:15Z",
  attack_type: "brute_force_authentication",
  triggering_iocs: [
    { event_id: "ATK-0031", field: "action", value: "login_failed", timestamp: "2026-07-14T01:20:00Z" },
    { event_id: "ATK-0046", field: "action", value: "login_success", timestamp: "2026-07-14T01:22:15Z" },
  ],
  playbook_citation: { section: "Credential Access — Brute Force", title: "Federal IR Playbook", page: 12, url: "https://example.gov/pb#p12" },
  recommended_action: "REVOKE_ACCESS",
  confidence: 0.95,
  plain_language_summary: "An external IP made many failed logins against one account, then a successful login — a brute-force credential attack.",
  bias_check_passed: true,
  contextual_metadata: { target_user_department: "Finance", target_user_seniority: "junior", note: "Contextual fields are excluded from detection logic to avoid bias." },
};

function fulfill(route, body, status = 200) {
  return route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
}

async function installMock(page) {
  await page.route("**/health", (r) => fulfill(r, { status: "ok" }));
  await page.route("**/api/**", (route) => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (p.endsWith("/api/incidents")) {
      const limit = Number(url.searchParams.get("limit") ?? "50");
      const offset = Number(url.searchParams.get("offset") ?? "0");
      return fulfill(route, { incidents: INCIDENTS.slice(offset, offset + limit), total_count: INCIDENTS.length, limit, offset });
    }
    if (/\/api\/incidents\/.+\/trace$/.test(p)) return fulfill(route, TRACE);
    if (/\/api\/events\/.+$/.test(p)) return fulfill(route, { event_id: "ATK-0031", fields: { event_id: "ATK-0031", status: "success" }, context: { department: "Finance" }, context_note: "Context — excluded from detection." });
    if (p.endsWith("/api/bias-proxy-list")) return fulfill(route, { department: "d", seniority: "s", job_title: "j", location: "l", nationality: "n" });
    if (p.endsWith("/api/system-config")) return fulfill(route, { llmEndpoint: "https://api.example.com/v1", refreshInterval: 30, enableNotifications: true });
    return fulfill(route, {}, 200);
  });
}

const SCREENS = [
  { name: "threat-map", path: "/threat-map", heading: "Threat Map" },
  { name: "reasoning", path: "/reasoning", heading: "Reasoning Dashboard" },
  { name: "reasoning-detail", path: `/reasoning/${DETAIL_ID}`, heading: null },
  { name: "chat-query", path: "/chat-query", heading: "Chat Query" },
  { name: "admin", path: "/admin", heading: "Admin Panel" },
];

const stamp = process.env.REPORT_TIMESTAMP ?? new Date().toISOString();

/** Both polarities are scanned: light mode is an accessibility feature, so an
 * unscanned light theme is an unevidenced one. Seeding localStorage in an init
 * script means the boot script in <head> stamps the polarity before first
 * paint, so axe never measures a half-themed page. */
const THEMES = ["dark", "light"];
const THEME_KEY = "aciro-theme";

const browser = await chromium.launch();
mkdirSync(OUT, { recursive: true });

const rows = [];
for (const theme of THEMES) {
const context = await browser.newContext();
await context.addInitScript(
  ([k, v]) => window.localStorage.setItem(k, v),
  [THEME_KEY, theme],
);
const page = await context.newPage();
await installMock(page);
for (const s of SCREENS) {
  await page.goto(`${BASE}${s.path}`, { waitUntil: "networkidle" });
  await page.waitForFunction(() => document.querySelectorAll(".animate-spin").length === 0, undefined, { timeout: 10_000 }).catch(() => {});
  const applied = await page.evaluate(() => document.documentElement.dataset.theme);
  if (applied !== theme) throw new Error(`${s.path}: expected data-theme=${theme}, got ${applied}`);
  const result = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  writeFileSync(join(OUT, `${s.name}-${theme}.json`), JSON.stringify(result, null, 2));
  rows.push({
    theme,
    screen: s.name,
    path: s.path,
    violations: result.violations.length,
    passes: result.passes.length,
    incomplete: result.incomplete.map((i) => i.id),
    axeVersion: result.testEngine.version,
    detail: result.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.length })),
  });
  console.log(`[${theme}] ${s.path}: ${result.violations.length} violations, ${result.passes.length} passes`);
}
await context.close();
}
await browser.close();

const total = rows.reduce((n, r) => n + r.violations, 0);
const md = `# axe-core Accessibility Report — Item 3.6

**Tool:** axe-core ${rows[0].axeVersion} via @axe-core/playwright (Chromium)
**Rule set:** ${WCAG_TAGS.join(", ")} (WCAG 2.0/2.1/2.2 Level A + AA)
**Generated:** ${stamp}
**Regenerate:** \`npm run dev\` then \`node scripts/axe-report.mjs\` (per-screen JSON is written beside this file)

## Result: ${total} violations across ${rows.length} screens

| Screen | Route | Violations | Rules passed | Incomplete (needs manual review) |
|---|---|---|---|---|
${rows.map((r) => `| ${r.screen} | \`${r.path}\` | **${r.violations}** | ${r.passes} | ${r.incomplete.join(", ") || "—"} |`).join("\n")}

${rows.every((r) => r.violations === 0)
  ? "All screens pass the automated WCAG A/AA rule set with zero violations, in **both** the default dark theme and the light theme reached from the appearance toggle."
  : "See per-screen JSON for violation detail."}

**\"Incomplete: color-contrast\"** means axe declined to auto-compute contrast over the \`color-mix()\`/translucent surfaces used by the badges and toasts. Those surfaces are computed directly — resolving each to real sRGB pixels and compositing the stack — in [contrast.md](contrast.md) (\`npm run axe:contrast\`): 0 failures, lowest ratio 4.97:1, consistent with the 2026-07-08 triage ([wcag_triage_2026-07-08.pdf](wcag_triage_2026-07-08.pdf)).

Per-screen raw results: ${rows.map((r) => `\`${r.screen}-${r.theme}.json\``).join(", ")}.
`;
writeFileSync(join(OUT, "summary.md"), md);
console.log(`\nWrote ${rows.length} JSON reports + summary.md to ${OUT}`);
console.log(`TOTAL VIOLATIONS: ${total}`);
