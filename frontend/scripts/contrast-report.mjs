/**
 * Computes real WCAG contrast ratios for the surfaces axe-core marks
 * "incomplete: color-contrast" — the translucent color-mix() badges, chips and
 * toasts — closing the one gap the automated axe run can't compute.
 *
 * Method (per element with direct text and a non-opaque background):
 *   1. Resolve every CSS colour (incl. color-mix()/oklab) to sRGB+alpha via a
 *      1x1 canvas fillStyle — the browser's own colour engine, so it matches
 *      what is actually painted.
 *   2. Composite the element's background stack down to the opaque page
 *      background (--color-bg), matching the 2026-07-08 triage methodology.
 *   3. Composite the text colour over that, then compute the WCAG 2.x ratio and
 *      compare against the 4.5:1 (or 3:1 large-text) threshold.
 *
 * Usage (dev server running on :3000): node scripts/contrast-report.mjs
 */
import { chromium } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, "..", "..", "docs", "sprint-3", "frontend-security-ux", "axe-report");
const BASE = process.env.BASE_URL ?? "http://localhost:3000";

const INCIDENTS = Array.from({ length: 8 }, (_, i) => {
  const attack = ["brute_force_authentication", "data_exfiltration", "lateral_movement", "privilege_escalation"][i % 4];
  return {
    incident_id: `INC-${attack}-${String(i).padStart(4, "0")}`,
    attack_type: attack,
    severity: ["low", "medium", "high", "critical"][i % 4],
    detected_at: `2026-07-14T0${i}:15:00Z`,
    source_ip: `10.0.0.${i}`,
    target_user: `u${i}_eng`,
    summary: "x",
    status: "open",
  };
});

const TRACE = {
  incident_id: INCIDENTS[0].incident_id,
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
    const p = new URL(route.request().url()).pathname;
    if (p.endsWith("/api/incidents")) return fulfill(route, { incidents: INCIDENTS, total_count: INCIDENTS.length, limit: 50, offset: 0 });
    if (/\/api\/incidents\/.+\/trace$/.test(p)) return fulfill(route, TRACE);
    if (/\/api\/events\/.+$/.test(p)) return fulfill(route, { event_id: "ATK-0031", fields: { event_id: "ATK-0031", status: "success" }, context: { department: "Finance" }, context_note: "Context — excluded from detection." });
    if (p.endsWith("/api/bias-proxy-list")) return fulfill(route, { department: "d", seniority: "s", job_title: "j", location: "l", nationality: "n" });
    if (p.endsWith("/api/system-config")) return fulfill(route, { llmEndpoint: "x", refreshInterval: 30, enableNotifications: true });
    return fulfill(route, {}, 200);
  });
}

// Runs in the browser: returns computed contrast for every translucent-surface
// text element on the page.
function scanContrast() {
  const cv = document.createElement("canvas");
  cv.width = cv.height = 1;
  const ctx = cv.getContext("2d", { willReadFrequently: true });
  const toRGBA = (css) => {
    ctx.clearRect(0, 0, 1, 1);
    ctx.fillStyle = "#000";
    ctx.fillStyle = css || "rgba(0,0,0,0)";
    ctx.fillRect(0, 0, 1, 1);
    const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
    return { r, g, b, a: a / 255 };
  };
  const over = (f, b) => ({
    r: f.r * f.a + b.r * (1 - f.a),
    g: f.g * f.a + b.g * (1 - f.a),
    b: f.b * f.a + b.b * (1 - f.a),
    a: 1,
  });
  const lin = (c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  const lum = (c) => 0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b);
  const ratio = (a, b) => {
    const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05);
  };
  const effectiveBg = (el) => {
    const layers = [];
    for (let n = el; n; n = n.parentElement) layers.push(toRGBA(getComputedStyle(n).backgroundColor));
    let bg = { r: 255, g: 255, b: 255, a: 1 };
    for (const layer of layers.reverse()) bg = over(layer, bg);
    return bg;
  };

  const SKIP = new Set(["SCRIPT", "STYLE", "TITLE", "NOSCRIPT", "HEAD", "META", "LINK", "TEMPLATE"]);
  const rows = [];
  for (const el of document.querySelectorAll("*")) {
    if (SKIP.has(el.tagName)) continue;
    const direct = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    if (!direct) continue;
    const cs = getComputedStyle(el);
    // Only elements actually painted and readable on screen — skip head/hidden
    // nodes, fully-transparent elements, and sr-only text (clipped to ~1px).
    if (cs.display === "none" || cs.visibility === "hidden" || cs.opacity === "0" || !el.getClientRects().length) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 1 || rect.height <= 1) continue;
    const ownBg = toRGBA(cs.backgroundColor);
    if (ownBg.a >= 0.999) continue; // opaque own bg → axe already computed it
    const bg = effectiveBg(el);
    const fg = over(toRGBA(cs.color), bg);
    const px = parseFloat(cs.fontSize);
    const bold = Number(cs.fontWeight) >= 700;
    const large = px >= 24 || (px >= 18.66 && bold);
    const threshold = large ? 3 : 4.5;
    const r = ratio(fg, bg);
    rows.push({
      label: `${el.tagName.toLowerCase()}.${(el.className || "").toString().split(" ")[0]}`,
      text: el.textContent.trim().slice(0, 24),
      fontPx: Math.round(px),
      ratio: Math.round(r * 100) / 100,
      threshold,
      pass: r >= threshold,
    });
  }
  return rows;
}

const SCREENS = [
  { name: "threat-map", path: "/threat-map" },
  { name: "reasoning-detail", path: `/reasoning/${INCIDENTS[0].incident_id}` },
  { name: "admin", path: "/admin" },
];

/** Both polarities. The light palette is a different set of colours entirely,
 * not an inversion, so its ratios have to be measured rather than inferred. */
const THEMES = ["dark", "light"];
const THEME_KEY = "aciro-theme";

const browser = await chromium.launch();
mkdirSync(OUT, { recursive: true });

const all = [];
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
    const rows = await page.evaluate(scanContrast);
    for (const r of rows) all.push({ theme, screen: s.name, ...r });
  }
  await context.close();
}
await browser.close();

// De-duplicate identical (label,text,ratio) rows across repeated components.
const seen = new Set();
const uniq = all.filter((r) => {
  const k = `${r.theme}|${r.label}|${r.text}|${r.ratio}`;
  if (seen.has(k)) return false;
  seen.add(k);
  return true;
});
uniq.sort((a, b) => a.ratio - b.ratio);

const stamp = process.env.REPORT_TIMESTAMP ?? new Date().toISOString();
const fails = uniq.filter((r) => !r.pass);
const min = uniq.length ? uniq[0].ratio : "n/a";
const md = `# Computed Contrast — translucent color-mix() surfaces (Item 3.6 supplement)

**Generated:** ${stamp} · **Regenerate:** \`npm run dev\` then \`node scripts/contrast-report.mjs\`

axe-core reports these surfaces as *incomplete: color-contrast* because it will
not auto-compute contrast through \`color-mix()\`/translucent backgrounds. This
script resolves each such surface to real sRGB pixels (browser colour engine),
composites the stack down to the opaque page background, and computes the WCAG
ratio — turning the triage's hand-measured values into reproducible numbers.

## Result: ${fails.length} failures; lowest ratio ${min}:1 (threshold 4.5:1 normal / 3:1 large)

| Theme | Surface | Sample text | Font px | Ratio | Threshold | Result |
| --- |---|---|---|---|---|---|
${uniq.map((r) => `| ${r.theme} | \`${r.label}\` | ${r.text} | ${r.fontPx} | **${r.ratio}:1** | ${r.threshold}:1 | ${r.pass ? "Pass" : "**FAIL**"} |`).join("\n")}

${fails.length === 0
  ? "Every translucent surface meets its WCAG AA contrast threshold — consistent with the 2026-07-08 triage (all ≥ 4.5:1, minimum 4.99:1)."
  : "Failures above need attention."}
`;
writeFileSync(join(OUT, "contrast.md"), md);
writeFileSync(join(OUT, "contrast.json"), JSON.stringify(uniq, null, 2));
console.log(`Computed ${uniq.length} translucent surfaces across ${THEMES.length} themes; ${fails.length} fail; min ratio ${min}:1`);
