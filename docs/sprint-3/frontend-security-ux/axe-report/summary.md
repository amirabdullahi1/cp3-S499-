# axe-core Accessibility Report — Item 3.6

**Tool:** axe-core 4.12.1 via @axe-core/playwright (Chromium)
**Rule set:** wcag2a, wcag2aa, wcag21a, wcag21aa, wcag22aa (WCAG 2.0/2.1/2.2 Level A + AA)
**Generated:** 2026-07-23T19:30:00Z
**Regenerate:** `npm run dev` then `node scripts/axe-report.mjs` (per-screen JSON is written beside this file)

## Result: 0 violations across 5 screens

| Screen | Route | Violations | Rules passed | Incomplete (needs manual review) |
|---|---|---|---|---|
| threat-map | `/threat-map` | **0** | 26 | color-contrast |
| reasoning | `/reasoning` | **0** | 21 | color-contrast |
| reasoning-detail | `/reasoning/INC-brute_force_authentication-0000` | **0** | 26 | color-contrast |
| chat-query | `/chat-query` | **0** | 23 | color-contrast |
| admin | `/admin` | **0** | 25 | color-contrast |

All screens pass the automated WCAG A/AA rule set with zero violations.

**"Incomplete: color-contrast"** means axe declined to auto-compute contrast over the `color-mix()`/translucent surfaces used by the badges and toasts. Those surfaces are computed directly — resolving each to real sRGB pixels and compositing the stack — in [contrast.md](contrast.md) (`npm run axe:contrast`): 0 failures, lowest ratio 4.97:1, consistent with the 2026-07-08 triage ([wcag_triage_2026-07-08.pdf](wcag_triage_2026-07-08.pdf)).

Per-screen raw results: `threat-map.json`, `reasoning.json`, `reasoning-detail.json`, `chat-query.json`, `admin.json`.
