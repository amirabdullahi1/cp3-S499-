# Frontend E2E — Playwright requirement coverage

Browser-driven tests over the four screens. All specs mock the backend
(`support/mock.ts`) so they are deterministic and run without a live API —
the exact empty / no-match / refusal / error states that live data can't
reliably produce are exercised directly.

Run: `npm run test:e2e` (whole suite) · `npm run test:a11y` (axe bucket only).
CI: job `frontend-e2e` (see `.gitlab-ci.yml`).

## Coverage map (frontend-testable requirements)

| Requirement / demo item | Spec | What it asserts |
|---|---|---|
| REQ-1 listing, filters, pagination, counts | `threat-map.spec.ts` | corpus count, 50/page, filter by attack type + severity, Prev/Next ranges |
| REQ-2 incident → Reasoning | `threat-map.spec.ts`, `demo-path.spec.ts` | row link navigates to `/reasoning/{id}` |
| REQ-4 full trace (5 elements) | `reasoning.spec.ts` | IoC event ids, playbook section+page, contextual metadata, summary, confidence meter |
| REQ-5 action enum (advisory) | `reasoning.spec.ts` | recommended action is one of the four values |
| REQ-3 chat: query→summary+events+citation | `chat-query.spec.ts` | four event columns + summary + playbook (Item 4.5) |
| REQ-3 §3.3.3 alt flows | `chat-query.spec.ts` | empty-query validation (Alt 4), no-match line (Alt 1) |
| REQ-6 admin | `admin.spec.ts` | read-only bias proxy list; corpus trigger |
| REQ-7 / Item 3.6 WCAG | `a11y.spec.ts` | axe A/AA on all four screens + skip-link keyboard |
| Item 1.1 live trigger | `admin.spec.ts` | seed validation + persistent result panel |
| Item 4.2 event round-trip | `reasoning.spec.ts` | cited event id → raw record |
| Item 4.3 Tier-3 causal chain | `chat-query.spec.ts` | walkable numbered chain steps |
| Item 4.4 hallucination refusal | `chat-query.spec.ts` | explicit "no matching playbook section" |
| Item 5.1 full demo path | `demo-path.spec.ts` | trigger → threat map → trace → round-trip, stitched |
| multi-turn context | `chat-query.spec.ts` | second query carries prior turns as `history` |

**Not Playwright-testable (covered elsewhere):** backend items 1.2 schema,
1.3 detector correctness, 1.4 latency, 2.x RAG/vector/contract, 3.1–3.4 bias
filter/guard/trap/harness — these are backend `pytest` + the live API-probe
verification (see `docs/sprint-3/frontend-security-ux/`). REQ-S11 XSS escaping
is a Vitest execution test (`src/__tests__/xss.test.tsx`).
