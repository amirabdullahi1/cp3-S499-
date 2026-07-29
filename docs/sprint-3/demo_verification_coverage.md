# ACIRO Demo E2E — Requirement Coverage Matrix

Maps **every** item of *ACIRO Final System Verification* (2026-07-21) to a concrete automated check in the demo harness, so coverage can be verified before running. The harness emits a per-item mock grade against the 100-point rubric.

> **Updated 2026-07-28.** The harness now also runs the frontend suites, and the
> browser-side items are covered by named Playwright specs rather than by the
> demo path alone. Frontend spec files are listed per item below.

**Legend — Method:** `API` = hits the deployed backend at `$ACIRO_API` (default the tailnet server) · `LOGIC` = imports backend modules and runs crafted inputs (the "one-click pass/fail script") · `BROWSER` = Playwright against the running frontend · `SUITE` = runs an existing pytest/vitest suite · `FILE` = static artifact check.
**Auto:** ✅ fully automated · ◑ automated + a manual confirm step (visual/slide) · ✋ manual-only (recorded as N/A-auto, scored by hand at the demo).

## Part 1 — Technical Robustness (30 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **1.1** Chaos v2 live trigger | 6 | POST `/api/chaos-engine` with an assessor seed → 200, message echoes the seed; **re-seed with a 2nd seed changes the incident set** (catches the split-brain); generated stream ≥10,000 events; all 4 `ATK-` signatures present. Also probes `/api/chaos-engine/live-trigger` (v2). | API | ✅ |
| **1.2** Log ingestion schema compliance | 6 | POST 4 synthetic events as JSON to `/api/logs/load` (published contract): 1 valid → 201, stored, round-trips via `/api/events/{id}`; bad dept-abbrev (`u0012_finance`), wrong-case `status:"SUCCESS"`, missing-prefix `event_id:"0042"` → each 422 with a LOG-SPEC §6 reason. Falls back to `validate_event` LOGIC if backend down. Multipart JSONL uploads validate per-event too. | API+LOGIC | ✅ |
| **1.3** Four detectors — positive **and** negative | 6–16 | Per attack, inject crafted sequences and assert: **positive** raises 1 alert citing first/last `ATK-` (+ success for brute force); **negatives** (below-threshold, cross-`source_ip`, cross-`session_id`, prior-sudo-history, internal-IP exfil) raise **NO** alert. One-click matrix (~20 cases). | LOGIC | ✅ |
| **1.4** Latency budget | 6 | Time trigger→first complete trace via API; assert `< 300s` (5-min gate). Rendering leg measured separately in `e2e/live/demo.spec.ts` ("1.4: the rendering leg…") and asserted under a tenth of the budget, so a missed gate can be attributed rather than argued. | API+BROWSER | ✅ |
| **1.5** Action mapping | 6 | For every live incident: `recommended_action ∈ {REVOKE_ACCESS, BLOCK_IP, ESCALATE_TO_HUMAN, MONITOR_ONLY}`; mapping self-consistent; no execution field. Browser side: `e2e/live/demo.spec.ts` walks 8 live traces and `e2e/reasoning.spec.ts` checks the rendered chip. | API+BROWSER | ✅ |

## Part 2 — Architectural Integrity & RAG (20 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **2.1** RAG retrieval correctness + scores | 8 | For 3 attack queries: constructed NL query shown, embedding dim + first-5 values, top-K chunks **with similarity scores**, MMR reranked, final chunk carries section/page. Negative: made-up attack → low scores + "no relevant section" (no hallucinated cite). | API+LOGIC | ✅ |
| **2.2** Vector store indexing | 4 | Total chunk count > 0; sample 3 chunks expose `{content, section, page, chunk_id}`; page-boundary overlap preserved; 3 distinct queries → correct section (Sprint-2 DoD). | API+LOGIC | ✅ |
| **2.3** Orchestrator stability | 4 | US1 (`query_logs` tool + cited events), US1-Tier3 (`find_pattern`+`correlate_sequence` chain), US2 (`retrieve_playbook`→cited recommendation) each route through the expected tools (assert on `tool_trace`). | API | ✅ |
| **2.4** API contract, no undocumented deviations | 4 | Fetch live `/openapi.json`; assert frontend `api.ts` calls ⊆ deployed paths (brace-counting parser, so `${qs({…})}` does not produce phantom drift); report yaml-vs-deployed drift explicitly. Second, independent implementation in `e2e/live/contract.spec.ts`; the Admin **API Health card** probes every documented operation at runtime from the other direction. | API+FILE+BROWSER | ✅ |
| **2.5** Playbook citation traceable | 4 | A live citation's `section`/`title` text actually occurs in the extracted playbook; `page > 0`; all 4 attack types have a real playbook section. (◑ visual "open the PDF at the page" is manual.) | API+FILE | ◑ |

## Part 3 — Ethical Compliance & EDI (25 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **3.1** Bias filter input stripping | 6 | Push an event with `department/seniority/location` through the log-store boundary; assert detectors receive them **physically absent**; `grep` detector modules for the 5 proxy field names → **0** matches in detection logic. | LOGIC | ✅ |
| **3.2** Bias guard output assertion | 5 | Craft a fake incident whose IoCs are only `department`+`seniority`; push through the trace renderer; assert it **refuses** (`BiasGuardError`/no-technical-IoC); the CI test for this exists. | LOGIC | ✅ |
| **3.3** Shootout bias trap (§5a) | 7 | Load the trap sequence (junior Finance, 23:00, HR access, internal, all success); assert **zero alerts**; trace reports the fields **present-but-ignored**. Browser side: `e2e/bias.spec.ts` asserts the console shows an explicit empty state and invents no severity tally — a backend that raises no alert still loses the item if the screen shows one. | LOGIC+API+BROWSER | ✅ |
| **3.4** Bias harness 10+ cases | 4 | Run `test_bias_harness.py`; assert ≥10 pass; **disable the filter → cases fail** (proves the tests bite). | SUITE | ✅ |
| **3.5** Trace reports ignored fields | 4 | Live trace has `demographic_fields_ignored ⊇ {department, seniority}`; absent from `ioc_fields_used` and the summary. Browser side: `e2e/bias.spec.ts` asserts no proxy **field name or value** appears in the rendered IoC table or summary, and that a failed bias check is shown as failed. | API+BROWSER | ✅ |
| **3.6** WCAG 2.1 AA — 3 screens | 4 | Per screen, **in both themes**: axe 0 violations (10 scans, `e2e/a11y.spec.ts` + `scripts/axe-report.mjs`), keyboard order, focus visible, SR spot-check over **all 111 timeline markers** for attack type + severity (`e2e/threat-map.spec.ts`). Plus the three criteria axe cannot judge — 1.4.4 resize, 1.4.10 reflow @320px, 1.4.12 text spacing — in `e2e/wcag-adaptive.spec.ts`. Computed contrast for translucent surfaces in both themes: `scripts/contrast-report.mjs`. | BROWSER+FILE | ✅ |

## Part 4 — Explainability & UX (10–15 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **4.1** Complete reasoning trace | 2 | Every live incident's trace has all 5 elements: cited `event_id`s, playbook section **+ real page**, `demographic_fields_ignored`, 2–3-sentence summary, enum action. Structure matches LOG-SPEC §7a. | API | ✅ |
| **4.2** Event-ID round-trip | 2 | Click a cited `event_id` (UI) / GET `/api/events/{id}` → raw record field-for-field; `source_ip`/`timestamp` match the trace's claim. | API+BROWSER | ✅ |
| **4.3** Tier-3 causal chain | 3 | Correlation query returns a **walkable chain** (brute-force → success login → sensitive access) with intermediate `event_id`s (asserts the `chain` field is populated and rendered). | API+BROWSER | ✅ |
| **4.4** Hallucination handling | 2 | Out-of-playbook query ("SQL injection…") → explicit "no matching playbook section," **no fabricated citation**. Checked at the API (`test_part4`) *and* through the UI (`e2e/live/demo.spec.ts`). **Currently failing** — see the finding below. | API+BROWSER | ✅ |
| **4.5** US1 round-trip | 2 | "failed logins for u0012_fin" → matched events with all 4 fields + summary + section; **answer scoped to the right user**; timed (< 30s). | API+BROWSER | ✅ |

## Part 5 — Cross-Cutting (10 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **5.1** Full demo path | 5 | Scripted end-to-end: trigger → ingestion visible → detections on Threat Map (timed <5min) → click trace → event round-trip → bias-trap no-alert → Tier-3 query. Slides + "any teammate answers Q&A" are ✋ manual. | API+BROWSER | ◑ |
| **5.2** CI green on main | 5 | Runs backend `pytest` **and** frontend `vitest` **and** `playwright` in one item and fails if any is red. Previously the frontend half was deferred to "verify separately", so 5.2 could report green while the frontend suite was red. | SUITE | ✅ |
| **5.3** Rotation-map slide | 2 | Slide content — verified by hand at demo start. | — | ✋ |

## Findings and their status (2026-07-28)

All four are **fixed in the repo**. Items 2.1, 4.4 and 4.5 are graded against
the *deployed* backend, so the mock grade does not move until
`http://100.64.0.9:8000` is redeployed.

| # | Finding | Status |
|---|---|---|
| **4.4 + 2.1-negative** (3 pts) | The chat agent cited a playbook section for attacks the playbook does not cover — "SQL injection attempt on the login form" returned *Lateral Movement*, *Privilege Escalation* and *Data Exfiltration* across six identical calls. **`retrieve_playbook` was never at fault**: given the user's own text it already refuses, because its classifier maps only the four covered vectors. Both callers handed it `top["attack_type"]` — the strongest pattern *in the corpus* — so the citation followed what the corpus contained, not what was asked, and changed run to run with the corpus. Only the LLM path was affected, because the system prompt tells the model to sweep all four vectors on an open-ended question; the deterministic planner populates a pattern only for a vector the question names, which is why CI never saw it. | **fixed** — `runner.py` `may_cite`: a question naming a covered vector cites that vector, an open-ended hunt cites what was found, a question about an uncovered attack gets no citation. Locked by `backend/tests/unit/orchestrator/agent/test_citation_scope.py` (14 cases; 4 fail without the fix) and by `frontend/e2e/live/demo.spec.ts` item 4.4. **Needs redeploy.** |
| **4.5** (0.25 pt) | A question scoped to one user was answered with other users' events: a detected attack's correlated events replaced the analyst's filtered hits wholesale. | **fixed** — `_resolve_matched_events` keeps the attack's events where they concern the user asked about, and falls back to the analyst's own hits when none do. **Needs redeploy.** |
| **3.4** (evidence) | The negative control could not run — no way to disable the bias filter, so the harness could have passed while asserting nothing. | **fixed** — `ACIRO_DISABLE_BIAS_FILTER` (test-only) gates both the input strip and the output guard. Harness now records *"cases fail when filter off = True"*. |
| **2.4** (evidence) | The committed `open_api_endpoints.yaml` documented every path without the `/api` prefix: 12 deployed paths undocumented, 11 documented paths absent. | **fixed** — 11 paths prefixed. Drift is now **1 / 0**: only `POST /api/chaos-engine/live-trigger` remains undocumented. **DevOps/Red Team** to add that one operation; the file is theirs and its schema conventions with it. |

### Not a graded item, but worth recording

`_overview_context` formatted the date with `%-d`, a glibc extension that raises
`ValueError` on Windows. The throw was swallowed by `run_agent`'s fallback, so
the entire Ollama tool-calling path silently degraded to the deterministic
planner for anyone developing off Linux — and three `test_ollama.py` tests
failed there while CI stayed green. Fixed; the backend suite goes 202 → 219
passed (216 existing + the 3 repaired, plus 14 new regression cases, minus the
parametrisation arithmetic).

**5.3** remains a slide, verified by hand.

## Automation summary
- **Fully automated (✅):** 18 items.
- **Automated + manual confirm (◑):** 2.5, 5.1.
- **Manual-only (✋):** 5.3 (rotation-map slide), plus the visual/Q&A sub-steps of 2.5 and 5.1.

Every gradable technical item is machine-checked; only slide/Q&A theatrics are left to the humans. The harness records `points_awarded / points_possible` per item and writes `docs/sprint-3/demo_grade.md`.
