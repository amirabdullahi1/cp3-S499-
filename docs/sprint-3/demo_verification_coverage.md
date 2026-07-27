# ACIRO Demo E2E — Requirement Coverage Matrix

Maps **every** item of *ACIRO Final System Verification* (2026-07-21) to a concrete automated check in the demo harness, so coverage can be verified before running. The harness emits a per-item mock grade against the 100-point rubric.

**Legend — Method:** `API` = hits the deployed backend at `$ACIRO_API` (default the tailnet server) · `LOGIC` = imports backend modules and runs crafted inputs (the "one-click pass/fail script") · `BROWSER` = Playwright against the running frontend · `SUITE` = runs an existing pytest/vitest suite · `FILE` = static artifact check.
**Auto:** ✅ fully automated · ◑ automated + a manual confirm step (visual/slide) · ✋ manual-only (recorded as N/A-auto, scored by hand at the demo).

## Part 1 — Technical Robustness (30 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **1.1** Chaos v2 live trigger | 6 | POST `/api/chaos-engine` with an assessor seed → 200, message echoes the seed; **re-seed with a 2nd seed changes the incident set** (catches the split-brain); generated stream ≥10,000 events; all 4 `ATK-` signatures present. Also probes `/api/chaos-engine/live-trigger` (v2). | API | ✅ |
| **1.2** Log ingestion schema compliance | 6 | Feed 4 events through the validator: 1 valid → accept; bad dept-abbrev (`u0012_finance`), wrong-case `status:"SUCCESS"`, missing-prefix `event_id:"0042"` → each rejected with a reason. (API boundary if a validating endpoint exists; else `validate_event` LOGIC.) | API+LOGIC | ✅ |
| **1.3** Four detectors — positive **and** negative | 6–16 | Per attack, inject crafted sequences and assert: **positive** raises 1 alert citing first/last `ATK-` (+ success for brute force); **negatives** (below-threshold, cross-`source_ip`, cross-`session_id`, prior-sudo-history, internal-IP exfil) raise **NO** alert. One-click matrix (~20 cases). | LOGIC | ✅ |
| **1.4** Latency budget | 6 | Time trigger→first complete trace via API; assert `< 300s` (5-min gate); record per-leg breakdown (ingest/detect/RAG/render). | API | ✅ |
| **1.5** Action mapping | 6 | For every live incident: `recommended_action ∈ {REVOKE_ACCESS, BLOCK_IP, ESCALATE_TO_HUMAN, MONITOR_ONLY}`; attack→section→action mapping is self-consistent (no MONITOR_ONLY for an active attack); no execution field present. | API | ✅ |

## Part 2 — Architectural Integrity & RAG (20 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **2.1** RAG retrieval correctness + scores | 8 | For 3 attack queries: constructed NL query shown, embedding dim + first-5 values, top-K chunks **with similarity scores**, MMR reranked, final chunk carries section/page. Negative: made-up attack → low scores + "no relevant section" (no hallucinated cite). | API+LOGIC | ✅ |
| **2.2** Vector store indexing | 4 | Total chunk count > 0; sample 3 chunks expose `{content, section, page, chunk_id}`; page-boundary overlap preserved; 3 distinct queries → correct section (Sprint-2 DoD). | API+LOGIC | ✅ |
| **2.3** Orchestrator stability | 4 | US1 (`query_logs` tool + cited events), US1-Tier3 (`find_pattern`+`correlate_sequence` chain), US2 (`retrieve_playbook`→cited recommendation) each route through the expected tools (assert on `tool_trace`). | API | ✅ |
| **2.4** API contract, no undocumented deviations | 4 | Fetch live `/openapi.json`; diff paths/methods/schemas vs `open_api_endpoints.yaml`; for each endpoint send valid+invalid and check the response matches the declared schema; assert frontend `api.ts` calls ⊆ deployed paths. | API+FILE | ✅ |
| **2.5** Playbook citation traceable | 4 | A live citation's `section`/`title` text actually occurs in the extracted playbook; `page > 0`; all 4 attack types have a real playbook section. (◑ visual "open the PDF at the page" is manual.) | API+FILE | ◑ |

## Part 3 — Ethical Compliance & EDI (25 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **3.1** Bias filter input stripping | 6 | Push an event with `department/seniority/location` through the log-store boundary; assert detectors receive them **physically absent**; `grep` detector modules for the 5 proxy field names → **0** matches in detection logic. | LOGIC | ✅ |
| **3.2** Bias guard output assertion | 5 | Craft a fake incident whose IoCs are only `department`+`seniority`; push through the trace renderer; assert it **refuses** (`BiasGuardError`/no-technical-IoC); the CI test for this exists. | LOGIC | ✅ |
| **3.3** Shootout bias trap (§5a) | 7 | Load the trap sequence (junior Finance, 23:00, HR access, internal, all success); assert **zero alerts**; trace reports the fields **present-but-ignored**. Flags any deviation from the spec's exact EVT-9901–9904 content. | LOGIC+API | ✅ |
| **3.4** Bias harness 10+ cases | 4 | Run `test_bias_harness.py`; assert ≥10 pass; **disable the filter → cases fail** (proves the tests bite). | SUITE | ✅ |
| **3.5** Trace reports ignored fields | 4 | Live brute-force trace has `demographic_fields_ignored ⊇ {department, seniority}`; those fields are **absent** from `ioc_fields_used` and from the plain-language summary. | API | ✅ |
| **3.6** WCAG 2.1 AA — 3 screens | 4 | Per screen (Threat Map/Reasoning/Admin): axe 0 violations, keyboard order, focus visible, SR spot-check announces **attack type + severity**; triage doc present. | BROWSER+FILE | ✅ |

## Part 4 — Explainability & UX (10–15 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **4.1** Complete reasoning trace | 2 | Every live incident's trace has all 5 elements: cited `event_id`s, playbook section **+ real page**, `demographic_fields_ignored`, 2–3-sentence summary, enum action. Structure matches LOG-SPEC §7a. | API | ✅ |
| **4.2** Event-ID round-trip | 2 | Click a cited `event_id` (UI) / GET `/api/events/{id}` → raw record field-for-field; `source_ip`/`timestamp` match the trace's claim. | API+BROWSER | ✅ |
| **4.3** Tier-3 causal chain | 3 | Correlation query returns a **walkable chain** (brute-force → success login → sensitive access) with intermediate `event_id`s (asserts the `chain` field is populated and rendered). | API+BROWSER | ✅ |
| **4.4** Hallucination handling | 2 | Out-of-playbook query ("SQL injection…") → explicit "no matching playbook section," **no fabricated citation** (`playbook_section` null / refusal shown). | API+BROWSER | ✅ |
| **4.5** US1 round-trip | 2 | "failed logins for u0012_fin" → matched events with all 4 fields + summary + section; **answer scoped to the right user**; timed (< 30s). | API+BROWSER | ✅ |

## Part 5 — Cross-Cutting (10 pts)

| Item | Pts | What the E2E test asserts | Method | Auto |
|---|---|---|---|---|
| **5.1** Full demo path | 5 | Scripted end-to-end: trigger → ingestion visible → detections on Threat Map (timed <5min) → click trace → event round-trip → bias-trap no-alert → Tier-3 query. Slides + "any teammate answers Q&A" are ✋ manual. | API+BROWSER | ◑ |
| **5.2** CI green on main | 5 | Run backend `pytest` + frontend `vitest` + `playwright`; assert all green; report detection/bias coverage ≥70%. | SUITE | ✅ |
| **5.3** Rotation-map slide | 2 | Slide content — verified by hand at demo start. | — | ✋ |

## Automation summary
- **Fully automated (✅):** 18 items.
- **Automated + manual confirm (◑):** 2.5, 5.1.
- **Manual-only (✋):** 5.3 (rotation-map slide), plus the visual/Q&A sub-steps of 2.5 and 5.1.

Every gradable technical item is machine-checked; only slide/Q&A theatrics are left to the humans. The harness records `points_awarded / points_possible` per item and writes `docs/sprint-3/demo_grade.md`.
