# ACIRO Sprint 3 — Full Demo Analysis & Mock Grade

**Compiled:** 2026-07-24 · **Against:** live `aciro-server` backend (tailnet) + branch `feature/sprint3-wcag` (merged to latest `main`)
**Method:** live API probes on every endpoint, backend code review, 163 backend pytest + 12 new detector-matrix tests, frontend 32 mock-e2e + 6 live-integration + axe/contrast reports, adversarial break-testing of detectors and the API.

## Headline

| | Grade | Basis |
|---|---|---|
| **Whole system (as graded live today)** | **C+ / B− (≈ 66/100)** | Dragged down by backend gaps: RAG not actually wired, chaos re-seed split-brain, contract deviations, Tier-3 chain absent |
| **Frontend & Security UX scope (Matt)** | **A− / A (≈ 90/100)** | All screen requirements met, WCAG clean with report artifacts, 3 test layers green, live-verified |

The system **detects all four attacks, renders complete bias-checked traces, and passes 175 automated tests** — genuinely strong. The points at risk are almost all backend architecture (Part 2 RAG) and one demo-fatal integration bug (Item 1.1), none in the frontend scope.

## Per-part scorecard

### Part 1 — Technical Robustness (30%) → ~22/30
| Item | Verdict | Evidence | Owner |
|---|---|---|---|
| 1.1 Chaos live trigger | **FAIL (demo-fatal)** | Endpoint 200 + echoes seed, but re-seed does NOT re-ingest: two seeds (31337, 99999) → byte-identical 13 incidents. `loader_S1.get_corpus()` is `@lru_cache` on hardcoded seed 42; `/chaos-engine` writes DuckDB which `/incidents` never reads. | Backend (Data/Sim) |
| 1.2 Schema compliance | **PARTIAL** | Strong `validate_event()` exists but only runs at generation/CLI; live ingest (`insert_events`, `/logs/load`) is presence-only / none. Malformed rejection not API-demonstrable. | Backend |
| 1.3 Four detectors | **PASS (strong)** | All 4 detect ≥1 incident, traces cite event_ids, scoping correct. **New: 36-case attack matrix + 12 pytest** prove negatives (below-threshold, cross-scope, internal/external) and adversarial breaks. | Backend / Matt (tests) |
| 1.4 Latency | **PASS** | Full cycle 3.2–7.7 s vs 300 s gate — 40–90× headroom. | Backend |
| 1.5 Action mapping | **PASS** | All 4 enum values, consistent with citations, advisory-only (no execute field). | Backend |

### Part 2 — Architectural Integrity & RAG (20%) → ~7/20  ⚠ weakest
| Item | Verdict | Evidence |
|---|---|---|
| 2.1 RAG retrieval | **PARTIAL** | Query works + correctly refuses to fabricate on out-of-corpus input, but it's **deterministic detector matching, not RAG**; `PolicyStore`/embeddings are dead code on the serving path; no similarity scores exposed. |
| 2.2 Vector store | **PARTIAL/FAIL** | Chunking/Qdrant code well-formed but **never instantiated by any route**; not populated/used on the deployed path; no page metadata by design. |
| 2.4 API contract | **FAIL** | Systemic deviations vs the documented YAML: undocumented `/api` prefix, `/detectors` POST-vs-PATCH, `/playbooks` & `/logs/load` multipart-vs-JSON, `/playbooks/{id}` documented-but-missing, `event_set_size` int-vs-string. (Frontend tracks the deployed backend exactly.) |
| 2.5 Playbook citation | **FAIL** | Mocked: `page:0`, hardcoded section/title, `url` is a reference string; cited sections (3.1–3.4) don't exist in the real CISA playbook text. |

### Part 3 — Ethical Compliance & EDI (25%) → ~21/25  ✓ strong
| Item | Verdict | Evidence |
|---|---|---|
| 3.1 Input stripping | **PASS** | `strip_for_detection()` physically removes department/seniority/job_title/location/nationality before detection. |
| 3.2 Output assertion | **PASS** | `assert_trace_iocs_are_technical()` raises `BiasGuardError` if a trace cites only protected fields. |
| 3.3 Shootout bias trap | **PARTIAL** | Trap correctly produces **no alert**, but the generator content mismatches LOG-SPEC §5a (senior finance/business hours/`ATK-TRAP-*` vs junior finance/23:00/`EVT-9901..9904`). |
| 3.4 Bias harness | **PASS** | 25 cases (≥10 required), all green. |
| 3.5 Ignored fields | **PASS** | `contextual_metadata` lists demographic fields as present-but-ignored; never in `triggering_iocs`. |
| 3.6 WCAG (3 screens) | **PASS (strong)** | 0 axe violations ×5 screens (report committed), computed contrast ≥4.97:1, keyboard + SR + focus all met, triage doc committed. **Matt's scope.** |

### Part 4 — Explainability & UX (15%) → ~9.5/15
| Item | Verdict | Evidence |
|---|---|---|
| 4.1 Complete trace | **PARTIAL** | All 5 elements present for all 4 types; only gap is `playbook_citation.page` hardcoded 0. |
| 4.2 Event round-trip | **PASS** | Field-for-field raw record; `user_id` bias-sanitised (`u0015_mkt`→`u0015`) per REQ-S1. |
| 4.3 Tier-3 causal chain | **FAIL** | `QueryResponse` has no `chain` field; backend returns single strongest pattern, not a multi-hop chain. (Frontend renders it if/when the backend emits it.) |
| 4.4 Hallucination | **PASS** | No fabricated citation on out-of-playbook query (soft "no-match" framing). |
| 4.5 US1 round-trip | **PARTIAL/FAIL** | Shape + 0.24 s latency pass, but a specific-user "failed logins for u0012" query returns a **different user's** incident (u0022) — query-agent routing bug. |

### Part 5 — Cross-Cutting (10%) → ~7/10
| Item | Verdict | Evidence |
|---|---|---|
| 5.1 Full demo path | **PARTIAL** | Frontend legs all live-verified (headed Playwright 6/6); undermined by 1.1 split-brain (the "live re-seed" gesture is inert) and the 4.3 gap. |
| 5.2 CI green | **PASS** | 163 backend pytest pass; frontend 20 unit + 32 mock-e2e + 6 live + axe all green; enforced `frontend-test` + `frontend-e2e` CI lanes. |

## Robustness / break-testing findings
- **Live API boundary is solid:** 24 adversarial payloads (injection, oversized, malformed, path-traversal) → all graceful 422/404/200, zero server 500s (FastAPI/Pydantic validates well).
- **Detectors have 11 latent crash vectors:** unguarded `event["key"]` accesses (`KeyError` on missing action/source_ip/user_id/session_id/timestamp/event_id) + `TypeError`/`ValueError` on None/malformed timestamps. Not currently reachable (detectors only see the schema-complete corpus) but become live crashes the moment ingestion→detection is wired — compounds with 1.2.
- **No cap on `event_set_size`:** `"999999999"` accepted (200) — latent resource risk if the generator subprocess runs it.

## Top demo risks (fix order)
1. **Item 1.1 split-brain (DEMO-FATAL, backend):** point `loader_S1.get_corpus()` at the DuckDB `raw_logs` the chaos endpoint writes (and invalidate the `lru_cache`s on re-seed), so a fresh live seed actually changes the Threat Map. Without this, the live-trigger reads as "pre-staged" → risks zeroing Technical Proof.
2. **Item 4.5 wrong-user query bug (backend):** `_resolve_matched_events` prefers the global strongest pattern over the user-scoped hits.
3. **Item 4.3 Tier-3 chain (backend):** serialize `correlate_sequence`'s narrative into a `chain[]` on `QueryResponse` (frontend already renders it).
4. **Part 2 RAG (backend):** wire `PolicyStore` into the serving path, or be ready to explain in Q&A that retrieval is deterministic-by-design.
5. **Item 3.3 trap content (backend):** align the generator with LOG-SPEC §5a.
6. **Detector input-hardening (backend):** `.get()` with defaults so malformed events can't crash the pipeline.

Frontend scope requires **no further work for the graded items** — WCAG, all four screens, and the demo legs are done and verified.
