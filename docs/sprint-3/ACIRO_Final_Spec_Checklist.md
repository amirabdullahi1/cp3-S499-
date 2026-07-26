# Final System Checklist

- [ ] Chaos engine v2 live trigger
- [ ] Full (four) detection coverage
- [ ] Bias trap/shootout
- [ ] Reasoning trace + Event ID round-trip
- [ ] Latency (performance profiling)
- [ ] Recommended action mapping
- [ ] Tier 3 causal correlation/causal chain
- [ ] US1 query round-trip time
- [ ] Final bias audit: 10+ cases passing
- [ ] Final bias audit: adversarial test cases
- [ ] Orchestrator stability
- [ ] Reasoning trace ignored fields
- [ ] WCAG checklist: three screen audit
- [ ] WCAG checklist: triaged failure list
- [ ] API rejects malformed logs
- [ ] RAG retrieval correctness with similarity scores
- [ ] Vector store indexing
- [ ] API contract compliance
- [ ] Playbook citation verification
- [ ] Bias filter input stripping
- [ ] Bias guard output assertion
- [ ] Hallucination handling
- [ ] CI pipeline green
- [ ] Scaled generator
- [ ] Demo procedure documentation
- [ ] Rotation map
- [ ] Peer assessment
- [ ] API specs
- [ ] Scoping key
- [ ] UX round trip

|   | Task | Item Ref | Description | Demand | Alternative available? |
| - | ---- | -------- | ----------- | ------ | ---------------------- |
|| <u>***Category A: Live Demo***</u> |
|   | Chaos engine v2 live trigger | 1.1 | Prove Chaos Engine v2 generates a fresh stream live with an unseen random seed | Triggered on the spot with fresh seed. Confirm 10k+ events and all four attack types present | No |
|   | Four detector positive tests | 1.3 | For each of the four attacks, demonstrate detection with cited event_ids | Build a simple script to run all their pass/fail tests with just one click | No |
|   | Shootout bias trap | 3.3 | Demonstrate the exact trap sequence produces NO alert | Log: EVT-9901–9904, junior Finance user, HR file access at 23:00, all internal IP, all status=success | No |
|   | Reasoning trace | 4.1, 4.2 | For every incident on the Threat Map, drill into the Reasoning Dashboard and verify all five required elements of a trace | Event IDs, playbook section with page #, ignored fields, plain-language summary, recommended action | No |
|   | Latency budget | 1.4 | From live Chaos Engine trigger to first reasoning trace displayed on the Reasoning Dashboard: how long? | Timed run under demo conditions. Must complete under 5 minutes per spec. Show wall-clock start and finish. Break down the latency: ingestion, detection, RAG retrieval, LLM generation, rendering. | No |
|   | Recommendation action mapping | 1.5 | For each detected incident, is the recommended action one of the four permitted values, and does it match the cited playbook section | Show recommendation and mapping table: attack type → cited playbook section → recommended action. Verify consistency. | No |
|   | Tier 3 causal chain | 4.3 | For a Tier 3 correlation query, show the reasoning chain, not just the answer | Show the orchestrator's reasoning trace: brute-force detection first (with event_ids), then correlated success (with event_id), then subsequent sensitive access (with event_ids). | Yes, walk through [QnA pg.8] |
|   | US1 query round-trip | 4.5 | Time and quality of a US1 free-text query from typing to displayed answer | Should be under a reasonable UX threshold (2–5 seconds ideal, sub-30 seconds acceptable for complex Tier 3) | Yes, if over time identify bottlenecks [QnA pg.8] |
|| <u>***Category B: Q&A***</u> |
|   | Negative sub-tests | 1.3 | Test that safe events raise | Confirm no alerts raised for safe events | No |
|   | Orchestrator stability | 2.3 | Does the orchestrator reliably route each user story through the right tools? | Show the full chain of tool calls for each query tier. | Yes, explanation of tools [QnA pg.7] |
|   | Reasoning trace ignored fields | 3.5 | Does every trace list demographic fields that were present-but-ignored? | Show the trace includes a demographic_fields_ignored list containing at least department and seniority. | No |
|   | WCAG | 3.6 | Are the three required screens navigable and legible per WCAG 2.1 AA? | Keyboard-only navigation, ontrast check and report, screen reader spot | No |
|   | Full demo path | 5.1 | Can the team execute the whole Shootout demo end-to-end with no cuts? | Full dry-run rehearsal, timed | No |
|| <u>***Category C: Check behind-the-Scenes with Dev Team***</u> |
|   | Log Ingestion Schema Compliance | 1.2 | Does the API reject malformed logs per the log spec's validation rules? | Send four synthetic events at the API | No |
|   | RAG Retrieval Correctness with Similarity Scores | 2.1 | For a given attack, does the RAG pipeline retrieve the correct playbook section? | Full retrieval trace for three attack scenarios | Yes, assume correctness with justification [QnA pg.7] |
|   | Vector Store Indexing | 2.2 | Prove the playbook was chunked and indexed correctly | Show total chunk count and chunk metadata. Show one chunk near page boundary and confirm overlap. | No |
|   | API Contract Compliance | 2.4 | Does the deployed API match the published OpenAPI spec exactly? | Show the OpenAPI/Swagger doc. Run a contract test for each endpoint. Show the frontend integration test passing against the same schema. | No |
|   | Playbook Citation Verification | 2.5 | Show the playbook PDF that's actually in the vector store, and prove citations map to real sections. | Open the playbook PDF at the page/section a live recommendation just cited. Confirm the on-screen text actually says what the recommendation attributes to it. | No |
|   | Bias Filter Input Stripping | 3.1 | Prove the protected fields never reach the detection path | Show the code of the bias filter. Inject a log event with department: "Finance", seniority: "executive", location: "US" and trace event through pipeline. | Yes, assume input is stripped safely with justification [QnA pg.8] |
|   | Bias Guard Output Assertion | 3.2 | Does the system refuse to emit an alert whose IoCs are only demographic? | Manually craft a "fake incident" object whose triggering_iocs list contains only department and seniority fields and try to push it through reasoning trace renderer | Yes, assume input is stripped safely with justification [QnA pg.8] |
|   | Bias Test Harness | 3.4 | Show the bias test harness running end-to-end in CI | Show the CI job green with all 10+ cases passing. Walk through 2 cases specifically: one where the "biased" field is department, one where it's location. | Sort of, no need to show what would happen if bias filter were disabled [QnA pg.9] |
|   | Hallucination Handling | 4.4 | Prove the system says "I don't know" when it doesn't know | Submit a query about an attack vector not in the playbook. Show the system responds with "no matching playbook section found" and does not fabricate a citation. | No |
|   | CI Pipeline Green | 5.2 | All test suites passing on main branch at Sprint 3 submission | Show CI dashboard: unit, integration, bias harness, contract tests all green. Show test coverage report (aim for 70%+ on detection and bias modules). | No |