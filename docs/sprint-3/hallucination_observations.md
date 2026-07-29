# Hallucination Observations and Mitigations (Sprint 3, SPEC item 4.4)

**Team:** AI Orchestration
**Harness:** `backend/orchestrator/hallucination_check.py`
**Corpus:** `backend/chaos_engine/logs.jsonl` (2000 events, seed 42)
**Result: 13 traces evaluated, 13 hallucination-free (100%), 0 flagged.**

## 1. What counts as a hallucination

A hallucination is any claim in a reasoning trace that cannot be verified
against the input data the trace was generated from, or any citation that does
not correspond to the real playbook. The harness cross-checks every
`ReasoningTrace` against the log corpus and flags six failure classes:

| # | Check | What it catches |
|---|-------|-----------------|
| 1 | FABRICATED_EVENT_ID | A cited event_id that does not exist in the corpus |
| 2 | MISCOUNTED_IOC | The count claimed in the plain-language summary does not match what the cited events actually show |
| 3 | WRONG_PLAYBOOK_REF | Playbook section or recommended action inconsistent with the attack type |
| 4 | UNSUPPORTED_CLAIM | A user id or IP named in the summary that is not present in the cited events |
| 5 | BIAS_LEAKAGE | A summary that uses department or seniority as justification |
| 6 | MALFORMED_FIELD | Confidence outside [0,1], empty citation lists, and similar structural defects |

## 2. Harness run over the live corpus

All incidents the reasoning engine produces over the standard corpus were
evaluated: 4 brute-force, 3 lateral-movement, 3 privilege-escalation, and 3
data-exfiltration incidents.

```
Traces evaluated  : 13
Hallucination-free: 13 (100.0%)
Flagged           : 0 (0.0%)
```

Every cited event id exists in the corpus, every summary count matches the
cited events, every recommended action matches the playbook mapping for its
attack type, and no summary references an entity outside its cited events.

## 3. Out-of-scope queries: the system says "I don't know"

The spec requires that a query about an attack vector not covered by the
playbook yields "no relevant section found" rather than a fabricated citation.

**Query path.** `POST /api/query` with the spec's example query:

```
Query: "SQL injection attempt on the login form"
-> matched_events: login events matching the query terms
-> playbook_section: null        (no citation fabricated)
```

**Retrieval path.** Playbook retrieval against the indexed ACIRO Security
Playbook (MiniLM embeddings, similarity floor 0.45):

```
"SQL injection attempt on the login form"   top score 0.403 -> no relevant section found
"phishing via SMS in mobile app"            top score 0.259 -> no relevant section found
"brute force from external IP ..."          top score 0.702 -> Section 3.3, page 5 (cited)
```

## 4. Observed hallucination risk and its mitigation

The negative-case testing above surfaced one genuine near-miss, which is the
kind of finding this section exists to document:

**Observation.** With the initial retrieval floor of 0.30, the query "SQL
injection attempt on the login form" scored 0.403 against Section 3.3
(Brute-Force Authentication Response), because both share login vocabulary.
The system would have cited a real but wrong section for an out-of-scope
attack: a retrieval-induced hallucination that per-trace checks cannot catch,
since the citation itself is well-formed.

**Mitigation.** The floor was retuned from the measured score distributions:
on-scope attack queries score 0.63 to 0.70 against their correct sections,
while the worst off-scope query scores 0.40. The default floor is now 0.45
(`ACIRO_RAG_MIN_SCORE`, `backend/rag/store.py`), which rejects every observed
off-scope query while accepting every on-scope one with a comfortable margin.
The retrieval trace demo script warns if the negative case is ever accepted,
so a regression in this tuning is visible during rehearsal.

## 5. Mitigations in place, by failure mode

| Failure mode | Mitigation |
|--------------|------------|
| Fabricated citation for uncovered attacks | Similarity floor on retrieval (0.45 default); below it the system reports "no relevant section found" and the trace falls back to the deterministic mapping rather than inventing a section |
| Citation that cannot be verified | Retrieved citations carry the real section heading, page number, source document, and similarity score; any citation can be checked against the open playbook PDF at that page |
| Fabricated or wrong event ids | Harness check 1 verifies every cited id against the corpus; summaries are template-generated directly from `triggering_event_ids`, so ids are copied, never generated |
| Invented narrative claims | Summaries come from fixed templates (`_build_summary`) filled with detection fields, so linguistic hallucination risk is structurally low |
| Wrong recommended action | Actions come from a fixed four-value enum mapped per attack type and are cross-checked by harness check 3; the playbook's Appendix A documents the same mapping |
| Demographic justification | Bias egress guard (`BiasGuardError`) plus harness check 5; see the Final Bias Audit |

## 6. Limitations and residual risk

1. **Static-fallback citations.** In a process with no registered policy store
   (unit tests, cold CI), citations come from the hardcoded fallback table and
   carry `retrieval_score: null`. Their accuracy equals the accuracy of that
   table. The deployed API always registers the store, so demo traces are
   retrieval-backed.
2. **Optional LLM narrative path.** With `ACIRO_LLM_ENDPOINT` configured, the
   query agent routes its narrative summary through a local LLM. Template
   checks do not constrain that free text; the harness's entity and count
   checks would catch fabricated ids or counts in it, but this path should be
   re-audited if it becomes the default.
3. **Floor tuning is model-relative.** The 0.45 default was measured with
   MiniLM embeddings. If the demo runs the bge-m3 default model, re-run the
   negative cases and adjust `ACIRO_RAG_MIN_SCORE` if the score distributions
   shift.

## 7. Reproduce

```sh
# Traces + corpus to JSON, then run the harness
python3 - <<'EOF'
import json
from dataclasses import asdict
from backend.orchestrator.engine import _incidents_cache
from backend.chaos_engine import get_corpus
json.dump([asdict(i.trace) for i in _incidents_cache()], open("traces.json", "w"))
json.dump(list(get_corpus()), open("logs.json", "w"))
EOF
python3 backend/orchestrator/hallucination_check.py --traces traces.json --logs logs.json

# Negative-case and retrieval-trace demonstration
ACIRO_FAST_EMBED=1 python3 scripts/rag_retrieval_trace.py
```
