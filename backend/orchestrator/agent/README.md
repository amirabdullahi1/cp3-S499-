# Tool-Using Agent + Query Layer (SRS 2.4)

The natural-language query layer behind `POST /api/query`. An analyst asks a
question in plain English; the agent plans a sequence of tool calls, runs them
over the log corpus and playbook store, and returns a plain-language answer with
the matched log lines.

## Design

```
query text
   │
   ▼
plan_query()            planner.py   -> {tool_calls, reasoning}   (Appendix B.1)
   │
   ▼
run_agent()             runner.py    executes the plan, tool by tool
   ├─ query_logs          tools.py   Tier 1: structured log retrieval
   ├─ find_pattern        tools.py   Tier 2: deterministic attack classifiers
   ├─ correlate_sequence  tools.py   Tier 2: order triggering events into a chain
   └─ retrieve_playbook   tools.py   cite the relevant CISA playbook section
   │
   ▼
synthesize -> {summary, matched_events, playbook_section}   (QueryResponse)
```

The four tools carry Anthropic/OpenAI-style schemas in `TOOL_DEFINITIONS`. There
are two ways to drive them, producing the same result shape:

- **Ollama tool-calling** (documented stack: LLaMA 3.1 via Ollama). When an
  Ollama endpoint is configured, the Core LLM is handed the tool schemas over
  `/api/chat`, chooses which tools to call across one or more turns, and writes
  the final answer. This is the spec's "Core LLM with tool definitions".
- **Deterministic planner** (default and automatic fallback). The rule-based
  planner produces the tool-call plan and a templated summary, so the layer runs
  end to end in CI with no model. Any Ollama error falls back to this path.

### Enabling Ollama

Config is by environment variable (the Admin panel's system-config mirrors
`llmEndpoint` into `ACIRO_LLM_ENDPOINT`):

| Var | Default | Meaning |
|-----|---------|---------|
| `ACIRO_LLM_ENDPOINT` | *(unset)* | Ollama base URL, e.g. `http://localhost:11434`. Unset or a placeholder `example.com` keeps the deterministic path. |
| `ACIRO_OLLAMA_MODEL` | `llama3.1` | Ollama model tag (must support tool-calling for the full agent). |

```bash
ollama pull llama3.1
ACIRO_LLM_ENDPOINT=http://localhost:11434 uvicorn backend.api.main:app
```

## Tools

| Tool | Tier | What it does |
|------|------|--------------|
| `query_logs(filters, time_window)` | 1 | Filter logs by technical fields. Demographic keys are refused, not applied. |
| `find_pattern(pattern_type, threshold?, window_minutes?)` | 2 | Run the classifier for `brute_force`, `privilege_escalation`, `lateral_movement`, or `data_exfiltration` and return triggering event ids. |
| `correlate_sequence(event_ids)` | 2 | Time-order a set of events and report the shared session / IP / user. |
| `retrieve_playbook(query)` | — | Map intent to the cited playbook section. |

## Bias barrier (reuses SRS 2.3)

- **Ingress:** `find_pattern` runs every classifier on a `strip_for_detection`
  copy, so no detector can key on a demographic field.
- **Filtering:** `query_logs` only accepts the technical allowlist; a demographic
  filter is recorded in `demographic_fields_ignored` and never applied.
- **Egress:** every surfaced log line goes through `matched_event`, which drops
  demographic fields and de-proxies `user_id` (`u0044_eng` → `u0044`).

## Public API

```python
from backend.orchestrator.agent import answer_query, run_agent, plan_query

answer_query("any brute force attacks?")
# -> {"summary": ..., "matched_events": [...], "playbook_section": "Section 3.3: ..."}
```

`run_agent()` additionally returns the `plan`, the full `tool_trace`, and the
detected `patterns` for debugging and the reasoning-trace UI.

## Tests

- `backend/tests/unit/orchestrator/agent/` — tools, planner, runner over a
  synthetic corpus that fires all four signatures.
- `backend/tests/integration/api/routes/test_chat.py` — `POST /api/query` over
  the real DuckDB corpus.
