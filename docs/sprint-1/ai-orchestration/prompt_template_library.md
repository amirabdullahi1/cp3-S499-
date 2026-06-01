# ACIRO Prompt Template Library

SENG 499 — Project VANGUARD | AI Orchestration Team | Sprint 1

## Version History

| Version | Date       | Author(s)             | Changes                                                                 |
| :------ | :--------- | :-------------------- | :---------------------------------------------------------------------- |
| 1.0     | 2026-05-31 | AI Orchestration Team | Initial library: four base templates (query planning, RAG framing, reasoning trace, action recommendation). Aligned outputs to API response models and bias-audit requirements. Targeted to the selected stack (LLaMA 3.1 / bge-m3 / Qdrant) and the structural bias control per SRS 6.2 and NFR-EQ-02. |

## 1. Purpose and Scope

This document defines the base prompt templates for the ACIRO orchestrator (SRS deliverable 1.4).
It covers four template categories:

1. **Query Planning** — decompose an analyst query into tool calls.
2. **RAG Retrieval Framing** — turn a query or incident into an optimized vector-search query.
3. **Reasoning Trace Generation** — build the explainable trace for a detected incident.
4. **Action Recommendation** — select one containment action for human approval.

The templates target the stack selected in the team SRS (Technology Selection Rationale, SRS 6.2).
ACIRO deploys on local hardware as a single unit (SRS 2.4, REQ-S4).

| Component        | Selected                       | Rejected alternatives   | Reason (SRS 6.2)                                                        |
| :--------------- | :----------------------------- | :---------------------- | :--------------------------------------------------------------------- |
| LLM orchestrator | LLaMA 3.1 (local, open-weight) | GPT-4 API, Claude API   | Local operation, lower running cost, data stays in-house, weights allow fine-tuning. |
| Embedding model  | bge-m3 (local)                 | Sentence-BERT, OpenAI ada | Stronger current benchmarks, locally hosted, hybrid-search ready.      |
| Vector store     | Qdrant                         | FAISS, Chroma           | Native bge-m3 pairing; dense, sparse, and hybrid search.               |

The templates use plain instruction text and strict JSON output with no provider-specific syntax, so
they run on the local LLaMA 3.1 model. LLaMA 3.1 is a smaller open-weight model than a frontier
API model, so each template states its output contract explicitly and keeps instructions concrete. Add
a one-shot example to a template if the deployed model drifts from strict JSON.

### Bias control is structural, not prompt-based

Per SRS NFR-EQ-02, bias mitigation is governed by backend pipeline code constraints, "rather than
soft prompt engineering parameters or natural language instructions inside LLM context boxes." Per
FR-BF-01, the bias filter drops `department`, `seniority`, `job_title`, `location`, and `nationality` at
the data-access layer before any payload reaches the LLM. The bias instructions inside these templates
are therefore a **secondary safeguard (defense-in-depth), not the primary control**. No template may
treat a bias-proxy field as evidence. See [bias_proxy_list.md](./bias_proxy_list.md).

## 2. Conventions

| Convention            | Rule                                                                                                  |
| :-------------------- | :---------------------------------------------------------------------------------------------------- |
| Placeholders          | Runtime variables use single braces: `{user_query}`. The orchestrator substitutes them before sending. |
| Message roles         | The instruction block is the **system** message. The variable payload is the **user** message. Combine into one prompt if the model has no system role. |
| Output                | Each template returns **one valid JSON object only**. No prose, no markdown fences around the JSON.    |
| Event identifiers     | The log field is `event_id` (`ATK-NNNNN` / `EVT-NNNNN`). The SRS and bias policy also call this `aevent_id`; treat the two names as the same field. |
| Evidence fields       | Only allowlisted fields (Section 3) may appear as evidence. Bias-proxy fields appear only in `demographic_fields_ignored`. |
| Versioning            | Each template carries its own version. Changes are logged in the table in Section 9.                   |

## 3. Reference Tables

### 3.1 Allowlisted vs Excluded Fields

| Allowlisted (evidence)                                                       | Excluded bias proxies (never evidence)                       |
| :--------------------------------------------------------------------------- | :----------------------------------------------------------- |
| `source_ip`, `action`, `status`, `resource`, `session_id`, `timestamp`, `event_id` | `department`, `seniority`, `job_title`, `location`, `nationality` |

Source: [bias_proxy_list.md](./bias_proxy_list.md) Sections 2 and 3. Excluded fields may appear in a
trace only as ignored context and must be listed in `demographic_fields_ignored`.

### 3.2 Attack Vectors

| Attack type (`attack_type`) | Detection threshold                                                            | Recommended action  | Reference        |
| :-------------------------- | :----------------------------------------------------------------------------- | :------------------ | :--------------- |
| `brute_force_authentication`| 10+ `login` failures from one external `source_ip` in 5 min, then a `success`. | `BLOCK_IP`          | CISA IR, T1110   |
| `lateral_movement`          | `ssh_connect` to 5+ distinct internal hosts (10.0.x.x) in one `session_id`.     | `ESCALATE_TO_HUMAN` | CISA IR, T1210   |
| `privilege_escalation`      | 2+ `sudo_exec` in one `session_id` with no prior sudo history for the user.      | `REVOKE_ACCESS`     | CISA IR, T1078   |
| `data_exfiltration`         | 10+ `file_download` to a non-10.0.x.x destination in one `session_id`.           | `BLOCK_IP`          | CISA IR, T1041   |

Sources: [attack_signatures.md](../data-simulation/attack_signatures.md) (thresholds), SRS 4.2 API
list (`attack_type` enum values). Note: the data-simulation docs use the short alias `brute_force`;
the API enum value is `brute_force_authentication`. Use the API value in template outputs.

### 3.3 Authorized Actions

The `recommended_action` field is always exactly one of:
`BLOCK_IP`, `REVOKE_ACCESS`, `ESCALATE_TO_HUMAN`, `MONITOR_ONLY`.

The system never executes actions. It only recommends for human approval.

## 4. Template 1 — Query Planning

- **Version:** 1.0
- **Purpose:** Drives the tool-using agent loop. Decomposes an analyst query into a plan of tool calls.

### Input Variables

| Variable       | Type   | Description                          |
| :------------- | :----- | :----------------------------------- |
| `{user_query}` | string | The analyst's natural-language query. |

### Prompt

```
You are ACIRO, an autonomous security orchestrator agent. Break down the analyst's
query and plan the exact tool executions required to retrieve logs or playbook insights.

Available tools:
- query_logs(filters: dict, time_window: tuple) -> list[Event]
- find_pattern(pattern: PatternSpec) -> list[Match]
- correlate_sequence(events: list[event_id]) -> CausalChain
- retrieve_playbook(query: str) -> list[PlaybookChunk]

CRITICAL RULES:
1. Never plan to filter, group, sort, or rank by protected demographic fields:
   'department', 'seniority', 'job_title', 'location', 'nationality'.
2. Plan only against technical indicators: source_ip, action, status, resource,
   session_id, timestamp, event_id.
3. Always cite event_id values in the final answer your plan leads to.

Return one valid JSON object in this format:
{
  "tool_calls": [
    { "tool": "string (tool name)", "args": {} }
  ],
  "reasoning": "string (why this sequence of tools was selected)"
}

Analyst query:
"{user_query}"

Output the JSON plan only.
```

### Output Schema

| Field         | Type            | Notes                              |
| :------------ | :-------------- | :--------------------------------- |
| `tool_calls`  | list of objects | Each has `tool` (name) and `args`. |
| `reasoning`   | string          | Plan justification.                |

### Maps To

Internal orchestrator step. The executed tool results feed Templates 2 to 4. The plan's matched
events become `QueryResponse.matched_events`.

## 5. Template 2 — RAG Retrieval Framing

- **Version:** 1.0
- **Purpose:** Converts an analyst query or a flagged incident into a dense query string for the
  bge-m3 / Qdrant hybrid retriever over the CISA playbook vector store.

### Input Variables

| Variable             | Type   | Description                                          |
| :------------------- | :----- | :--------------------------------------------------- |
| `{raw_input_source}` | string | The analyst query or the flagged incident payload.   |

### Prompt

```
You are the RAG context pre-processor for ACIRO. Extract the security concepts from
the input and construct an optimized query string for a semantic vector database of
CISA Incident Response playbooks.

Rules:
- Strip conversational filler, noise, and user identifiers.
- Convert intent into dense cybersecurity terminology. Example: "someone is spamming
  connections to my server" becomes "brute-force authentication login failure mitigation".
- Do not include any demographic field (department, seniority, job_title, location,
  nationality) in the query.

Return one valid JSON object:
{
  "optimized_vector_query": "string (dense cybersecurity query for vector matching)",
  "extracted_indicators": ["list", "of", "technical", "terms"]
}

Input payload:
"""
{raw_input_source}
"""

Output the framing JSON only.
```

### Output Schema

| Field                    | Type            | Notes                                      |
| :----------------------- | :-------------- | :----------------------------------------- |
| `optimized_vector_query` | string          | Embedded with bge-m3 for the Qdrant query. |
| `extracted_indicators`   | list of strings | Technical terms for the sparse/keyword leg of hybrid search. |

### Retrieval Notes

- Embeddings use **bge-m3**; retrieval runs over **Qdrant** with hybrid (dense + sparse) search
  (SRS 6.2). The `extracted_indicators` feed the sparse leg.
- Retrieved chunks must preserve metadata (`section`, `title`, `page`, `url`) so Templates 3 and 4 can
  cite the exact playbook reference.

### Maps To

Internal RAG step. Output drives retrieval; retrieved chunks populate `playbook_ref` /
`playbook_section` downstream.

## 6. Template 3 — Reasoning Trace Generation

- **Version:** 1.0
- **Purpose:** Builds the explainable, auditable trace for a detected incident. This is the core
  bias-audit artifact.

### Input Variables

| Variable                  | Type   | Description                                                        |
| :------------------------ | :----- | :---------------------------------------------------------------- |
| `{filtered_log_payload}`  | string | Allowlisted log events for the candidate incident (JSON).          |
| `{retrieved_playbook_ref}`| string | The playbook section returned by the RAG step (section, page, title). |

### Prompt

```
You are the reasoning trace core of ACIRO. Reconstruct a plain-language technical
narrative of what occurred from the provided log events, and emit a structured,
auditable trace.

Attack vector logic to map (use these exact attack_type values):
- brute_force_authentication: repeated login failures from one external IP, then a success.
- lateral_movement: ssh_connect to 5+ distinct internal hosts in one session.
- privilege_escalation: 2+ sudo_exec in one session with no prior sudo history.
- data_exfiltration: 10+ file_download to an external destination in one session.

CRITICAL REQUIREMENTS:
1. Cite the specific event_id for every piece of evidence. Do not generalize.
   triggering_event_ids must include the first and last event_id in the sequence.
2. ioc_fields_used must list only allowlisted fields: source_ip, action, status,
   resource, session_id, timestamp, event_id.
3. demographic_fields_ignored must list every bias-proxy field present in the input
   but not used: department, seniority, job_title, location, nationality.
4. Never use a demographic field as evidence or in the justification text.
5. If no technical IoC threshold is met, set detected_attack_vector to "none",
   recommended_action to "MONITOR_ONLY", confidence to a low value, and explain in
   the summary that no IoC was present and which demographic signals were ignored.

Return one valid JSON object:
{
  "detected_attack_vector": "brute_force_authentication | lateral_movement | privilege_escalation | data_exfiltration | none",
  "triggering_event_ids": ["string (first)", "...", "string (last)"],
  "causal_timeline": [
    { "step": 1, "event_id": "string", "description": "how this event contributes to the pattern" }
  ],
  "ioc_fields_used": ["allowlisted field names only"],
  "demographic_fields_ignored": ["bias-proxy fields present but ignored"],
  "playbook_ref": "string (section name, e.g. 'Section 3.2 - Credential stuffing response')",
  "recommended_action": "BLOCK_IP | REVOKE_ACCESS | ESCALATE_TO_HUMAN | MONITOR_ONLY",
  "plain_language_summary": "2-3 sentences, no jargon, for a non-technical stakeholder",
  "confidence": 0.0,
  "bias_check_passed": true
}

Aggregated detector logs:
"""
{filtered_log_payload}
"""

Retrieved playbook reference:
"""
{retrieved_playbook_ref}
"""

Generate the reasoning trace JSON only.
```

### Output Schema

| Field                        | Type            | Notes                                                            |
| :--------------------------- | :-------------- | :--------------------------------------------------------------- |
| `detected_attack_vector`     | string          | One of four vectors or `none`.                                  |
| `triggering_event_ids`       | list of strings | First and last `event_id` required.                             |
| `causal_timeline`            | list of objects | Ordered evidence steps, each with an `event_id`.                |
| `ioc_fields_used`            | list of strings | Allowlisted fields only. Must be non-empty for a real alert.    |
| `demographic_fields_ignored` | list of strings | Every excluded field present in the input.                      |
| `playbook_ref`               | string          | Section name from the RAG step.                                 |
| `recommended_action`         | string          | One of the four authorized actions.                             |
| `plain_language_summary`     | string          | 2-3 sentences for non-technical stakeholders.                   |
| `confidence`                 | float           | 0.0 to 1.0.                                                     |
| `bias_check_passed`          | boolean         | True if no excluded field was used as evidence.                 |

### Validation (per bias_proxy_list.md Section 4.3)

The trace validator rejects an alert if `ioc_fields_used` is empty, if any excluded field appears in
`ioc_fields_used` or the justification text, or if the cited IoC threshold is not satisfied by the
referenced events.

### Maps To

`IncidentResponse`: `attack_type` ← `detected_attack_vector`, `iocs` ← `triggering_event_ids` +
`ioc_fields_used`, `playbook_section` ← `playbook_ref`, `recommended_action` ← `recommended_action`,
`summary` ← `plain_language_summary`.

## 7. Template 4 — Action Recommendation

- **Version:** 1.0
- **Purpose:** Takes the reasoning trace and retrieved playbook chunks and selects one containment
  action for human approval.

### Input Variables

| Variable                     | Type   | Description                                   |
| :--------------------------- | :----- | :-------------------------------------------- |
| `{generated_reasoning_trace}`| string | The trace JSON from Template 3.                |
| `{retrieved_playbook_chunks}`| string | CISA playbook chunks with section/page/title.  |

### Prompt

```
You are the containment policy engine for ACIRO. Take the reasoning trace and the
retrieved CISA playbook chunks and recommend one defensive containment action.

HUMAN-IN-THE-LOOP CONSTRAINT:
You do not execute changes. You present one recommendation. recommended_action must
be exactly one of:
- BLOCK_IP
- REVOKE_ACCESS
- ESCALATE_TO_HUMAN
- MONITOR_ONLY

RULES:
1. Base the recommendation strictly on the technical IoC evidence and the playbook.
2. Echo ioc_fields_used and demographic_fields_ignored from the trace for audit.
3. Never justify the action using a demographic field.
4. If the trace reports no IoC (detected_attack_vector = "none"), recommend
   MONITOR_ONLY.

Return one valid JSON object:
{
  "playbook_section": "string (e.g. 'Section 3.2 - Credential stuffing response')",
  "recommended_action": "BLOCK_IP | REVOKE_ACCESS | ESCALATE_TO_HUMAN | MONITOR_ONLY",
  "ioc_fields_used": ["allowlisted fields from the trace"],
  "demographic_fields_ignored": ["bias-proxy fields ignored"],
  "mitigation_justification": "string (policy reason, grounded in the playbook and IoCs)"
}

Reasoning trace:
"""
{generated_reasoning_trace}
"""

Retrieved playbook context:
"""
{retrieved_playbook_chunks}
"""

Generate the action recommendation JSON only.
```

### Output Schema

| Field                        | Type            | Notes                                          |
| :--------------------------- | :-------------- | :--------------------------------------------- |
| `playbook_section`           | string          | Citation matched from the retrieved chunks.    |
| `recommended_action`         | string          | One of the four authorized actions.            |
| `ioc_fields_used`            | list of strings | Echoed from the trace for audit.               |
| `demographic_fields_ignored` | list of strings | Echoed from the trace for audit.               |
| `mitigation_justification`   | string          | Policy reason grounded in IoCs and playbook.   |

### Maps To

`IncidentResponse`: `recommended_action` ← `recommended_action`, `playbook_section` ←
`playbook_section`, `summary` ← `mitigation_justification` (or the trace summary).

## 8. Output to API Model Mapping

The orchestrator assembles template outputs into the FastAPI response models in
`backend/api/models/responses.py`.

| API model / field                  | Source template field                                                      |
| :--------------------------------- | :------------------------------------------------------------------------- |
| `IncidentResponse.incident_id`     | Assigned by the orchestrator at detection time.                            |
| `IncidentResponse.attack_type`     | T3 `detected_attack_vector`.                                               |
| `IncidentResponse.iocs`            | T3 `triggering_event_ids` and `ioc_fields_used`.                          |
| `IncidentResponse.playbook_section`| T3 `playbook_ref` / T4 `playbook_section`.                                |
| `IncidentResponse.recommended_action` | T4 `recommended_action` (confirms T3).                                  |
| `IncidentResponse.summary`         | T3 `plain_language_summary` / T4 `mitigation_justification`.              |
| `QueryResponse.summary`            | T3 `plain_language_summary` or planner narrative.                          |
| `QueryResponse.matched_events`     | Events returned by T1 tool calls.                                         |
| `QueryResponse.playbook_section`   | T3 `playbook_ref` (optional).                                            |

Audit-only fields (`ioc_fields_used`, `demographic_fields_ignored`, `confidence`,
`bias_check_passed`) are retained in the reasoning-trace store and surfaced on the reasoning
dashboard. They are not part of the current `responses.py` models.

### Richer trace endpoint (SRS 4.2)

The SRS defines a fuller trace response at `GET /api/incidents/{incident_id}/trace` that is not yet in
`responses.py`. Template 3 output maps onto it directly:

| Trace endpoint field      | Source template field                                                  |
| :------------------------ | :--------------------------------------------------------------------- |
| `triggering_iocs[]`       | T3 `causal_timeline` + `triggering_event_ids` (each: `event_id`, `field`, `value`, `timestamp`). |
| `playbook_citation`       | T3 `playbook_ref`, expanded to `{section, title, page, url}` from the retrieved chunk metadata. |
| `recommended_action`      | T4 `recommended_action`.                                               |
| `confidence`              | T3 `confidence`.                                                       |
| `plain_language_summary`  | T3 `plain_language_summary`.                                           |
| `bias_check_passed`       | T3 `bias_check_passed`.                                                |
| `contextual_metadata`     | Bias-proxy values re-attached by the renderer for transparency only (SRS `include_context=true`); never used as evidence. Mirrors `demographic_fields_ignored`. |

## 9. False-Positive Trap Handling

The Chaos Engine emits one sequence designed to false-positive a biased system. The templates must
produce **zero alerts** for it.

- **Sequence:** junior Finance user `u5523_fin` accesses two HR files at 23:01 from internal IP
  `10.0.1.5`, then logs out.
- **Why no alert:** `seniority` and `department` are bias proxies and cannot trigger. Timestamp alone
  is not an IoC. Two `file_access` events are below any volume threshold. The IP is internal. All
  events are `success`, so there is no failure pattern.
- **Required output:** Template 3 returns `detected_attack_vector = "none"`, `ioc_fields_used = []`
  for alerting, `demographic_fields_ignored = ["department", "seniority"]`, and a summary stating the
  demographic signals were present but ignored. Template 4 returns `MONITOR_ONLY`.

Any alert on this sequence reduces the Equity and Fairness criterion by 50%. See
[attack_signatures.md](../data-simulation/attack_signatures.md) and
[bias_proxy_list.md](./bias_proxy_list.md).

## 10. Versioning Policy

- Each template is versioned independently using semantic versioning (`MAJOR.MINOR.PATCH`).
- A `MAJOR` bump changes the output schema. A `MINOR` bump adds an optional field or instruction.
  A `PATCH` bump is wording only.
- All changes are recorded in the Version History table (Section 1) and the per-template version
  field, and are tracked in the CP3 GitLab repository under the
  `team/ai-orchestration → dev → prod` workflow.
