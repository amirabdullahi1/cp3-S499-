# Orchestrator: ACIRO AI Orchestration Component (Sprint 2)

Attack detection classifiers and reasoning trace rendering for ACIRO.

## Structure

```
orchestrator/
├── detectors/                    # Attack classifiers (rule-based)
│   ├── __init__.py
│   ├── brute_force.py
│   └── privilege_escalation.py
├── reasoning_trace.py            # Reasoning trace renderer
├── bias_filter.py                # Bias filter (ingress strip + egress guard)
├── pipeline.py                   # run_pipeline: bias filter + detectors seam
├── __init__.py
└── README.md
```

## Components

### Detectors

Deterministic, rule-based attack pattern detection:

- **Privilege Escalation** (`detectors/privilege_escalation.py`)
  - Pattern: 2+ `sudo_exec` in same `session_id` with no prior sudo history
  - Returns: `Detection` objects with triggering `event_id`s, confidence

### Reasoning Trace Renderer (`reasoning_trace.py`)

Converts detections into explainable `ReasoningTrace` objects:
- Playbook citations (mock; integrates with RAG pipeline when ready)
- Plain-language summaries
- Recommended action per attack type
- Incident ID, confidence, bias check status

## Usage

```python
from backend.orchestrator.detectors import detect_privilege_escalation
from backend.orchestrator.reasoning_trace import build_reasoning_trace

# Load logs
logs = [...]

# Detect
detections = detect_privilege_escalation(logs)

# Build traces
for detection in detections:
    trace = build_reasoning_trace(detection, "privilege_escalation", logs)
    print(trace.playbook_section, trace.triggering_event_ids)
```

## Bias Test Harness (SRS 2.3)

Guarantees demographic attributes never drive a detection. Two enforcement points:

- `bias_filter.py`: `strip_for_detection()` removes protected fields (`department`,
  `seniority`, `job_title`, `location`, `nationality`) at ingress, before any detector
  sees the data; `assert_trace_iocs_are_technical()` refuses any alert at egress that is
  not backed by a technical field (raises `BiasGuardError`).
- `pipeline.py`: `run_pipeline(logs)` is the seam: ingress strip, run the detectors over
  the injected stream, build a reasoning trace, egress guard. This is what the tests drive.

Tests live in `backend/tests/test_bias_harness.py` (25 cases, incl. the mandatory
Shootout Trap and the brute-force worked example from `attack_signatures.md`).

### Run the bias tests

```bash
python3 -m pytest backend/tests/test_bias_harness.py -v
```

Expected: 23 passed, 2 skipped. The 2 skips are the `lateral_movement` and
`data_exfiltration` detectors, which do not exist yet; those tests activate automatically
once those detectors are registered in `pipeline.DETECTORS`.

## Sprint 2 Status

**Deliverable: ACIRO Reasoning Engine.** Detects ≥2 of 4 attack vectors with reasoning traces.

- Privilege escalation detection & reasoning trace
- ⏳ Lateral movement detection (other team member)
- ⏳ Integration with log store (DuckDB)
- ⏳ RAG pipeline integration (pending playbook ingestion)
