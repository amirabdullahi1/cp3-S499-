# Orchestrator — ACIRO AI Orchestration Component (Sprint 2)

Attack detection classifiers and reasoning trace rendering for ACIRO.

## Structure

```
orchestrator/
├── detectors/                    # Attack classifiers (rule-based)
│   ├── __init__.py
│   └── privilege_escalation.py
├── reasoning_trace.py            # Reasoning trace renderer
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

## Sprint 2 Status

**Deliverable: ACIRO Reasoning Engine** — Detects ≥2 of 4 attack vectors with reasoning traces.

- Privilege escalation detection & reasoning trace
- ⏳ Lateral movement detection (other team member)
- ⏳ Integration with log store (DuckDB)
- ⏳ RAG pipeline integration (pending playbook ingestion)
