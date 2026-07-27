# Orchestrator: ACIRO AI Orchestration Component (Sprint 2)

Attack detection classifiers, reasoning trace rendering, and the RAG embedding
pipeline for ACIRO.

## Structure

```
orchestrator/
├── detectors/                    # Attack classifiers (rule-based)
│   ├── __init__.py
│   ├── brute_force.py
│   └── privilege_escalation.py
├── reasoning_trace.py            # Reasoning trace renderer
├── embedding_pipeline.py         # RAG ingest: chunk + embed -> Qdrant records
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
- Playbook citations, retrieved live from the RAG policy store
  (`backend/rag/store.py::get_playbook_citation`) when one is registered via
  `set_policy_store()` — the API layer registers it in
  `backend/api/deps.py::get_policy_store`. Retrieved citations carry the real
  section heading, page number, source playbook, similarity score, and the NL
  query the orchestrator constructed (`build_retrieval_query`). Without a
  registered store (unit tests, cold CI) the deterministic fallback mapping is
  used and `retrieval_score` stays None.
- Plain-language summaries
- Recommended action per attack type
- Incident ID, confidence, bias check status

Retrieval is thresholded: a best hit scoring below `ACIRO_RAG_MIN_SCORE`
(default 0.45, tuned from measured on-scope vs off-scope score distributions)
is rejected — "no relevant section found" — and the trace falls back rather
than citing a fabricated section. Playbook PDFs uploaded via
`POST /playbooks` are extracted page-aware (`backend/rag/pdf_extract.py`) and
chunked with page numbers plus an ~80-char sentence overlap across page
boundaries, so every citation can be verified against the open PDF.

Demo the full retrieval trace (SPEC items 2.1/2.2) with:

```bash
ACIRO_FAST_EMBED=1 python3 scripts/rag_retrieval_trace.py
```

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

Tests live in `backend/tests/unit/orchestrator/test_bias_harness.py` (34 cases, incl.
the mandatory Shootout Trap and the brute-force worked example from
`attack_signatures.md`).

For Sprint 3 (SRS 3.3, Final Bias Audit) the harness gained two adversarial classes:
`TestSprint3AdversarialStreams` (obfuscated demographic references, counterfactual
demographic-swap parity, threshold-boundary edges) and `TestSprint3PayloadShapedQueries`
(payload-shaped and injection-style queries against the SRS 2.4 query layer). The full
documented audit results are in `docs/sprint-3/final_bias_audit.md`.

### Run the bias tests

```bash
python3 -m pytest backend/tests/unit/orchestrator/test_bias_harness.py -v
```

Expected: 34 passed, 0 skipped. All four detectors are registered in
`pipeline.DETECTORS`, so the positive-detection cases for `lateral_movement` and
`data_exfiltration` (previously skipped) now run.

## Sprint 2 Status

**Deliverable: ACIRO Reasoning Engine.** Detects ≥2 of 4 attack vectors with reasoning traces.

- Privilege escalation detection & reasoning trace
- ⏳ Lateral movement detection (other team member)
- ⏳ Integration with log store (DuckDB)
- ⏳ RAG pipeline integration (pending playbook ingestion)

---

## Embedding pipeline (`embedding_pipeline.py`)

Sprint 2. Takes data produced by the Data & Simulation team, chunks it by
session, embeds the chunks with [BGE-M3](https://huggingface.co/BAAI/bge-m3),
and writes Qdrant-ready records (`{id, vector, payload}`) for the RAG policy
store (`backend/rag/store.py`).

### Installation

From the repo root:

```powershell
# PowerShell (Windows)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,embeddings]"
```

```bash
# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,embeddings]"
```

Notes:

- The `embeddings` extra installs `sentence-transformers` + PyTorch (a few GB).
  Skip it if you only need to run the tests — they use a stub embedder.
- The first real run downloads the BGE-M3 model (~2.3 GB) from Hugging Face
  and caches it locally. You may see an unauthenticated-requests warning from
  the HF Hub; it's harmless (rate limits only).

### Getting input data

The pipeline accepts any of the Data & Simulation team's output shapes:

| Input | Produced by |
|---|---|
| `logs.jsonl` | `python chaos_engine.py` (run from `backend/chaos_engine/`) |
| `corpus/` directory | `python build_corpus.py` (run from `backend/chaos_engine/`) |
| a single instance `.json` | one file out of `corpus/<label>/` |

Run the chaos engine scripts from inside `backend/chaos_engine/` — they write
side artifacts to relative paths and fail from the repo root.

### Usage

```powershell
# Chaos Engine logs → embeddings.jsonl in the current directory
python -m backend.orchestrator.embedding_pipeline backend\chaos_engine\logs.jsonl

# Labelled corpus, explicit output path
python -m backend.orchestrator.embedding_pipeline backend\chaos_engine\corpus\ --out embeddings.jsonl
```

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `--out` | `embeddings.jsonl` | output JSONL path |
| `--model` | `BAAI/bge-m3` | any sentence-transformers model name |
| `--max-events` | `24` | max events per chunk |
| `--overlap` | `4` | events shared between adjacent windows of a long session |

BGE-M3 is slow on CPU. For quick local iteration use
`--model all-MiniLM-L6-v2` (384-dim) — but the shared Qdrant collection must
be built with a single model, since vector dimensions differ per model
(BGE-M3 is 1024-dim).

From other orchestrator code, skip the CLI:

```python
from backend.orchestrator.embedding_pipeline import run

records = run("backend/chaos_engine/corpus/")  # list of {id, vector, payload}
```

### How it chunks

- Events are grouped by `session_id`, the natural semantic unit in the ACIRO
  log schema.
- Sessionless events (`session_id == "-"`, e.g. failed logins) are grouped by
  `source_ip` instead, matching the per-IP brute-force IoC.
- Groups longer than `--max-events` split into overlapping windows.

### Bias Proxy List handling

`department` and `seniority` are **never rendered into the embedded text**,
so demographics cannot influence semantic retrieval. They are kept in the
record payload under `bias_protected` so the bias filter can confirm they
were received and ignored, per the schema definition
(`docs/sprint-1/data-simulation/schema_definition.md`).

### Tests

```powershell
pytest backend/tests/test_embedding_pipeline.py
```

No model download needed — tests use a deterministic stub embedder.
