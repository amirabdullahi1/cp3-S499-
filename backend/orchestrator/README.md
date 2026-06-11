# Orchestrator — AI Orchestration

## Embedding pipeline (`embedding_pipeline.py`)

Sprint 2. Takes data produced by the Data & Simulation team, chunks it by
session, embeds the chunks with [BGE-M3](https://huggingface.co/BAAI/bge-m3),
and writes Qdrant-ready records (`{id, vector, payload}`).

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
