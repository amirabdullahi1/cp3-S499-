"""
ACIRO Embedding Pipeline — Sprint 2, AI Orchestration
=====================================================
Takes data produced by the Data & Simulation team, chunks it, runs an
embedding model over the chunks, and returns embedding records ready for
upsert into the vector store (Qdrant).

Accepted inputs (file or directory):
  - logs.jsonl            — Chaos Engine output, one log event per line
  - <instance>.json       — build_corpus.py instance files (object with
                            an "events" list plus ground-truth metadata)
  - corpus/               — a corpus directory; every *.json / *.jsonl
                            inside is loaded (corpus_index.json is skipped)

Chunking strategy:
  Events are grouped by session_id — the natural semantic unit in the
  ACIRO schema. Sessionless events (session_id == "-", e.g. failed login
  attempts) are grouped by source_ip instead, which matches the
  brute-force IoC (failures per IP). Groups larger than --max-events are
  split into overlapping windows so no chunk exceeds the embedding
  model's useful context.

Bias Proxy List handling:
  department and seniority are REQUIRED in the payload (so the bias
  filter can confirm they were received and ignored) but are NEVER
  rendered into the text that gets embedded — demographic fields must
  not influence semantic similarity.

Output record (one per chunk, Qdrant-ready):
  {
    "id":      "<deterministic uuid5 of the chunk>",
    "vector":  [...],
    "payload": {
      "chunk_id": "...", "text": "...", "session_id": "...",
      "source_ips": [...], "user_ids": [...], "actions": {...},
      "time_start": "...", "time_end": "...", "event_ids": [...],
      "bias_protected": {"department": [...], "seniority": [...]},
      "instance_id": "...", "label": "..."   # corpus files only
    }
  }

Usage:
  python -m backend.orchestrator.embedding_pipeline logs.jsonl
  python -m backend.orchestrator.embedding_pipeline corpus/ --out embeddings.jsonl
  python -m backend.orchestrator.embedding_pipeline logs.jsonl --max-events 32

Requires the embeddings extra:  pip install -e ".[embeddings]"
"""

import argparse
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Protocol

# Fields rendered into the embedded text. department / seniority are
# deliberately absent — see Bias Proxy List handling in the module docstring.
EMBEDDED_FIELDS = [
    "timestamp", "event_id", "source_ip", "user_id",
    "action", "resource", "status",
]
BIAS_PROTECTED_FIELDS = ["department", "seniority"]

SESSIONLESS = "-"


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

@dataclass
class EventBatch:
    """A list of schema-conformant log events plus corpus metadata, if any."""

    events: list[dict]
    instance_id: str | None = None
    label: str | None = None


def _load_json_file(path: Path) -> EventBatch:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and "events" in data:
        return EventBatch(
            events=data["events"],
            instance_id=data.get("instance_id"),
            label=data.get("label"),
        )
    if isinstance(data, list):
        return EventBatch(events=data)
    raise ValueError(f"{path}: expected a corpus instance or a list of events")


def _load_jsonl_file(path: Path) -> EventBatch:
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return EventBatch(events=events)


def load_batches(path: str | Path) -> list[EventBatch]:
    """Load one file or every data file under a directory."""
    path = Path(path)
    if path.is_dir():
        batches = []
        for p in sorted(path.rglob("*")):
            if p.name == "corpus_index.json" or not p.is_file():
                continue
            if p.suffix == ".jsonl":
                batches.append(_load_jsonl_file(p))
            elif p.suffix == ".json":
                batches.append(_load_json_file(p))
        if not batches:
            raise FileNotFoundError(f"no .json/.jsonl files under {path}")
        return batches
    if path.suffix == ".jsonl":
        return [_load_jsonl_file(path)]
    return [_load_json_file(path)]


# ---------------------------------------------------------------------------
# Chunking
# ---------------------------------------------------------------------------

@dataclass
class Chunk:
    chunk_id: str
    text: str
    events: list[dict]
    metadata: dict = field(default_factory=dict)


def _group_key(event: dict) -> str:
    sess = event.get("session_id", SESSIONLESS)
    if sess == SESSIONLESS:
        # Sessionless events (e.g. failed logins) cluster by source IP,
        # matching the per-IP brute-force IoC.
        return f"ip:{event.get('source_ip', 'unknown')}"
    return f"sess:{sess}"


def render_event(event: dict) -> str:
    """One event as a single text line, bias-protected fields excluded."""
    return " | ".join(str(event.get(f, "")) for f in EMBEDDED_FIELDS)


def _windows(events: list[dict], max_events: int, overlap: int) -> list[list[dict]]:
    if len(events) <= max_events:
        return [events]
    step = max_events - overlap
    out = []
    for start in range(0, len(events), step):
        window = events[start:start + max_events]
        out.append(window)
        if start + max_events >= len(events):
            break
    return out


def chunk_batch(
    batch: EventBatch, max_events: int = 24, overlap: int = 4
) -> list[Chunk]:
    """Group a batch's events by session (or source IP), split long groups
    into overlapping windows, and render each window as embeddable text."""
    if overlap >= max_events:
        raise ValueError("overlap must be smaller than max_events")

    groups: dict[str, list[dict]] = {}
    for event in batch.events:
        groups.setdefault(_group_key(event), []).append(event)

    chunks = []
    for key, events in groups.items():
        events.sort(key=lambda e: e.get("timestamp", ""))
        for w_idx, window in enumerate(_windows(events, max_events, overlap)):
            prefix = batch.instance_id or "logs"
            chunk_id = f"{prefix}:{key}:{w_idx}"
            chunks.append(Chunk(
                chunk_id=chunk_id,
                text="\n".join(render_event(e) for e in window),
                events=window,
                metadata=_chunk_metadata(window, batch),
            ))
    return chunks


def _chunk_metadata(events: list[dict], batch: EventBatch) -> dict:
    actions: dict[str, int] = {}
    for e in events:
        a = e.get("action", "")
        actions[a] = actions.get(a, 0) + 1
    meta = {
        "session_id": events[0].get("session_id", SESSIONLESS),
        "source_ips": sorted({e.get("source_ip", "") for e in events}),
        "user_ids": sorted({e.get("user_id", "") for e in events}),
        "actions": actions,
        "time_start": events[0].get("timestamp", ""),
        "time_end": events[-1].get("timestamp", ""),
        "event_ids": [e.get("event_id", "") for e in events],
        # Received and stored, never embedded — bias filter checks this.
        "bias_protected": {
            f: sorted({e.get(f, "") for e in events})
            for f in BIAS_PROTECTED_FIELDS
        },
    }
    if batch.instance_id is not None:
        meta["instance_id"] = batch.instance_id
        meta["label"] = batch.label
    return meta


# ---------------------------------------------------------------------------
# Embedding
# ---------------------------------------------------------------------------

class Embedder(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]: ...


class SentenceTransformerEmbedder:
    """Local embedding via sentence-transformers (pip install -e .[embeddings])."""

    DEFAULT_MODEL = "BAAI/bge-m3"

    def __init__(self, model_name: str = DEFAULT_MODEL):
        from sentence_transformers import SentenceTransformer
        self._model = SentenceTransformer(model_name)

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self._model.encode(texts, show_progress_bar=True).tolist()


# Stable namespace so the same chunk always maps to the same Qdrant point id.
_ID_NAMESPACE = uuid.UUID("9a7493b2-41dc-4b52-a8c0-5f1e4c8aa30d")


def embed_chunks(chunks: list[Chunk], embedder: Embedder) -> list[dict]:
    """Embed chunk texts and return Qdrant-ready records."""
    vectors = embedder.embed([c.text for c in chunks])
    records = []
    for chunk, vector in zip(chunks, vectors):
        records.append({
            "id": str(uuid.uuid5(_ID_NAMESPACE, chunk.chunk_id)),
            "vector": vector,
            "payload": {"chunk_id": chunk.chunk_id, "text": chunk.text,
                        **chunk.metadata},
        })
    return records


def run(
    input_path: str | Path,
    embedder: Embedder | None = None,
    max_events: int = 24,
    overlap: int = 4,
) -> list[dict]:
    """Load → chunk → embed. Returns the embedding records.

    This is the entry point for other orchestrator code:
        records = run("corpus/")
    """
    batches = load_batches(input_path)
    chunks: list[Chunk] = []
    for batch in batches:
        chunks.extend(chunk_batch(batch, max_events=max_events, overlap=overlap))
    if embedder is None:
        embedder = SentenceTransformerEmbedder()
    return embed_chunks(chunks, embedder)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _write_jsonl(records: Iterable[dict], path: Path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="ACIRO embedding pipeline")
    parser.add_argument("input", help="logs.jsonl, instance .json, or corpus dir")
    parser.add_argument("--out", default="embeddings.jsonl",
                        help="output JSONL path (default: embeddings.jsonl)")
    parser.add_argument("--model",
                        default=SentenceTransformerEmbedder.DEFAULT_MODEL)
    parser.add_argument("--max-events", type=int, default=24,
                        help="max events per chunk (default: 24)")
    parser.add_argument("--overlap", type=int, default=4,
                        help="events shared between adjacent windows")
    args = parser.parse_args()

    records = run(
        args.input,
        embedder=SentenceTransformerEmbedder(args.model),
        max_events=args.max_events,
        overlap=args.overlap,
    )
    _write_jsonl(records, Path(args.out))

    dims = len(records[0]["vector"]) if records else 0
    print(f"Embedded {len(records)} chunks ({dims}-dim) -> {args.out}")


if __name__ == "__main__":
    main()
