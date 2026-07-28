#!/usr/bin/env python3
"""Live RAG retrieval trace for the Final System Verification (items 2.1 + 2.2).

Prints, for each attack scenario the orchestrator handles:
  - the natural-language query the orchestrator constructs
  - the query embedding (dimensionality + first 5 values)
  - top-K candidate chunks with cosine similarity scores
  - the MMR-reranked selection with relevance/redundancy per pick
  - the final chunk (the one a citation uses), with section/page metadata

Then the negative case (a made-up attack must be rejected below the similarity
floor with "no relevant section found"), and the vector-store indexing stats
item 2.2 asks for: total chunk count, sample chunks with metadata, and a
page-boundary chunk showing its overlap.

Usage:
  python3 scripts/rag_retrieval_trace.py                  # all playbook PDFs, bge-m3
  ACIRO_FAST_EMBED=1 python3 scripts/rag_retrieval_trace.py   # small fast model
  QDRANT_URL=http://localhost:6333 python3 scripts/rag_retrieval_trace.py
  python3 scripts/rag_retrieval_trace.py --playbook "backend/playbooks/Federal Playbook.pdf"
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.rag.pdf_extract import extract_pdf_marked_text  # noqa: E402
from backend.rag.store import (  # noqa: E402
    PLAYBOOK_COLLECTION,
    PolicyStore,
    _cosine,
    _min_score_default,
)

NEGATIVE_QUERY = "phishing via SMS in mobile app"

# All four attack vectors: item 2.1 demands three scenario traces, item 2.5
# demands the playbook covers all four.
SCENARIOS = [
    "brute_force_authentication",
    "lateral_movement",
    "privilege_escalation",
    "data_exfiltration",
]

RULE = "=" * 72


def build_store() -> PolicyStore:
    from backend.orchestrator.embedding_pipeline import SentenceTransformerEmbedder

    explicit = os.environ.get("ACIRO_EMBED_MODEL")
    fast = os.environ.get("ACIRO_FAST_EMBED", "").lower() in {"1", "true", "yes", "on"}
    if explicit:
        embedder = SentenceTransformerEmbedder(explicit)
    elif fast:
        embedder = SentenceTransformerEmbedder(
            "sentence-transformers/all-MiniLM-L6-v2"
        )
    else:
        embedder = SentenceTransformerEmbedder()  # team default: bge-m3
    return PolicyStore(embedder=embedder)  # backend: Qdrant if QDRANT_URL, else in-memory


def ingest(store: PolicyStore, pdfs: list[Path]) -> list[dict]:
    """Extract (page-aware), chunk, embed, and index every playbook. Returns
    the chunk payloads for the 2.2 stats section."""
    from backend.rag.store import chunk_playbook

    all_chunks: list[dict] = []
    for pdf in pdfs:
        marked = extract_pdf_marked_text(pdf)
        if not marked.strip():
            print(f"  [skip] {pdf.name}: no extractable text")
            continue
        n = store.ingest_playbook(pdf.stem, marked)
        all_chunks.extend(chunk_playbook(pdf.stem, marked))
        print(f"  [ok]   {pdf.name}: {n} chunk(s) indexed")
    return all_chunks


def show_scenario(store: PolicyStore, attack_type: str, top_k: int) -> None:
    from backend.orchestrator.reasoning_trace import build_retrieval_query

    query = build_retrieval_query(attack_type)
    floor = _min_score_default()

    print(RULE)
    print(f"SCENARIO: {attack_type}")
    print(RULE)
    print(f"1. NL query constructed by orchestrator:\n     {query!r}")

    qvec = store.embedder.embed([query])[0]
    head = ", ".join(f"{v:+.4f}" for v in qvec[:5])
    print(f"2. Query embedding: dim={len(qvec)}, first 5 = [{head}, ...]")

    plain = store.backend.search(PLAYBOOK_COLLECTION, qvec, top_k, with_vectors=True)
    print(f"3. Top-{top_k} candidates by cosine similarity:")
    for hit in plain:
        p = hit["payload"]
        print(
            f"     score={hit['score']:.4f}  page={p.get('page')}  "
            f"{p.get('chunk_id')}  [{p.get('section')}]"
        )

    mmr = store.retrieve_mmr(query, top_k=min(3, top_k), collection=PLAYBOOK_COLLECTION)
    print("4. MMR-reranked selection (lambda=0.5):")
    chosen: list[list[float]] = []
    for hit in mmr:
        rel = _cosine(qvec, hit["vector"])
        red = max((_cosine(hit["vector"], v) for v in chosen), default=0.0)
        chosen.append(hit["vector"])
        p = hit["payload"]
        print(
            f"     relevance={rel:.4f}  redundancy_vs_selected={red:.4f}  "
            f"{p.get('chunk_id')}  [{p.get('section')}]"
        )

    citation = store.get_playbook_citation(query)
    print(f"5. Final citation (similarity floor {floor:.2f}):")
    if citation is None:
        print("     -> no relevant section found")
        return
    print(f"     section: {citation['section']}")
    print(f"     page:    {citation['page']}")
    print(f"     source:  {citation['name']}  ({citation['chunk_id']})")
    print(f"     score:   {citation['score']:.4f}")
    text = " ".join((citation["text"] or "").split())
    print(f"     chunk passed to the trace: {text[:160]}...")


def show_negative(store: PolicyStore, top_k: int) -> None:
    floor = _min_score_default()
    print(RULE)
    print(f"NEGATIVE CASE: {NEGATIVE_QUERY!r} (not covered by any playbook)")
    print(RULE)
    qvec = store.embedder.embed([NEGATIVE_QUERY])[0]
    hits = store.backend.search(PLAYBOOK_COLLECTION, qvec, top_k)
    print(f"Top-{top_k} scores:")
    for hit in hits:
        p = hit["payload"]
        print(f"     score={hit['score']:.4f}  [{p.get('section')}]")
    citation = store.get_playbook_citation(NEGATIVE_QUERY)
    if citation is None:
        print(f"Similarity floor {floor:.2f} rejected retrieval:")
        print("     -> no relevant section found (no citation fabricated)")
    else:
        print(
            f"WARNING: retrieval was accepted at score={citation['score']:.4f} "
            f">= floor {floor:.2f}. Raise ACIRO_RAG_MIN_SCORE for the demo."
        )


def show_index_stats(chunks: list[dict]) -> None:
    print(RULE)
    print("VECTOR STORE INDEXING (item 2.2)")
    print(RULE)
    print(f"Total chunks indexed: {len(chunks)}")
    print("Sample chunks with metadata:")
    for c in chunks[:3]:
        text = " ".join(c["text"].split())
        print(
            f"     {c['chunk_id']}  section={c['section']!r}  page={c['page']}\n"
            f"       content: {text[:100]}..."
        )
    boundary = next((c for c in chunks if c.get("overlap_chars")), None)
    if boundary is None:
        print("No page-boundary overlap chunk found (single-page or unmarked text).")
        return
    print(
        f"Page-boundary chunk {boundary['chunk_id']} (page {boundary['page']}) "
        f"starts with {boundary['overlap_chars']} chars carried over from the "
        f"previous page (whole sentences, no truncation):"
    )
    print(f"     {boundary['text'][:boundary['overlap_chars']]!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--playbook",
        action="append",
        type=Path,
        help="Playbook PDF(s) to index (default: backend/playbooks/*.pdf)",
    )
    parser.add_argument("--top-k", type=int, default=5)
    args = parser.parse_args()

    pdfs = args.playbook or sorted((REPO_ROOT / "backend" / "playbooks").glob("*.pdf"))
    if not pdfs:
        print("No playbook PDFs found.", file=sys.stderr)
        return 1

    backend_kind = "Qdrant " + os.environ["QDRANT_URL"] if os.environ.get("QDRANT_URL") else "in-memory"
    print(f"Vector backend: {backend_kind}")
    print("Building store and indexing playbooks...")
    store = build_store()
    chunks = ingest(store, pdfs)
    if not chunks:
        print("Nothing indexed.", file=sys.stderr)
        return 1

    for attack_type in SCENARIOS:
        show_scenario(store, attack_type, args.top_k)
    show_negative(store, args.top_k)
    show_index_stats(chunks)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
