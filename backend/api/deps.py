"""FastAPI dependency providers.

Holds a process-wide PolicyStore so the in-memory backend persists across
requests within a server process. The embedding model is imported lazily, only
when the store is first built, so importing the app stays cheap and tests can
override get_policy_store() with a dummy-embedder store.

Embedding model selection:
  - Default: the production model the AI Orchestration team selected
    (BAAI/bge-m3, via SentenceTransformerEmbedder's own default). High quality,
    but a large download and slow to embed the corpus on a CPU box.
  - Fast local flag: set ACIRO_FAST_EMBED=1 to use a small model
    (all-MiniLM-L6-v2, ~80 MB) that embeds the corpus in seconds — for quick
    local testing and demos. POST /query still does real semantic retrieval.
  - Explicit override: ACIRO_EMBED_MODEL=<name> wins over both of the above.
"""

from __future__ import annotations

import os

from backend.rag.store import PolicyStore

_store: PolicyStore | None = None

FAST_EMBED_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
_TRUTHY = {"1", "true", "yes", "on"}


def get_policy_store() -> PolicyStore:
    global _store
    if _store is None:
        from backend.orchestrator.embedding_pipeline import (
            SentenceTransformerEmbedder,
        )

        explicit = os.environ.get("ACIRO_EMBED_MODEL")
        fast = os.environ.get("ACIRO_FAST_EMBED", "").lower() in _TRUTHY
        if explicit:
            embedder = SentenceTransformerEmbedder(explicit)
        elif fast:
            embedder = SentenceTransformerEmbedder(FAST_EMBED_MODEL)
        else:
            # Team default (bge-m3) — SentenceTransformerEmbedder's own default.
            embedder = SentenceTransformerEmbedder()
        _store = PolicyStore(embedder=embedder)
        # Register with the orchestrator so reasoning traces cite retrieved
        # playbook sections (page + score) instead of the static fallback.
        from backend.orchestrator import reasoning_trace

        reasoning_trace.set_policy_store(_store)
        # Incident traces are cached per corpus; invalidate so already-built
        # incidents rebuild with retrieved citations now that the store is live.
        from backend.orchestrator.engine import invalidate_detection_cache

        invalidate_detection_cache()
    return _store
