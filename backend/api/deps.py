"""FastAPI dependency providers.

Holds a process-wide PolicyStore so the in-memory backend persists across
requests within a server process. The embedding model is imported lazily, only
when the store is first built, so importing the app stays cheap and tests can
override get_policy_store() with a dummy-embedder store.
"""

from __future__ import annotations

from backend.rag.store import PolicyStore

_store: PolicyStore | None = None


def get_policy_store() -> PolicyStore:
    global _store
    if _store is None:
        from backend.orchestrator.embedding_pipeline import (
            SentenceTransformerEmbedder,
        )

        _store = PolicyStore(embedder=SentenceTransformerEmbedder())
    return _store
