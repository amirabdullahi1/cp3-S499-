"""
In-memory log corpus for Sprint 1.

The detectors and reasoning engine operate on a list of log-event dicts. Until a
persistent log store / database is wired in, we generate a deterministic corpus
from the chaos engine at process start and cache it. A fixed seed makes incident
ids stable within (and across) runs, so ``GET /incidents/{id}/trace`` lookups
resolve reliably.
"""

from functools import lru_cache
from typing import Any

from backend.chaos_engine.chaos_engine import generate_corpus

# Deterministic corpus so incident ids are stable across requests/restarts.
CORPUS_SEED = 42
CORPUS_SIZE = 2000


@lru_cache(maxsize=1)
def get_corpus() -> list[dict[str, Any]]:
    """Return the cached log-event corpus (generated once per process)."""
    corpus, _attack_metadata, _trap_ids = generate_corpus(
        total_target=CORPUS_SIZE, seed=CORPUS_SEED
    )
    return corpus


@lru_cache(maxsize=1)
def get_event_index() -> dict[str, dict[str, Any]]:
    """Return a mapping of event_id -> event dict for fast IoC enrichment."""
    return {event["event_id"]: event for event in get_corpus()}
