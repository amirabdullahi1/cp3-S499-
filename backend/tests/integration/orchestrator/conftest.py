"""Fixtures for orchestrator integration tests.

list_incidents()/get_incident_trace() read the reasoning engine's view of the
DuckDB raw_logs table (backend/log_store/loader.py) -- the same table the
/chaos-engine routes and /events/query read. These tests exercise that path
directly, in-process, so each test gets its own disposable DB seeded with a
known corpus rather than touching the real backend/log_store/aciro.db.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from backend.chaos_engine.chaos_engine import generate_corpus
from backend.log_store import loader
from backend.orchestrator.engine import invalidate_detection_cache, _run_detection_pass

# Matches the old loader_S1 CORPUS_SEED/CORPUS_SIZE this suite was written
# against: small enough to be fast, large enough to guarantee at least one
# instance of every attack vector (see chaos_engine.generate_corpus's
# max(4, total_target // 500)-style instance counts).
_TEST_SEED = 42
_TEST_CORPUS_SIZE = 2000


@pytest.fixture(autouse=True)
def _seeded_corpus(tmp_path):
    db_file = tmp_path / "test_aciro.db"
    corpus, _meta, _trap_ids, _compound = generate_corpus(total_target=_TEST_CORPUS_SIZE, seed=_TEST_SEED)

    with patch.object(loader, "DB_FILE", db_file):
        loader.replace_events(corpus)  # also clears get_corpus/get_event_index caches
        invalidate_detection_cache()
        _run_detection_pass()  # populate cache synchronously for tests
        yield

    loader.get_corpus.cache_clear()
    loader.get_event_index.cache_clear()
    invalidate_detection_cache()
