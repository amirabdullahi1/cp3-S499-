"""
Chaos Engine v2 (Sprint 3 §3.2) — Live Trigger Mechanism.

Regression test for the chaos-reseed split-brain bug (fixed in commit
d7c367c): engine.py previously read incidents from an in-process, cached
startup corpus, completely disconnected from the DuckDB raw_logs table the
live-trigger route (POST /api/chaos-engine/live-trigger) replaces. A fresh
seed therefore never changed what the Threat Map showed.

This exercises the same replace-then-invalidate path the route uses
(backend/api/routes/config.py::trigger_chaos_engine_v2), at the
Python/DuckDB level directly, so the regression is caught by the normal CI
suite. The only prior coverage, test_1_1_chaos_live_trigger in
backend/tests/demo/test_part1_technical.py, requires a live server and is
excluded from CI via `.gitlab-ci.yml`'s `--ignore=backend/tests/demo`.

Uses the same corpus size (10,000) and DuckDB replace-table mechanism the
live-trigger endpoint itself uses, per Sprint 3 spec 3.2 (Live Trigger
Mechanism, `LIVE_TRIGGER_EVENT_COUNT = 10_000` in config.py).
"""

from __future__ import annotations

from backend.chaos_engine.chaos_engine import generate_corpus
from backend.log_store import loader
from backend.orchestrator.engine import (
    _run_detection_pass,
    invalidate_detection_cache,
    list_incidents,
)

LIVE_TRIGGER_EVENT_COUNT = 10_000


def _reseed(corpus: list[dict]) -> set[str]:
    """Replace raw_logs with ``corpus`` and return the resulting incident ids.

    Mirrors what the live-trigger route does: replace the corpus, drop the
    stale detection cache, then run a detection pass. The pass is explicit
    because invalidate_detection_cache() only empties the cache — since
    detection became incremental, list_incidents() reads that cache and never
    recomputes, so reading straight after invalidating always yields nothing.
    """
    loader.replace_events(corpus)
    invalidate_detection_cache()
    _run_detection_pass()
    return {row["incident_id"] for row in list_incidents(limit=500)["incidents"]}


def test_live_reseed_changes_incident_set():
    """A fresh live-trigger re-seed must change the detected incident set.
    Relies on the module-level ``_seeded_corpus`` autouse fixture
    (conftest.py) to patch loader.DB_FILE to an isolated temp database."""
    corpus_a, *_ = generate_corpus(total_target=LIVE_TRIGGER_EVENT_COUNT, seed=111)
    ids_a = _reseed(corpus_a)
    assert ids_a, "expected at least one incident from seed 111's corpus"

    corpus_b, *_ = generate_corpus(total_target=LIVE_TRIGGER_EVENT_COUNT, seed=222)
    ids_b = _reseed(corpus_b)
    assert ids_b, "expected at least one incident from seed 222's corpus"

    assert ids_a != ids_b, (
        "SPLIT-BRAIN: re-seeding did not change the incident set — "
        "list_incidents() may be reading a stale/cached corpus instead of "
        "the freshly-replaced raw_logs table"
    )


def test_live_reseed_replaces_rather_than_appends():
    """The live-trigger route replaces raw_logs (CREATE OR REPLACE TABLE),
    it does not append. A second re-seed's incidents must not be a superset
    that also still contains the first corpus's incidents."""
    corpus_a, *_ = generate_corpus(total_target=LIVE_TRIGGER_EVENT_COUNT, seed=333)
    ids_a = _reseed(corpus_a)
    assert ids_a, "expected at least one incident from seed 333's corpus"

    corpus_b, *_ = generate_corpus(total_target=LIVE_TRIGGER_EVENT_COUNT, seed=444)
    ids_b = _reseed(corpus_b)
    assert ids_b, "expected at least one incident from seed 444's corpus"

    # A true replace means the old corpus's incidents are gone; an append
    # bug would leave them present alongside the new ones. The non-emptiness
    # assertions above matter: without them two empty sets would satisfy the
    # disjointness check and this test would pass without proving anything.
    assert not (ids_a & ids_b), (
        "re-seeding appears to APPEND rather than REPLACE the corpus: "
        f"incidents from the previous seed are still present: {ids_a & ids_b}"
    )
