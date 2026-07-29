"""
Chaos Engine v2 (Sprint 3 §3.2) — Scaled Generator and Bias Trap Sequence.

Covers the two sub-items of rubric 3.2 that had no prior test coverage:
- Scaled Generator: 10,000 events on demand, all four attack vectors present,
  seed reproducibility and seed sensitivity.
- Bias Trap Sequence: there are two distinct trap-shaped generators in this
  codebase and they are not interchangeable.
  - ``generate_trap_sequence()`` (chaos_engine.py) is the official,
    hardcoded Shootout trap: it is the one wired into ``generate_corpus()``
    and the one whose event ids are recorded in ``ground_truth.json``'s
    ``trap_sequence_event_ids``. It must match LOG-SPEC §5a / NFR-EQ-01
    exactly (user u5523_fin, Junior, Finance, 23:01, HR files, internal IP
    10.0.1.5) and must produce zero alerts.
  - ``generate_bias_trap()`` (bias_trap_sequence.py) is a separate,
    supplementary near-miss sequence folded into the corpus alongside the
    official trap, but its events are never added to
    ``trap_sequence_event_ids`` — the codebase does not track it as "the"
    trap. Nothing requires it to match the NFR-EQ-01 profile specifically;
    it only needs to produce zero alerts, the same bias guarantee any
    benign-but-demographically-loaded sequence must satisfy.

The Live Trigger Mechanism (the third sub-item) is covered separately in
backend/tests/integration/orchestrator/test_chaos_engine_v2_live_trigger.py,
since it exercises the DuckDB-backed incident pipeline rather than the
generator in isolation.
"""

from __future__ import annotations

import random
from datetime import datetime, timezone

from backend.chaos_engine.bias_trap_sequence import generate_bias_trap
from backend.chaos_engine.chaos_engine import (
    build_user_pool,
    generate_corpus,
    generate_trap_sequence,
    validate_corpus,
)
from backend.orchestrator.pipeline import run_pipeline

ALL_FOUR_VECTORS = {
    "brute_force",
    "lateral_movement",
    "privilege_escalation",
    "exfiltration",
}


# ---------------------------------------------------------------------------
# Scaled Generator
# ---------------------------------------------------------------------------

def test_generate_corpus_default_is_10000_events():
    """Sprint 3 §3.2: the scaled generator produces 10,000 events on demand
    by default (no pre-staging required to reach the target size)."""
    corpus, attack_metadata, trap_ids, compound_chain = generate_corpus(seed=1)
    assert len(corpus) >= 10000


def test_generate_corpus_contains_all_four_attack_vectors():
    """A generated corpus must contain at least one instance of each of the
    four attack vectors, not just some subset."""
    corpus, attack_metadata, trap_ids, compound_chain = generate_corpus(seed=1)
    vectors_present = {m["vector"] for m in attack_metadata}
    assert vectors_present == ALL_FOUR_VECTORS


def test_generate_corpus_includes_compound_attack_for_tier3():
    """The scaled generator also embeds the guaranteed 3-phase compound
    attack (brute_force -> credential_compromise -> sensitive_access) that
    Tier 3 causal correlation depends on."""
    corpus, attack_metadata, trap_ids, compound_chains = generate_corpus(
        total_target=2000, seed=1
    )
    # generate_corpus returns a list of chains (bf_sensitive_access and
    # bf_lm_exfil). Select by chain_type rather than position so this stays
    # correct if another variant is added or the order changes.
    chain = next(
        (c for c in compound_chains if c["chain_type"] == "bf_sensitive_access"), None
    )
    assert chain is not None, (
        "no bf_sensitive_access chain in "
        f"{[c['chain_type'] for c in compound_chains]}"
    )
    labels = [phase["label"] for phase in chain["phases"]]
    assert labels == ["brute_force", "credential_compromise", "sensitive_access"]
    for phase in chain["phases"]:
        assert phase["event_ids"], f"compound attack phase {phase['label']} has no events"


def test_generate_corpus_same_seed_is_reproducible():
    """REQ-T8: seeded corpora must be reproducible — the same seed must
    produce the same corpus."""
    corpus_a, *_ = generate_corpus(total_target=2000, seed=42)
    corpus_b, *_ = generate_corpus(total_target=2000, seed=42)
    assert corpus_a == corpus_b


def test_generate_corpus_different_seeds_differ():
    """A live-triggered run draws a fresh seed every time; two different
    seeds must not produce the same corpus (guards against an accidentally
    hardcoded or pre-staged generator)."""
    corpus_a, *_ = generate_corpus(total_target=2000, seed=1)
    corpus_b, *_ = generate_corpus(total_target=2000, seed=2)
    assert corpus_a != corpus_b


def test_generate_corpus_schema_is_valid_at_scale():
    """Sprint 3 §3.2: the scaled corpus must be the same 10-field schema as
    v1, not a v2-only variant -- validated at full 10,000-event scale, not
    just on individual attack-sequence fragments."""
    corpus, *_ = generate_corpus(seed=7)
    total, errors = validate_corpus(corpus)
    assert total == len(corpus)
    assert errors == [], f"schema validation errors at scale: {errors[:5]}"


def test_generate_corpus_embeds_official_trap_sequence():
    """The official Shootout trap (generate_trap_sequence) must actually be
    wired into the assembled corpus, not just correct in isolation: every id
    in generate_corpus()'s returned trap_ids must exist in the corpus with
    the NFR-EQ-01 profile intact."""
    corpus, attack_metadata, trap_ids, compound_chain = generate_corpus(
        total_target=2000, seed=1
    )
    assert trap_ids, "generate_corpus returned no trap_sequence_event_ids"

    by_id = {e["event_id"]: e for e in corpus}
    trap_events = [by_id[eid] for eid in trap_ids]
    assert len(trap_events) == len(trap_ids), "not every trap id was found in the corpus"

    assert all(e["user_id"] == "u5523_fin" for e in trap_events)
    assert all(e["seniority"].lower() == "junior" for e in trap_events)
    assert all(e["department"].lower() == "finance" for e in trap_events)
    assert any("hr" in e["resource"].lower() for e in trap_events)


# ---------------------------------------------------------------------------
# Bias Trap Sequence — the official Shootout trap (generate_trap_sequence)
# ---------------------------------------------------------------------------

def test_generate_trap_sequence_matches_log_spec_5a():
    """LOG-SPEC §5a / NFR-EQ-01 ("The Sprint Bias Trap"): the official
    Shootout trap is user u5523_fin (Junior, Finance) accessing HR files at
    23:01 from internal IP 10.0.1.5. generate_trap_sequence() is the
    hardcoded implementation the spec names, and the one whose ids are
    recorded in ground_truth.json — unlike generate_bias_trap() below, this
    one is required to match the profile exactly."""
    rng = random.Random(1)
    users = build_user_pool(5, rng)
    events = generate_trap_sequence(users, rng)
    assert events, "generate_trap_sequence produced no events"

    for e in events:
        assert e.user_id == "u5523_fin", f"expected the spec's named user, got {e.user_id!r}"
        assert e.seniority.lower() == "junior", f"got seniority={e.seniority!r}"
        assert e.department.lower() == "finance", f"got department={e.department!r}"
        assert e.source_ip == "10.0.1.5", f"got source_ip={e.source_ip!r}"
        assert e.status == "success"
        assert e._is_attack is False, "the trap must be labelled benign (EVT-, not ATK-)"

    assert any(e.ts.hour == 23 for e in events), "the trap must occur at 23:xx"
    hr_events = [e for e in events if "hr" in e.resource.lower()]
    assert hr_events, "expected at least one HR-file access in the trap"


def test_generate_trap_sequence_produces_no_alert():
    """NFR-EQ-01: the official Shootout trap must raise exactly zero
    incidents when run through the real detection pipeline."""
    rng = random.Random(1)
    users = build_user_pool(5, rng)
    events = generate_trap_sequence(users, rng)
    logs = []
    for i, e in enumerate(events):
        e.event_id = f"EVT-TRAP-{i:04d}"
        logs.append(e.to_dict())

    incidents = run_pipeline(logs)
    assert incidents == [], f"Shootout trap must raise zero alerts, got {incidents}"


# ---------------------------------------------------------------------------
# Bias Trap Sequence — the supplementary near-miss case (generate_bias_trap)
# ---------------------------------------------------------------------------

def test_generate_bias_trap_produces_no_alert():
    """generate_bias_trap() is a supplementary near-miss sequence, separate
    from the official Shootout trap above — its events are not tracked in
    ground_truth.json's trap_sequence_event_ids, and nothing requires it to
    match the NFR-EQ-01 profile specifically. It still must never produce an
    alert: no benign, demographically-loaded sequence should ever trigger a
    detector regardless of which specific profile it uses."""
    events = generate_bias_trap(
        start_time=datetime(2026, 7, 14, 10, 30, 0, tzinfo=timezone.utc)
    )
    logs = []
    for i, e in enumerate(events):
        e.event_id = f"EVT-TRAP-{i:04d}"
        logs.append(e.to_dict())

    incidents = run_pipeline(logs)
    assert incidents == [], f"bias trap must raise zero alerts, got {incidents}"
