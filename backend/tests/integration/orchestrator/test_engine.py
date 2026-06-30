"""
Reasoning-engine integration tests over the generated corpus.

Covers the data behind GET /incidents and GET /incidents/{id}/trace, plus the
confidence-threshold gate behind POST /detectors.
"""

import pytest

from backend.orchestrator.engine import (
    get_confidence_threshold,
    get_incident_trace,
    list_incidents,
    set_confidence_threshold,
)


@pytest.fixture(autouse=True)
def _reset_threshold():
    """Keep the global threshold isolated between tests."""
    original = get_confidence_threshold()
    set_confidence_threshold(0.0)
    yield
    set_confidence_threshold(original)


def test_listing_returns_both_attack_vectors() -> None:
    resp = list_incidents()
    assert resp["total_count"] == len(resp["incidents"])
    assert resp["total_count"] > 0

    types = {row["attack_type"] for row in resp["incidents"]}
    assert "brute_force_authentication" in types
    assert "privilege_escalation" in types


def test_incident_ids_are_unique() -> None:
    # Regression: an IP attacking in two separate windows must not collide.
    rows = list_incidents(limit=500)["incidents"]
    ids = [row["incident_id"] for row in rows]
    assert len(ids) == len(set(ids))


def test_listing_rows_have_required_fields() -> None:
    row = list_incidents()["incidents"][0]
    for field in (
        "incident_id", "attack_type", "severity", "detected_at",
        "source_ip", "target_user", "summary", "status",
    ):
        assert row[field], f"missing/empty field: {field}"


def test_attack_type_filter() -> None:
    resp = list_incidents(attack_type="privilege_escalation")
    assert resp["total_count"] > 0
    assert all(
        row["attack_type"] == "privilege_escalation" for row in resp["incidents"]
    )


def test_pagination() -> None:
    full = list_incidents(limit=500)["incidents"]
    assert len(full) >= 2
    page = list_incidents(limit=1, offset=1)
    assert page["incidents"][0]["incident_id"] == full[1]["incident_id"]
    assert page["total_count"] == len(full)


def test_trace_lookup_matches_listing() -> None:
    row = list_incidents()["incidents"][0]
    trace = get_incident_trace(row["incident_id"])
    assert trace is not None
    assert trace["incident_id"] == row["incident_id"]
    assert trace["attack_type"] == row["attack_type"]
    # Every triggering IoC is a fully-formed object.
    assert trace["triggering_iocs"]
    for ioc in trace["triggering_iocs"]:
        assert ioc["event_id"] and ioc["field"] and ioc["timestamp"]
    assert trace["playbook_citation"]["section"]
    assert trace["contextual_metadata"]["target_user_department"]


def test_trace_unknown_incident_returns_none() -> None:
    assert get_incident_trace("INC-nope-does-not-exist") is None


def test_include_context_false_drops_metadata() -> None:
    row = list_incidents()["incidents"][0]
    trace = get_incident_trace(row["incident_id"], include_context=False)
    assert trace is not None
    assert trace["contextual_metadata"] == {}


def test_confidence_threshold_gates_incidents() -> None:
    assert list_incidents()["total_count"] > 0
    set_confidence_threshold(0.99)  # above the detectors' 0.95
    assert list_incidents()["total_count"] == 0
    # Traces are gated too.
    set_confidence_threshold(0.0)
    row = list_incidents()["incidents"][0]
    set_confidence_threshold(0.99)
    assert get_incident_trace(row["incident_id"]) is None
