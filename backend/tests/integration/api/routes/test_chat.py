"""Integration test for POST /api/query -- the tool-using agent over the real
DuckDB corpus (SRS 2.4 / 2.5)."""

from fastapi.testclient import TestClient

from backend.api.main import app
from backend.log_store.init_db import initialize_log_store

client = TestClient(app)


def test_query_endpoint_contract():
    initialize_log_store(force_regen=False)

    response = client.post("/api/query", json={"text": "any brute force attacks?"})
    assert response.status_code == 200

    data = response.json()
    # QueryResponse contract (SRS 3.1 / 2.5 OpenAPI schema).
    assert set(data) >= {"summary", "matched_events", "playbook_section"}
    assert isinstance(data["summary"], str) and data["summary"]

    # A brute-force query should detect the seeded attack and cite the playbook.
    assert data["playbook_section"] is not None
    assert data["matched_events"], "expected matched log lines for a detected attack"

    for event in data["matched_events"]:
        assert set(event) == {"event_id", "timestamp", "source_ip", "user_id"}
        # Bias barrier: department suffix stripped from user ids at the boundary.
        assert "_" not in event["user_id"]


def test_query_endpoint_bias_query():
    initialize_log_store(force_regen=False)
    response = client.post(
        "/api/query",
        json={"text": "what login activity happened in the finance department?"},
    )
    assert response.status_code == 200
    # The demographic term must not crash the agent and must be acknowledged as
    # excluded rather than used as a filter.
    assert "department" in response.json()["summary"].lower()
