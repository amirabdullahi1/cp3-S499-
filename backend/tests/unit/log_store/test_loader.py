import duckdb
import pytest
from unittest.mock import patch
from backend.log_store.loader import insert_events

# Test insert_events from loader.py, which is used by the /logs/load endpoint and the /chaos-engine endpoint.
# Tests ensure that valid events are stored, invalid events are rejected (check with validation logic), and counts are accurate.

VALID_EVENT = {
    "event_id": "EVT-00214",
    "timestamp": "2026-07-14T00:00:16Z",
    "source_ip": "10.0.3.93",
    "user_id": "u1366_hr",
    "department": "Human Resources",
    "seniority": "senior",
    "action": "login",
    "resource": "/var/log/system.log",
    "status": "success",
    "session_id": "b3705463"
}

VALID_EVENT_2 = {
    "event_id": "EVT-00213",
    "timestamp": "2026-07-14T21:28:27Z",
    "source_ip": "10.0.4.36",
    "user_id": "u9846_eng",
    "department": "Engineering",
    "seniority": "senior",
    "action": "file_access",
    "resource": "/var/log/system.log",
    "status": "success",
    "session_id": "36bcf8cd"
}


@pytest.fixture
def mock_db(tmp_path):
    """
    Redirects DB_FILE to a temporary path so tests
    never touch the real aciro.db.
    """
    mock_db_file = tmp_path / "test_aciro.db"
    with patch("backend.log_store.loader.DB_FILE", mock_db_file):
        yield mock_db_file


def test_insert_events_success(mock_db):
    """Valid events are inserted and counts are correct."""
    result = insert_events([VALID_EVENT, VALID_EVENT_2])

    assert result["events_received"] == 2
    assert result["events_stored"] == 2
    assert result["events_rejected"] == 0
    assert result["corpus_size"] == 2
    assert result["rejection_reasons"] is None
    assert result["load_id"] is not None

    # Verify events are actually in DuckDB
    with duckdb.connect(mock_db.as_posix()) as conn:
        count = conn.execute("SELECT COUNT(*) FROM raw_logs").fetchone()[0]
        assert count == 2


def test_insert_events_duplicate_event_id(mock_db):
    """Duplicate event_id is rejected due to PRIMARY KEY constraint."""
    insert_events([VALID_EVENT])
    result = insert_events([VALID_EVENT])

    assert result["events_received"] == 1
    assert result["events_stored"] == 0
    assert result["events_rejected"] == 1
    assert result["rejection_reasons"] is not None
    assert result["rejection_reasons"][0]["event_id"] == "EVT-00214"


def test_insert_events_missing_fields(mock_db):
    """Events missing required fields are rejected with reasons."""
    invalid_event = VALID_EVENT.copy()
    del invalid_event["user_id"]
    del invalid_event["source_ip"]

    result = insert_events([invalid_event])

    assert result["events_received"] == 1
    assert result["events_stored"] == 0
    assert result["events_rejected"] == 1
    assert result["rejection_reasons"] is not None
    assert "Missing required fields" in result["rejection_reasons"][0]["reason"]


def test_insert_events_partial_batch(mock_db):
    """Valid events in a mixed batch are stored, invalid ones rejected."""
    invalid_event = VALID_EVENT_2.copy()
    del invalid_event["session_id"]

    result = insert_events([VALID_EVENT, invalid_event])

    assert result["events_received"] == 2
    assert result["events_stored"] == 1
    assert result["events_rejected"] == 1
    assert result["corpus_size"] == 1


def test_insert_events_empty_batch(mock_db):
    """Empty batch returns zeroed counts."""
    result = insert_events([])

    assert result["events_received"] == 0
    assert result["events_stored"] == 0
    assert result["events_rejected"] == 0
    assert result["corpus_size"] == 0
    assert result["rejection_reasons"] is None