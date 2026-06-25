import duckdb
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.api.routes.config import DB_FILE
from backend.chaos_engine.chaos_engine import generate_corpus
from backend.log_store.loader import insert_events
from backend.orchestrator.engine import get_confidence_threshold, set_confidence_threshold

client = TestClient(app)


def teardown_db():
    """Restore the database to its standard 2000 events."""
    with duckdb.connect(DB_FILE.as_posix()) as conn:
        conn.execute("DROP TABLE IF EXISTS raw_logs")
    corpus, _attack_metadata, _trap_ids = generate_corpus(total_target=2000, seed=42)
    insert_events(corpus)


def test_chaos_engine_api_integration():
    """
    True integration test for the /chaos-engine endpoint.
    Restores the database to 2000 events afterwards.
    """
    try:
        with duckdb.connect(DB_FILE.as_posix()) as conn:
            conn.execute("DROP TABLE IF EXISTS raw_logs")

        response = client.post(
            "/api/chaos-engine",
            json={
                "configuration": "integration-test",
                "seed": "999",
                "event_set_size": "50"
            }
        )

        assert response.status_code == 200, response.text
        assert response.json()["status"] == "success"
        assert DB_FILE.exists()

        with duckdb.connect(DB_FILE.as_posix()) as conn:
            count = conn.execute("SELECT count(*) FROM raw_logs").fetchone()[0]
            assert count > 0, f"Expected logs after chaos engine run, found {count}"

            cols = {row[1] for row in conn.execute("PRAGMA table_info('raw_logs')").fetchall()}
            assert {"event_id", "source_ip", "status", "action"}.issubset(cols)

    finally:
        teardown_db()


def test_configure_detectors_integration():
    """
    True integration test for the /detectors endpoint.
    Verifies that posting a new confidence threshold actually updates the engine's internal state.
    """
    original = get_confidence_threshold()
    try:
        response = client.post(
            "/api/detectors",
            json={"confidence_threshold": 0.85}
        )
        assert response.status_code == 200
        assert response.json()["status"] == "success"

        assert get_confidence_threshold() == 0.85
    finally:
        set_confidence_threshold(original)


def test_logs_load_api_integration():
    """
    True integration test for the POST /api/logs/load endpoint.
    HTTP -> /api/logs/load -> DuckDB
    """
    import json
    import io
    try:
        events = [
            {
                "event_id": "EVT-99991",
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
        ]
        jsonl_content = "\n".join(json.dumps(e) for e in events).encode()

        response = client.post(
            "/api/logs/load",
            files={"file": ("test_logs.jsonl", io.BytesIO(jsonl_content), "application/jsonl")}
        )

        assert response.status_code == 200, response.text
        assert response.json()["status"] == "success"

    finally:
        teardown_db()
