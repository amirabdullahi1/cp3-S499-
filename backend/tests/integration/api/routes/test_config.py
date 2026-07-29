import duckdb
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.api.routes.config import DB_FILE, LOGS_JSONL
from backend.log_store.init_db import initialize_log_store
from backend.orchestrator.engine import get_confidence_threshold, invalidate_detection_cache, set_confidence_threshold

client = TestClient(app)

# Both endpoints under test overwrite the repo's pinned corpus files
# (logs.jsonl, and the chaos engine also rewrites ground_truth.json), not just
# the database. Snapshot them before any test runs so teardown can put back the
# exact checked-in bytes — regenerating with the same seed is not equivalent
# once the generator changes.
GROUND_TRUTH = LOGS_JSONL.parent / "ground_truth.json"
_LOGS_SNAPSHOT = LOGS_JSONL.read_bytes() if LOGS_JSONL.exists() else None
_TRUTH_SNAPSHOT = GROUND_TRUTH.read_bytes() if GROUND_TRUTH.exists() else None


def teardown_db():
    """Restore the corpus files to their pre-test content and re-ingest, so
    later tests (and the working tree) see the standard corpus."""
    if _LOGS_SNAPSHOT is not None:
        LOGS_JSONL.write_bytes(_LOGS_SNAPSHOT)
    if _TRUTH_SNAPSHOT is not None:
        GROUND_TRUTH.write_bytes(_TRUTH_SNAPSHOT)
    initialize_log_store(force_regen=_LOGS_SNAPSHOT is None)
    invalidate_detection_cache()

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


def test_chaos_engine_live_trigger_api_integration():
    """
    True integration test for POST /api/chaos-engine/live-trigger (Sprint 3
    Chaos Engine v2, Live Trigger Mechanism). Unlike /api/chaos-engine, this
    endpoint takes no request body at all -- the seed is drawn server-side
    on every call so a run can never be pre-staged. Calls it twice and
    asserts: 10,000+ events each time, a different seed each time, and that
    the second call REPLACES rather than appends to raw_logs (regression
    guard for the chaos-reseed split-brain class of bug).
    """
    try:
        response1 = client.post("/api/chaos-engine/live-trigger")
        assert response1.status_code == 200, response1.text
        body1 = response1.json()
        assert body1["status"] == "success"
        assert body1["event_count"] >= 10000
        seed1 = body1["seed"]

        with duckdb.connect(DB_FILE.as_posix()) as conn:
            count1 = conn.execute("SELECT count(*) FROM raw_logs").fetchone()[0]
        assert count1 >= 10000

        response2 = client.post("/api/chaos-engine/live-trigger")
        assert response2.status_code == 200, response2.text
        body2 = response2.json()
        seed2 = body2["seed"]

        assert seed1 != seed2, "two live-trigger calls drew the same seed -- not truly live"

        with duckdb.connect(DB_FILE.as_posix()) as conn:
            count2 = conn.execute("SELECT count(*) FROM raw_logs").fetchone()[0]
        # A true replace keeps the table at ~10k; an append bug would show ~20k.
        assert count2 < 15000, (
            f"raw_logs has {count2} rows after a second live-trigger call -- "
            "looks like an append instead of a replace"
        )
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


def test_logs_load_schema_compliance_four_events():
    base = {
        "timestamp": "2026-07-14T02:11:03Z",
        "event_id": "EVT-91300",
        "source_ip": "10.0.2.18",
        "user_id": "u0012_fin",
        "department": "Finance",
        "seniority": "junior",
        "action": "login",
        "resource": "/auth/login",
        "status": "success",
        "session_id": "sess_a3f9b2c1",
    }
    try:
        # 1. Valid event -> accepted and stored.
        r = client.post("/api/logs/load", json={"events": [base]})
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["events_stored"] == 1
        assert body["events_rejected"] == 0

        # 2. Invalid dept abbrev in user_id (u0012_finance) -> rejected.
        r = client.post(
            "/api/logs/load",
            json={"events": [{**base, "event_id": "EVT-91301", "user_id": "u0012_finance"}]},
        )
        assert r.status_code == 422, r.text
        assert "abbrev" in str(r.json()["detail"])

        # 3. Wrong-case status -> rejected (enum is exact-match per LOG-SPEC).
        r = client.post(
            "/api/logs/load",
            json={"events": [{**base, "event_id": "EVT-91302", "status": "SUCCESS"}]},
        )
        assert r.status_code == 422, r.text

        # 4. event_id missing ATK-/EVT- prefix -> rejected.
        r = client.post(
            "/api/logs/load",
            json={"events": [{**base, "event_id": "0042"}]},
        )
        assert r.status_code == 422, r.text
        assert "prefix" in str(r.json()["detail"])
    finally:
        teardown_db()


def test_logs_load_json_mixed_batch_partial_reject():
    """A batch mixing valid and malformed events stores the valid ones and
    reports per-event rejection reasons (LogLoadingResponse contract)."""
    base = {
        "timestamp": "2026-07-14T02:11:03Z",
        "event_id": "EVT-91310",
        "source_ip": "10.0.2.18",
        "user_id": "u0012_fin",
        "department": "Finance",
        "seniority": "junior",
        "action": "login",
        "resource": "/auth/login",
        "status": "success",
        "session_id": "sess_a3f9b2c1",
    }
    bad = {**base, "event_id": "0042"}
    try:
        r = client.post("/api/logs/load", json={"events": [base, bad]})
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["events_received"] == 2
        assert body["events_stored"] == 1
        assert body["events_rejected"] == 1
        assert body["rejection_reasons"] and "prefix" in body["rejection_reasons"][0]["reason"]
    finally:
        teardown_db()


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
