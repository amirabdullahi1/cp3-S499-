import duckdb
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.api.routes.config import DB_FILE
from backend.log_store.init_db import initialize_log_store

client = TestClient(app)

def test_chaos_engine_api_integration():
    """
    True integration test for the /chaos-engine endpoint.
    It hits the actual route (no mocks), generates a small event set,
    and verifies that the DuckDB database is correctly updated.
    Restores the database to 2000 events afterwards.
    """
    try:
        # Send a request with a tiny event_set_size to keep the test fast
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
        
        # Verify the database exists and has exactly 50 rows
        assert DB_FILE.exists()
        
        with duckdb.connect(str(DB_FILE)) as conn:
            count = conn.execute("SELECT count(*) FROM raw_logs").fetchone()[0]
            # chaos_engine.py enforces minimum attack sequences (e.g. max(4, total//500)) 
            # which produce ~150 events even if 50 is requested.
            assert 100 < count < 300, f"Expected ~152 logs, found {count}"
            
            # Verify schema is intact
            cols = {row[1] for row in conn.execute("PRAGMA table_info('raw_logs')").fetchall()}
            assert {"event_id", "source_ip", "status", "action"}.issubset(cols)
            
    finally:
        # Teardown: Restore the database to its standard 2000 events
        # so this test doesn't break other integration tests that expect 2000 rows
        initialize_log_store(force_regen=True)


from backend.orchestrator.engine import get_confidence_threshold, set_confidence_threshold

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
        
        # Verify the engine's state changed
        assert get_confidence_threshold() == 0.85
    finally:
        set_confidence_threshold(original)
