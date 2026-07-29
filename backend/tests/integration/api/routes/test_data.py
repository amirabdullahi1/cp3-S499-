from fastapi.testclient import TestClient

from backend.api.main import app
from backend.log_store.init_db import initialize_log_store
from backend.orchestrator.engine import _run_detection_pass, invalidate_detection_cache

client = TestClient(app)

def test_incidents_api_integration():
    """
    Hit the real /api/incidents endpoint and ensure it works end-to-end
    with the initialized DuckDB database.
    """
    # Ensure DB is populated
    initialize_log_store(force_regen=False)

    # GET /incidents only reads _incidents_cache; it never computes. In
    # production the config routes populate that cache by scheduling
    # _run_detection_pass() as a BackgroundTask after ingestion, so drive
    # the same entry point here rather than relying on a lazy recompute
    # (which list_incidents() has not done since the cache became incremental).
    invalidate_detection_cache()
    _run_detection_pass()

    response = client.get("/api/incidents?limit=10")
    assert response.status_code == 200
    
    data = response.json()
    assert "incidents" in data
    assert "total_count" in data
    
    # Verify the structure matches the schema
    incidents = data["incidents"]
    assert len(incidents) > 0
    first = incidents[0]
    
    assert "incident_id" in first
    assert "attack_type" in first
    assert "severity" in first
    
    # Use the real incident_id to test the trace endpoint
    incident_id = first["incident_id"]
    
    trace_response = client.get(f"/api/incidents/{incident_id}/trace")
    assert trace_response.status_code == 200
    
    trace_data = trace_response.json()
    assert trace_data["incident_id"] == incident_id
    assert "triggering_iocs" in trace_data
    assert "playbook_citation" in trace_data
