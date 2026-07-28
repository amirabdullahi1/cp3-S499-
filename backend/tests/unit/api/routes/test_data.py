from unittest.mock import patch
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.api.routes.data import BIAS_PROXY_LIST

# We patch initialize_log_store globally for unit tests so the app doesn't try to build the DB
with patch("backend.api.main.generate_corpus", return_value=([], [], [], {})):
    client = TestClient(app)


@patch("backend.api.routes.data.list_incidents")
def test_list_incidents(mock_list):
    mock_list.return_value = {
        "incidents": [
            {
                "incident_id": "INC-1",
                "attack_type": "brute_force_authentication",
                "severity": "high",
                "detected_at": "2026-06-24T10:00:00Z",
                "source_ip": "1.2.3.4",
                "target_user": "alice",
                "summary": "Brute force attack detected",
                "status": "open"
            }
        ],
        "total_count": 1,
        "limit": 50,
        "offset": 0
    }
    
    response = client.get("/api/incidents?limit=50&offset=0")
    assert response.status_code == 200
    data = response.json()
    assert data["total_count"] == 1
    assert data["incidents"][0]["incident_id"] == "INC-1"
    mock_list.assert_called_once_with(limit=50, offset=0, attack_type=None, severity=None)


@patch("backend.api.routes.data.get_incident_trace")
def test_get_trace(mock_get_trace):
    mock_get_trace.return_value = {
        "incident_id": "INC-1",
        "detected_at": "2026-06-24T10:00:00Z",
        "attack_type": "brute_force_authentication",
        "triggering_iocs": [],
        "playbook_citation": {
            "section": "1.1",
            "title": "Brute Force",
            "page": 1,
            "url": "http://example.com"
        },
        "recommended_action": "BLOCK_IP",
        "confidence": 0.95,
        "plain_language_summary": "Summary",
        "bias_check_passed": True,
        "contextual_metadata": {
            "target_user_department": "Engineering",
            "target_user_seniority": "Senior",
            "note": "None"
        }
    }
    
    response = client.get("/api/incidents/INC-1/trace")
    assert response.status_code == 200
    assert response.json()["incident_id"] == "INC-1"
    mock_get_trace.assert_called_once_with("INC-1", include_context=True)


@patch("backend.api.routes.data.get_incident_trace")
def test_get_trace_404(mock_get_trace):
    mock_get_trace.return_value = None
    
    response = client.get("/api/incidents/UNKNOWN/trace")
    assert response.status_code == 404
    assert response.json()["detail"] == "Incident UNKNOWN not found"


def test_bias_proxy_list():
    response = client.get("/api/bias-proxy-list")
    assert response.status_code == 200
    assert response.json() == BIAS_PROXY_LIST
