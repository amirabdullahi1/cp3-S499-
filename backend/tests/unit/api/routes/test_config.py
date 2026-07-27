import subprocess
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

from backend.api.main import app

with patch("backend.api.main.generate_corpus", return_value=([], [], [])):
    client = TestClient(app)

@patch("backend.api.routes.config.duckdb.connect")
@patch("backend.api.routes.config.subprocess.run")
def test_configure_chaos_engine_success(mock_run, mock_connect):
    mock_conn = MagicMock()
    mock_connect.return_value = mock_conn
    
    response = client.post(
        "/api/chaos-engine",
        json={
            "configuration": "default",
            "seed": "123",
            "event_set_size": "500"
        }
    )
    
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "success"
    assert "seed=123" in response.json()["message"]
    assert "count=500" in response.json()["message"]
    
    assert mock_run.called
    args = mock_run.call_args[0][0]
    assert "--seed" in args
    assert "123" in args
    assert "--count" in args
    assert "500" in args

    assert mock_connect.called
    assert mock_conn.execute.called

@patch("backend.api.routes.config.subprocess.run")
def test_configure_chaos_engine_subprocess_error(mock_run):
    mock_run.side_effect = subprocess.CalledProcessError(1, "chaos_engine.py", stderr="Simulated chaos error")
    
    response = client.post(
        "/api/chaos-engine",
        json={
            "configuration": "default",
            "seed": "123",
            "event_set_size": "500"
        }
    )
    
    assert response.status_code == 422
    assert "Failed to run chaos engine" in response.json()["detail"]
    assert "Simulated chaos error" in response.json()["detail"]

@patch("backend.api.routes.config.duckdb.connect")
@patch("backend.api.routes.config.subprocess.run")
def test_configure_chaos_engine_default_values(mock_run, mock_connect):
    mock_conn = MagicMock()
    mock_connect.return_value = mock_conn
    
    response = client.post(
        "/api/chaos-engine",
        json={
            "configuration": "default",
            "seed": "invalid",
            "event_set_size": ""
        }
    )
    
    assert response.status_code == 200, response.text
    # Should fall back to seed 42 and count 10000
    assert "seed=42" in response.json()["message"]
    assert "count=10000" in response.json()["message"]
    
    args = mock_run.call_args[0][0]
    assert "42" in args
    assert "10000" in args


@patch("backend.api.routes.config.set_confidence_threshold")
def test_configure_detectors_success(mock_set_threshold):
    response = client.post(
        "/api/detectors",
        json={"confidence_threshold": 0.8}
    )
    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert "0.8" in response.json()["message"]
    mock_set_threshold.assert_called_once_with(0.8)


def test_configure_detectors_validation_error():
    # Out of bounds (> 1.0)
    response = client.post(
        "/api/detectors",
        json={"confidence_threshold": 1.5}
    )
    assert response.status_code == 422
    
    # Invalid type
    response = client.post(
        "/api/detectors",
        json={"confidence_threshold": "high"}
    )
    assert response.status_code == 422
