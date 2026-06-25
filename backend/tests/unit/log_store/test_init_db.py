import json
import pytest
from unittest.mock import patch

from backend.log_store.init_db import initialize_log_store

VALID_EVENT = {
    "timestamp": "2026-07-14T00:00:00Z",
    "event_id": "EVT-00001",
    "source_ip": "10.0.1.2",
    "user_id": "u0001_fin",
    "department": "Finance",
    "seniority": "junior",
    "action": "login",
    "resource": "/auth/login",
    "status": "success",
    "session_id": "sess_1234abcd"
}

@pytest.fixture
def mock_db_paths(tmp_path):
    """
    Fixture to mock DB_FILE and LOGS_JSONL paths in init_db
    so we don't overwrite the real database.
    """
    mock_logs = tmp_path / "logs.jsonl"
    mock_db = tmp_path / "aciro.db"
    
    with patch("backend.log_store.init_db.LOGS_JSONL", mock_logs), \
         patch("backend.log_store.init_db.DB_FILE", mock_db):
        yield mock_logs, mock_db

@patch("backend.log_store.init_db.subprocess.run")
def test_initialize_log_store_success(mock_run, mock_db_paths):
    mock_logs, mock_db = mock_db_paths
    
    # Create valid dummy logs
    with open(mock_logs, "w") as f:
        f.write(json.dumps(VALID_EVENT) + "\n")
        
    # Run with force_regen=False
    initialize_log_store(force_regen=False)
    
    # Subprocess shouldn't run since file exists and force_regen is False
    assert not mock_run.called
    
    # DB file should be created
    assert mock_db.exists()

@patch("backend.log_store.init_db.subprocess.run")
def test_initialize_log_store_force_regen(mock_run, mock_db_paths):
    mock_logs, mock_db = mock_db_paths
    
    # Create valid dummy logs
    with open(mock_logs, "w") as f:
        f.write(json.dumps(VALID_EVENT) + "\n")
        
    # Run with force_regen=True
    initialize_log_store(force_regen=True)
    
    # Subprocess SHOULD run because force_regen is True
    assert mock_run.called

@patch("backend.log_store.init_db.subprocess.run")
def test_initialize_log_store_missing_file_runs_engine(mock_run, mock_db_paths):
    mock_logs, mock_db = mock_db_paths
    
    # Do NOT create mock_logs. File is missing.
    
    # We must mock the subprocess to actually create the file so the rest of the function succeeds
    def side_effect(*args, **kwargs):
        with open(mock_logs, "w") as f:
            f.write(json.dumps(VALID_EVENT) + "\n")
            
    mock_run.side_effect = side_effect
    
    initialize_log_store(force_regen=False)
    
    # Subprocess SHOULD run because file is missing
    assert mock_run.called

@patch("backend.log_store.init_db.subprocess.run")
def test_initialize_log_store_schema_validation_failure(mock_run, mock_db_paths, capsys):
    mock_logs, mock_db = mock_db_paths
    
    # Create invalid dummy logs (missing user_id)
    invalid_event = VALID_EVENT.copy()
    del invalid_event["user_id"]
    
    with open(mock_logs, "w") as f:
        f.write(json.dumps(invalid_event) + "\n")
        
    # Run initialize_log_store (it suppresses the ValueError and prints to stdout)
    initialize_log_store(force_regen=False)
    
    captured = capsys.readouterr()
    assert "Error during ingestion: Schema validation failed!" in captured.out
    assert "'user_id'" in captured.out
