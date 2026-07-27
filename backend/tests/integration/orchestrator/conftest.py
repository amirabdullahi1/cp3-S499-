"""
Session-scoped fixtures for orchestrator integration tests.

Ensures raw_logs is populated and the detection cache is cleared before any
test in this directory runs, so list_incidents() performs a real detection pass.
"""
import pytest

from backend.log_store.init_db import initialize_log_store
from backend.orchestrator.engine import invalidate_detection_cache


@pytest.fixture(autouse=True, scope="session")
def _seed_db_and_clear_cache():
    """Seed aciro.db with generated events and force a fresh detection pass."""
    initialize_log_store(force_regen=True)
    invalidate_detection_cache()
