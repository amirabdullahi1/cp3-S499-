"""
Session-scoped fixtures for API route integration tests.

Seeds aciro.db and clears the detection cache before any test runs, so
endpoints that read from detected_incidents return real data.
"""
import pytest

from backend.log_store.init_db import initialize_log_store
from backend.orchestrator.engine import invalidate_detection_cache, _run_detection_pass


@pytest.fixture(autouse=True, scope="session")
def _seed_db_and_clear_cache():
    """Seed aciro.db with generated events and force a fresh detection pass."""
    initialize_log_store(force_regen=True)
    invalidate_detection_cache()
    _run_detection_pass()  # populate cache synchronously for tests
