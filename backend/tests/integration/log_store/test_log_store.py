import duckdb
from backend.log_store.init_db import initialize_log_store, DB_FILE
import pytest
from unittest.mock import patch
from backend.chaos_engine.chaos_engine import generate_corpus
from backend.log_store.loader import insert_events

# Integration test verifying the full pipeline: 
# Chaos Engine: generate_corpus() -> loader.py: insert_events() -> DuckDB.

# def test_database_initialization():
#     """
#     Integration test verifying the full pipeline: 
#     Chaos Engine: generate_corpus() -> loader.py: insert_events() -> DuckDB.
#     """

#     initialize_log_store(force_regen=True)
#     assert DB_FILE.exists()

#     with duckdb.connect(str(DB_FILE)) as conn:
#         # Verify exact row count from Chaos Engine default
#         count = conn.execute("SELECT count(*) FROM raw_logs").fetchone()[0]
#         assert count == 2000

#         cols = {row[1] for row in conn.execute("PRAGMA table_info('raw_logs')").fetchall()}
#         assert {"event_id", "source_ip", "status", "action"}.issubset(cols)

#         atk_count = conn.execute("SELECT count(*) FROM raw_logs WHERE event_id LIKE 'ATK-%'").fetchone()[0]
#         assert atk_count > 0, "No attack events were ingested into DuckDB"

@pytest.fixture
def mock_db(tmp_path):
    """
    Redirects DB_FILE to a temporary path so tests
    never touch the real aciro.db.
    """
    mock_db_file = tmp_path / "test_aciro.db"
    with patch("backend.log_store.loader.DB_FILE", mock_db_file):
        yield mock_db_file


# def test_full_pipeline_initialization(mock_db):
#     """
#     Integration test verifying the full pipeline:
#     generate_corpus() -> insert_events() -> DuckDB.
#     """
#     corpus, _attack_metadata, _trap_ids, _compound = generate_corpus(total_target=2000, seed=42)
#     result = insert_events(corpus)

#     # Verify insert_events() return counts
#     assert result["events_received"] == 2000
#     assert result["events_stored"] == 2000
#     assert result["events_rejected"] == 0
#     assert result["rejection_reasons"] is None

#     # Verify DB state directly
#     with duckdb.connect(mock_db.as_posix()) as conn:
#         count = conn.execute("SELECT COUNT(*) FROM raw_logs").fetchone()[0]
#         assert count == 2000

#         cols = {row[1] for row in conn.execute("PRAGMA table_info('raw_logs')").fetchall()}
#         assert {"event_id", "source_ip", "status", "action"}.issubset(cols)


def test_full_pipeline_no_duplicate_event_ids(mock_db):
    """
    Verifies that all event_ids in the corpus are unique after ingestion.
    """
    corpus, _attack_metadata, _trap_ids, _compound = generate_corpus(total_target=2000, seed=42)
    insert_events(corpus)

    with duckdb.connect(mock_db.as_posix()) as conn:
        total = conn.execute("SELECT COUNT(*) FROM raw_logs").fetchone()[0]
        distinct = conn.execute("SELECT COUNT(DISTINCT event_id) FROM raw_logs").fetchone()[0]
        assert total == distinct, "Duplicate event_ids found in raw_logs"


# def test_full_pipeline_repeated_ingestion(mock_db):
#     """
#     Verifies that re-ingesting the same corpus doesn't duplicate events
#     due to PRIMARY KEY constraint on event_id.
#     """
#     corpus, _attack_metadata, _trap_ids, _compound = generate_corpus(total_target=2000, seed=42)
#     insert_events(corpus)
#     result = insert_events(corpus)

#     # All events rejected on second ingestion
#     assert result["events_stored"] == 0
#     assert result["events_rejected"] == 2000

#     # DB still has exactly 2000 events
#     with duckdb.connect(mock_db.as_posix()) as conn:
#         count = conn.execute("SELECT COUNT(*) FROM raw_logs").fetchone()[0]
#         assert count == 2000