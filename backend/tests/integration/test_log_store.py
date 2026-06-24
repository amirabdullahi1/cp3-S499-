import duckdb
from backend.log_store.init_db import initialize_log_store, DB_FILE

def test_database_initialization():
    """
    Integration test verifying the full pipeline: 
    Chaos Engine -> DuckDB Ingestion -> Analytical Query.
    """

    initialize_log_store(force_regen=True)
    assert DB_FILE.exists()

    with duckdb.connect(str(DB_FILE)) as conn:
        # Verify exact row count from Chaos Engine default
        count = conn.execute("SELECT count(*) FROM raw_logs").fetchone()[0]
        assert count == 2000

        cols = {row[1] for row in conn.execute("PRAGMA table_info('raw_logs')").fetchall()}
        assert {"event_id", "source_ip", "status", "action"}.issubset(cols)

        atk_count = conn.execute("SELECT count(*) FROM raw_logs WHERE event_id LIKE 'ATK-%'").fetchone()[0]
        assert atk_count > 0, "No attack events were ingested into DuckDB"