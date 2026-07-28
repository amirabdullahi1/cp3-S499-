import duckdb
import os
import sys
import subprocess
from pathlib import Path

from backend.log_store.loader import ndjson_columns_literal

# Constants based on project structure
# Resolve paths relative to this script's location to ensure portability
BASE_DIR = Path(__file__).resolve().parent.parent.parent
LOGS_JSONL = BASE_DIR / "backend" / "chaos_engine" / "logs.jsonl"
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"
CHAOS_ENGINE_SCRIPT = BASE_DIR / "backend" / "chaos_engine" / "chaos_engine.py"

def initialize_log_store(force_regen: bool = False):
    """
    Initializes the DuckDB log store by generating logs (if missing) 
    and ingesting them into a local database file.
    """
    
    # 1. Generate logs if they don't exist or if forced
    if force_regen or not LOGS_JSONL.exists():
        print(f"[*] Generating synthetic logs via Chaos Engine (Seed: 42)...")
        subprocess.run([sys.executable, str(CHAOS_ENGINE_SCRIPT), "--seed", "42", "--count", "2000"], check=True)

    # 2. Connect to (or create) the DuckDB file
    print(f"[*] Initializing DuckDB store at {DB_FILE}...")
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    conn = duckdb.connect(str(DB_FILE))

    # 3. Ingest JSONL data
    try:
        conn.execute(f"""
            CREATE OR REPLACE TABLE raw_logs AS
            SELECT * FROM read_ndjson_auto('{LOGS_JSONL}', columns={ndjson_columns_literal()});
        """)
        
        # Verify the 10-field schema requirement from docs/sprint-1/data-simulation/schema_definition.md.
        # Checked as a NULL scan (not just column presence): columns= now
        # pins the full 10-field schema up front (see ndjson_columns_literal),
        # so a field absent from the source data comes back as a NULL column
        # rather than a missing one -- column presence alone would no longer
        # catch it.
        required_fields = {
            "timestamp", "event_id", "source_ip", "user_id", "department",
            "seniority", "action", "resource", "status", "session_id"
        }

        missing = {
            field for field in required_fields
            if conn.execute(f"SELECT count(*) FROM raw_logs WHERE {field} IS NULL").fetchone()[0] > 0
        }
        if missing:
            raise ValueError(f"Schema validation failed! Missing fields: {missing}")
            
        result = conn.execute("SELECT COUNT(*) FROM raw_logs").fetchone()
        count = result[0] if result is not None else 0
        print(f"[+] Successfully initialized log store with {count} events.")

    except Exception as e:
        print(f"[!] Error during ingestion: {e}")
    finally:
        conn.close()

    # This writes raw_logs directly (bypassing loader.replace_events), so it
    # must clear the same caches or the reasoning engine keeps serving
    # whatever corpus it saw first (the chaos re-seed split-brain bug).
    from backend.log_store.loader import get_corpus, get_event_index
    from backend.orchestrator.engine import invalidate_detection_cache

    get_corpus.cache_clear()
    get_event_index.cache_clear()
    invalidate_detection_cache()

if __name__ == "__main__":
    initialize_log_store()