import duckdb
import json
import os
import tempfile
import uuid
from functools import lru_cache
from pathlib import Path
from typing import List, Dict, Any

# DuckDB Loader
# This module provides functions to load and validate log data into a raw_logs table in a DuckDB database.
# Returns count and rejection reasons for the LogLoadingResponse model.
#
# This is also the single source of truth for the corpus the reasoning engine
# and detectors operate over (get_corpus / get_event_index below). Everything
# in the system -- /events, /query, /incidents -- reads the same raw_logs
# table, so a chaos-engine re-seed (which replaces this table) is visible
# everywhere once replace_events()'s cache_clear() runs.

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"

required_fields = {
            "timestamp", "event_id", "source_ip", "user_id", "department",
            "seniority", "action", "resource", "status", "session_id"
}

# Explicit column types for read_ndjson_auto's `columns` argument. Every
# raw_logs field must stay VARCHAR (matching make_table_if_not_exists' schema):
# left to its own type inference, DuckDB promotes a field that looks like a
# date -- e.g. the ISO-8601 "timestamp" -- to an actual TIMESTAMP column, which
# then comes back out of fetchall() as a datetime object instead of the string
# every consumer (detectors, get_corpus, the reasoning trace) expects.
_NDJSON_COLUMN_TYPES = {field: "VARCHAR" for field in required_fields}


def ndjson_columns_literal() -> str:
    """DuckDB `columns` struct literal forcing every field to VARCHAR."""
    return "{" + ", ".join(f"'{k}': '{v}'" for k, v in _NDJSON_COLUMN_TYPES.items()) + "}"

def make_table_if_not_exists(conn: duckdb.DuckDBPyConnection) -> None:
    """
    Creates the raw_logs table in DuckDB if it does not already exist.
    """
    conn.execute("""
        CREATE TABLE IF NOT EXISTS raw_logs (
            timestamp VARCHAR,
            event_id VARCHAR PRIMARY KEY,
            source_ip VARCHAR,
            user_id VARCHAR,
            department VARCHAR,
            seniority VARCHAR,
            action VARCHAR,
            resource VARCHAR,
            status VARCHAR,
            session_id VARCHAR
        );
    """)
    
def insert_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Inserts a list of log events into the raw_logs table in DuckDB.
    Returns counts and rejection reasons for LogLoadingResponse.
    """

    load_id = str(uuid.uuid4())
    events_received = len(events)
    events_stored = 0
    events_rejected = 0
    rejection_reasons = []

    # Connect to DuckDB or create file if it doesn't exist
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    conn = duckdb.connect(DB_FILE.as_posix())
    
    try:
        make_table_if_not_exists(conn)

        for event in events:
            missing_fields = required_fields - set(event.keys())
            if missing_fields:
                events_rejected += 1
                rejection_reasons.append({
                    "event_id": event.get("event_id", "unknown"),
                    "reason": f"Missing required fields: {missing_fields}"
                })
                continue

            try:
                # Insert the event into the raw_logs table
                conn.execute("""
                    INSERT INTO raw_logs (timestamp, event_id, source_ip, user_id, department, seniority, action, resource, status, session_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    event["timestamp"],
                    event["event_id"],
                    event["source_ip"],
                    event["user_id"],
                    event["department"],
                    event["seniority"],
                    event["action"],
                    event["resource"],
                    event["status"],
                    event["session_id"]
                ))
                events_stored += 1

            # Handle any exceptions during insertion and log rejection reasons
            except Exception as e:
                events_rejected += 1
                rejection_reasons.append({
                    "event_id": event.get("event_id", "unknown"),
                    "reason": str(e)
                })
        result = conn.execute("SELECT COUNT(*) FROM raw_logs").fetchone()
        corpus_size = result[0] if result is not None else 0

    finally:
        conn.close()

    return {
        "load_id": load_id,
        "events_received": events_received,
        "events_stored": events_stored,
        "events_rejected": events_rejected,
        "corpus_size": corpus_size,
        "rejection_reasons": rejection_reasons if rejection_reasons else None
    }


def replace_events(events: List[Dict[str, Any]]) -> int:
    """Atomically replace the entire raw_logs table with `events`.

    Used for a full re-seed (the /chaos-engine routes, and startup): every
    chaos-engine run renumbers event_ids from ATK-00001/EVT-00001, so old
    contents are meant to be discarded wholesale, not merged with the new
    corpus via insert_events' per-row INSERT (which would collide on the
    event_id PRIMARY KEY and silently reject every row after the first run).

    Clears the get_corpus/get_event_index caches so the reasoning engine
    picks up the new corpus on the next request instead of serving whatever
    was cached from an earlier seed.
    """
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(suffix=".jsonl")
    try:
        with os.fdopen(fd, "w") as f:
            for event in events:
                f.write(json.dumps(event) + "\n")

        conn = duckdb.connect(DB_FILE.as_posix())
        try:
            conn.execute(
                "CREATE OR REPLACE TABLE raw_logs AS "
                f"SELECT * FROM read_ndjson_auto('{tmp_path}', columns={ndjson_columns_literal()});"
            )
            count = conn.execute("SELECT COUNT(*) FROM raw_logs").fetchone()[0]
        finally:
            conn.close()
    finally:
        os.unlink(tmp_path)

    get_corpus.cache_clear()
    get_event_index.cache_clear()
    return count


@lru_cache(maxsize=1)
def get_corpus() -> List[Dict[str, Any]]:
    """Return the current raw_logs corpus as a list of event dicts.

    This is what the reasoning engine and detectors operate over. Cached per
    process; call get_corpus.cache_clear() (done automatically by
    replace_events) whenever raw_logs changes so a re-seed is reflected.
    """
    if not DB_FILE.exists():
        return []

    conn = duckdb.connect(DB_FILE.as_posix(), read_only=True)
    try:
        table_exists = conn.execute(
            "SELECT count(*) FROM information_schema.tables WHERE table_name = 'raw_logs'"
        ).fetchone()[0]
        if not table_exists:
            return []
        cols = [c[1] for c in conn.execute("PRAGMA table_info('raw_logs')").fetchall()]
        rows = conn.execute("SELECT * FROM raw_logs ORDER BY timestamp, event_id").fetchall()
    finally:
        conn.close()

    return [dict(zip(cols, row)) for row in rows]


@lru_cache(maxsize=1)
def get_event_index() -> Dict[str, Dict[str, Any]]:
    """Return a mapping of event_id -> event dict for fast IoC enrichment."""
    return {event["event_id"]: event for event in get_corpus()}