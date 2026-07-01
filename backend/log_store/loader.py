import duckdb
import os
import uuid
from pathlib import Path
from typing import List, Dict, Any

# DuckDB Loader
# This module provides functions to load and validate log data into a raw_logs table in a DuckDB database.
# Returns count and rejection reasons for the LogLoadingResponse model.

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"

required_fields = {
            "timestamp", "event_id", "source_ip", "user_id", "department", 
            "seniority", "action", "resource", "status", "session_id"
}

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