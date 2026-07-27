import duckdb
import json
import os
import uuid
from datetime import date, datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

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


def load_corpus_from_db(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Read the full log corpus from the raw_logs table in DuckDB.

    This is the authoritative corpus source for the detection pipeline.
    Unlike the old in-memory generator (loader_S1.py), this reflects whatever
    corpus is currently persisted in the store — including any run triggered
    from the Admin Panel (chaos engine or manual JSONL upload).

    The connection is opened read-only so this call never blocks concurrent
    writes (e.g. a live chaos trigger running in parallel).

    Returns an empty list if:
    - The database file does not exist yet (first boot, no corpus ingested).
    - The raw_logs table has not been created yet.
    """
    path = db_path or DB_FILE
    if not path.exists():
        return []

    conn = duckdb.connect(path.as_posix(), read_only=True)
    try:
        tables = {row[0] for row in conn.execute("SHOW TABLES").fetchall()}
        if "raw_logs" not in tables:
            return []
        cur = conn.execute("SELECT * FROM raw_logs")
        cols = [d[0] for d in cur.description or []]
        return [
            {
                k: v.isoformat() if isinstance(v, (datetime, date)) else v
                for k, v in zip(cols, row)
            }
            for row in cur.fetchall()
        ]
    finally:
        conn.close()


def _make_detections_table_if_not_exists(conn: duckdb.DuckDBPyConnection) -> None:
    """Create the detected_incidents table if it does not already exist.

    This table is the persistent output of the detection pipeline — the
    "second DuckDB store" that powers the Threat Dashboard.  It is separate
    from raw_logs (the input corpus) and from audit.db (the immutable audit
    trail):

    - raw_logs      → what the chaos engine produced (input)
    - detected_incidents → what the detectors found (output, this table)
    - audit.db / incident_traces → append-only compliance record

    triggering_event_ids is stored as a JSON-encoded list so DuckDB does not
    need an ARRAY type; callers decode it with json.loads().
    """
    conn.execute("""
        CREATE TABLE IF NOT EXISTS detected_incidents (
            incident_id          VARCHAR PRIMARY KEY,
            attack_type          VARCHAR,
            severity             VARCHAR,
            detected_at          VARCHAR,
            source_ip            VARCHAR,
            target_user          VARCHAR,
            summary              VARCHAR,
            status               VARCHAR,
            confidence           DOUBLE,
            playbook_section     VARCHAR,
            recommended_action   VARCHAR,
            bias_check_passed    BOOLEAN,
            triggering_event_ids VARCHAR
        );
    """)


def upsert_detected_incidents(
    incidents: List[Dict[str, Any]],
    db_path: Optional[Path] = None,
) -> int:
    """Persist the full set of detected incidents to the detected_incidents table.

    This is called by the reasoning engine at the end of every detection pass
    so the dashboard always has a durable, up-to-date snapshot even across
    process restarts.

    The table is REPLACED (not appended to) on every call: each detection pass
    is authoritative for its corpus, so mixing rows from different runs would
    produce a misleading picture.  The audit trail in audit.db / incident_traces
    handles historical accumulation separately.

    Args:
        incidents: List of dicts shaped like ``Incident.summary_row()`` plus
            ``playbook_section``, ``recommended_action``, ``bias_check_passed``,
            and ``triggering_event_ids`` (list[str]).
        db_path: Override the database path (tests / staging).

    Returns:
        Number of incident rows written.
    """
    path = db_path or DB_FILE
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = duckdb.connect(path.as_posix())
    try:
        _make_detections_table_if_not_exists(conn)
        # Full replacement: delete all current rows before inserting the new
        # snapshot.  Using DELETE rather than DROP+CREATE preserves the table
        # schema and avoids DDL locks held by concurrent read-only connections.
        conn.execute("DELETE FROM detected_incidents")
        for inc in incidents:
            conn.execute(
                """
                INSERT INTO detected_incidents (
                    incident_id, attack_type, severity, detected_at,
                    source_ip, target_user, summary, status,
                    confidence, playbook_section, recommended_action,
                    bias_check_passed, triggering_event_ids
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc.get("incident_id"),
                    inc.get("attack_type"),
                    inc.get("severity"),
                    inc.get("detected_at"),
                    inc.get("source_ip"),
                    inc.get("target_user"),
                    inc.get("summary"),
                    inc.get("status", "open"),
                    inc.get("confidence"),
                    inc.get("playbook_section"),
                    inc.get("recommended_action"),
                    inc.get("bias_check_passed"),
                    json.dumps(inc.get("triggering_event_ids") or []),
                ),
            )
    finally:
        conn.close()

    return len(incidents)