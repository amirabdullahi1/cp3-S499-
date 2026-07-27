import duckdb
import json
import os
import tempfile
import uuid
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path
from typing import List, Dict, Any, Optional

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

    - raw_logs           → what the chaos engine produced (input)
    - detected_incidents → what the detectors found (output, this table)
    - audit.db           → append-only compliance record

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
    produce a misleading picture.  The audit trail in audit.db handles
    historical accumulation separately.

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

    Cached per process; call get_corpus.cache_clear() (done automatically by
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
