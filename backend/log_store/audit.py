"""
Orchestrator audit store — the persistent record of what the system *did*.

Separate from ``aciro.db`` (the raw chaos-engine corpus) on purpose: the corpus
is regenerated from seed 42 on every startup, while this store is append-only
history. Keeping them in different files means a corpus reload can never
truncate the audit trail.

Four tables, all append-only:

- ``detection_runs``  — one row per reasoning-engine pass (with quarantine count)
- ``incident_traces`` — one row per incident the engine surfaced
- ``agent_runs``      — one row per natural-language query
- ``tool_calls``      — one row per tool the agent invoked, in order

Two properties this module guarantees, both load-bearing:

1. **Connect-per-write.** DuckDB permits a single read-write process at a time.
   Every function here opens, writes, and closes, mirroring ``loader.py``. A
   long-lived module-level connection would hold the write lock and break the
   read paths in ``api/routes/data.py`` and the agent's ``query_logs``.

2. **Auditing never breaks the request.** Every public write swallows its
   exceptions and logs them. A failure to record history must not turn a
   working detection or query into a 500 — observability is not in the
   critical path.

This module deliberately depends on nothing from ``backend.orchestrator``: it
takes plain dicts and primitives, so the orchestrator can import it without a
circular import, and so it can be tested standalone.
"""

import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import duckdb

logger = logging.getLogger("aciro.audit")

BASE_DIR = Path(__file__).resolve().parent.parent.parent
AUDIT_DB_FILE = BASE_DIR / "backend" / "log_store" / "audit.db"


def _now() -> datetime:
    """UTC timestamp for audit metadata."""
    return datetime.now(timezone.utc)


def _connect(db_path: Optional[Path] = None) -> duckdb.DuckDBPyConnection:
    path = db_path or AUDIT_DB_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    return duckdb.connect(path.as_posix())


def make_tables_if_not_exist(conn: duckdb.DuckDBPyConnection) -> None:
    """Create the audit schema if it does not already exist.

    ``recorded_at`` is a real TIMESTAMP (audit metadata we generate, and we sort
    on it). ``detected_at`` stays VARCHAR to match the ``raw_logs`` convention —
    it is copied verbatim from the log event, not parsed.
    """
    conn.execute("""
        CREATE TABLE IF NOT EXISTS detection_runs (
            run_id VARCHAR PRIMARY KEY,
            recorded_at TIMESTAMP,
            incidents_recorded INTEGER,
            quarantined_count INTEGER
        );
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS incident_traces (
            audit_id VARCHAR PRIMARY KEY,
            run_id VARCHAR,
            recorded_at TIMESTAMP,
            incident_id VARCHAR,
            detected_at VARCHAR,
            attack_type VARCHAR,
            triggering_event_ids VARCHAR,
            playbook_section VARCHAR,
            recommended_action VARCHAR,
            confidence DOUBLE,
            bias_check_passed BOOLEAN
        );
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS agent_runs (
            run_id VARCHAR PRIMARY KEY,
            recorded_at TIMESTAMP,
            query_text VARCHAR,
            summary VARCHAR,
            playbook_section VARCHAR,
            tool_call_count INTEGER
        );
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS tool_calls (
            audit_id VARCHAR PRIMARY KEY,
            run_id VARCHAR,
            recorded_at TIMESTAMP,
            step INTEGER,
            tool VARCHAR,
            args VARCHAR,
            result_summary VARCHAR
        );
    """)


def init_audit_store(db_path: Optional[Path] = None) -> None:
    """Create the audit database and schema up front.

    Optional — every write creates the schema on demand. Useful at startup so
    the file exists (and any permission problem surfaces) before the first
    detection runs.
    """
    conn = _connect(db_path)
    try:
        make_tables_if_not_exist(conn)
    finally:
        conn.close()


def _summarize(value: Any, limit: int = 10000) -> str:
    """Render a tool result compactly enough to store without bloating the row."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        text = f"{len(value)} item(s): {json.dumps(value[:3], default=str)}"
    elif isinstance(value, dict):
        text = json.dumps(value, default=str)
    else:
        text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def record_detection_run(
    incidents: list[dict[str, Any]],
    quarantined_count: int = 0,
    db_path: Optional[Path] = None,
) -> Optional[str]:
    """Persist one reasoning-engine pass and every incident it surfaced.

    Args:
        incidents: One dict per surfaced incident. Recognised keys mirror the
            fields the engine already builds: ``incident_id``, ``detected_at``,
            ``attack_type``, ``triggering_event_ids`` (list of str),
            ``playbook_section``, ``recommended_action``, ``confidence``,
            ``bias_check_passed``. Missing keys are stored as NULL.
        quarantined_count: How many detections the bias egress guard dropped.
            A count only — the quarantined traces themselves are not stored.
        db_path: Override the audit database location (tests).

    Returns:
        The generated ``run_id``, or None if the write failed.
    """
    run_id = str(uuid.uuid4())
    now = _now()

    try:
        conn = _connect(db_path)
        try:
            make_tables_if_not_exist(conn)
            conn.execute(
                """
                INSERT INTO detection_runs
                    (run_id, recorded_at, incidents_recorded, quarantined_count)
                VALUES (?, ?, ?, ?);
                """,
                (run_id, now, len(incidents), quarantined_count),
            )
            for inc in incidents:
                event_ids = inc.get("triggering_event_ids") or []
                conn.execute(
                    """
                    INSERT INTO incident_traces (
                        audit_id, run_id, recorded_at, incident_id, detected_at,
                        attack_type, triggering_event_ids, playbook_section,
                        recommended_action, confidence, bias_check_passed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        str(uuid.uuid4()),
                        run_id,
                        now,
                        inc.get("incident_id"),
                        inc.get("detected_at"),
                        inc.get("attack_type"),
                        json.dumps(list(event_ids)),
                        inc.get("playbook_section"),
                        inc.get("recommended_action"),
                        inc.get("confidence"),
                        inc.get("bias_check_passed"),
                    ),
                )
        finally:
            conn.close()
    except Exception:
        # Auditing is observability, never the critical path.
        logger.exception("Failed to record detection run")
        return None

    return run_id


def record_agent_run(
    query_text: str,
    summary: str,
    playbook_section: Optional[str] = None,
    tool_trace: Optional[list[dict[str, Any]]] = None,
    db_path: Optional[Path] = None,
) -> Optional[str]:
    """Persist one natural-language query and the agent's tool trace.

    ``tool_trace`` is the list the agent runner already assembles — each entry
    shaped ``{"tool": ..., "args": ..., "result": ...}``. This is the closest
    thing the system has to the LLM's line of reasoning, and it is currently
    discarded at the API boundary.

    Args:
        query_text: The analyst's natural-language question.
        summary: The plain-language answer returned to the caller.
        playbook_section: Cited playbook section, when one was implicated.
        tool_trace: Ordered tool calls; results are truncated before storage.
        db_path: Override the audit database location (tests).

    Returns:
        The generated ``run_id``, or None if the write failed.
    """
    run_id = str(uuid.uuid4())
    now = _now()
    trace = tool_trace or []

    try:
        conn = _connect(db_path)
        try:
            make_tables_if_not_exist(conn)
            conn.execute(
                """
                INSERT INTO agent_runs
                    (run_id, recorded_at, query_text, summary,
                     playbook_section, tool_call_count)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (run_id, now, query_text, summary, playbook_section, len(trace)),
            )
            for step, call in enumerate(trace):
                conn.execute(
                    """
                    INSERT INTO tool_calls
                        (audit_id, run_id, recorded_at, step, tool, args,
                         result_summary)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        str(uuid.uuid4()),
                        run_id,
                        now,
                        step,
                        call.get("tool"),
                        json.dumps(call.get("args"), default=str),
                        _summarize(call.get("result")),
                    ),
                )
        finally:
            conn.close()
    except Exception:
        logger.exception("Failed to record agent run")
        return None

    return run_id


def _rows_to_dicts(
    conn: duckdb.DuckDBPyConnection, sql: str, params: tuple = ()
) -> list[dict[str, Any]]:
    cur = conn.execute(sql, params)
    cols = [d[0] for d in cur.description or []]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def list_detection_runs(
    limit: int = 50, db_path: Optional[Path] = None
) -> list[dict[str, Any]]:
    """Most recent reasoning-engine passes, newest first."""
    conn = _connect(db_path)
    try:
        make_tables_if_not_exist(conn)
        return _rows_to_dicts(
            conn,
            "SELECT * FROM detection_runs ORDER BY recorded_at DESC LIMIT ?;",
            (limit,),
        )
    finally:
        conn.close()


def list_incident_traces(
    run_id: Optional[str] = None,
    limit: int = 100,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """Recorded incident traces, newest first, optionally scoped to one run.

    ``triggering_event_ids`` is decoded back into a list for callers.
    """
    conn = _connect(db_path)
    try:
        make_tables_if_not_exist(conn)
        if run_id:
            rows = _rows_to_dicts(
                conn,
                "SELECT * FROM incident_traces WHERE run_id = ? "
                "ORDER BY recorded_at DESC LIMIT ?;",
                (run_id, limit),
            )
        else:
            rows = _rows_to_dicts(
                conn,
                "SELECT * FROM incident_traces ORDER BY recorded_at DESC LIMIT ?;",
                (limit,),
            )
    finally:
        conn.close()

    for row in rows:
        raw = row.get("triggering_event_ids")
        row["triggering_event_ids"] = json.loads(raw) if raw else []
    return rows


def list_agent_runs(
    limit: int = 50, db_path: Optional[Path] = None
) -> list[dict[str, Any]]:
    """Most recent natural-language queries, newest first."""
    conn = _connect(db_path)
    try:
        make_tables_if_not_exist(conn)
        return _rows_to_dicts(
            conn,
            "SELECT * FROM agent_runs ORDER BY recorded_at DESC LIMIT ?;",
            (limit,),
        )
    finally:
        conn.close()


def get_tool_calls(
    run_id: str, db_path: Optional[Path] = None
) -> list[dict[str, Any]]:
    """The ordered tool calls for one agent run — the reasoning drill-in."""
    conn = _connect(db_path)
    try:
        make_tables_if_not_exist(conn)
        rows = _rows_to_dicts(
            conn,
            "SELECT * FROM tool_calls WHERE run_id = ? ORDER BY step ASC;",
            (run_id,),
        )
    finally:
        conn.close()

    for row in rows:
        raw = row.get("args")
        try:
            row["args"] = json.loads(raw) if raw else {}
        except (TypeError, json.JSONDecodeError):
            row["args"] = {}
    return rows
