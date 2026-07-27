import duckdb
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"


def _make_audit_table_if_not_exists(conn: duckdb.DuckDBPyConnection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS agent_audit_log (
            run_id       VARCHAR PRIMARY KEY,
            timestamp    VARCHAR,
            query_text   VARCHAR,
            summary      VARCHAR,
            playbook_section VARCHAR,
            tool_trace   VARCHAR
        );
    """)


def record_agent_run(
    *,
    query_text: str,
    summary: str,
    playbook_section: Optional[str] = None,
    tool_trace: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """Persist a single agent query/response pair to the audit log table."""
    run_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    trace_json = json.dumps(tool_trace) if tool_trace is not None else None

    with duckdb.connect(str(DB_FILE)) as conn:
        _make_audit_table_if_not_exists(conn)
        conn.execute(
            """
            INSERT INTO agent_audit_log
                (run_id, timestamp, query_text, summary, playbook_section, tool_trace)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [run_id, timestamp, query_text, summary, playbook_section, trace_json],
        )
