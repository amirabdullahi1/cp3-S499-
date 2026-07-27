"""ACIRO tool-using agent -- tool layer (SRS 2.4, 10p).

Concrete implementations of the four orchestrator tools the SRS (4.5.4) gives
the LLM: ``query_logs``, ``find_pattern``, ``correlate_sequence``, and
``retrieve_playbook``. Each tool has:

- an Anthropic / OpenAI-style schema in :data:`TOOL_DEFINITIONS`, so a real LLM
  can be handed the toolset and choose calls, and
- a plain Python function, so the deterministic orchestrator (and CI, which has
  no LLM configured) can invoke the same behaviour directly.

Bias barrier (reuses the 2.3 filter). Protected demographic fields are stripped
before any detector runs (``strip_for_detection``) and never appear in tool
output. ``user_id`` values carry a ``_{dept}`` suffix that is a department proxy;
:func:`sanitize_user_id` removes it at the tool boundary so department cannot
leak through an identifier. Only the technical allowlist may be used as a filter.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Optional, Protocol

from backend.orchestrator.bias_filter import PROTECTED_FIELDS, strip_for_detection
from backend.orchestrator.detectors import (
    detect_brute_force,
    detect_privilege_escalation,
)
from backend.orchestrator.reasoning_trace import PLAYBOOK_CITATIONS

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"
PLAYBOOKS_EXTRACTED_DIR = BASE_DIR / "backend" / "playbooks_extracted"

# Fields an analyst query is allowed to filter on (the technical allowlist from
# the bias policy / Appendix B conventions). Demographic proxies are excluded by
# construction: they are simply not in this set.
FILTERABLE_FIELDS: frozenset[str] = frozenset(
    {"event_id", "source_ip", "user_id", "action", "status", "resource", "session_id"}
)

# Canonical attack-pattern names find_pattern understands, mapped to the SRS
# recommended action for each vector.
PATTERN_ACTIONS: dict[str, str] = {
    "brute_force": "BLOCK_IP",
    "privilege_escalation": "REVOKE_ACCESS",
    "lateral_movement": "ESCALATE_TO_HUMAN",
    "data_exfiltration": "BLOCK_IP",
}

# attack_type used by find_pattern -> PLAYBOOK_CITATIONS key (which uses the
# longer "brute_force_authentication" name).
_CITATION_KEY: dict[str, str] = {
    "brute_force": "brute_force_authentication",
    "privilege_escalation": "privilege_escalation",
    "lateral_movement": "lateral_movement",
    "data_exfiltration": "data_exfiltration",
}


# ---------------------------------------------------------------------------
# Log source abstraction
# ---------------------------------------------------------------------------

class LogSource(Protocol):
    """Anything the tools can pull the raw log corpus from."""

    def all_events(self) -> list[dict[str, Any]]: ...


class InMemoryLogSource:
    """Log source backed by a plain list -- used by tests and callers that
    already hold the events (e.g. an injected adversarial stream)."""

    def __init__(self, events: list[dict[str, Any]]) -> None:
        self._events = events

    def all_events(self) -> list[dict[str, Any]]:
        return list(self._events)


class DuckDBLogSource:
    """Log source backed by the DuckDB ``raw_logs`` table (production path)."""

    _COLUMNS = [
        "timestamp", "event_id", "source_ip", "user_id", "department",
        "seniority", "action", "resource", "status", "session_id",
    ]

    def __init__(self, db_path: str | Path = DB_FILE) -> None:
        self.db_path = Path(db_path)

    def all_events(self) -> list[dict[str, Any]]:
        import duckdb

        conn = duckdb.connect(str(self.db_path), read_only=True)
        try:
            rows = conn.execute(
                f"SELECT {', '.join(self._COLUMNS)} FROM raw_logs"
            ).fetchall()
        finally:
            conn.close()
        return [
            {col: _norm(value) for col, value in zip(self._COLUMNS, row)}
            for row in rows
        ]


def default_log_source() -> LogSource:
    """The production log source (DuckDB). Tests inject their own instead."""
    return DuckDBLogSource()


def _norm(value: Any) -> Any:
    """Normalise a DB cell: timestamps become sortable ISO strings."""
    if isinstance(value, datetime):
        return value.isoformat()
    return value


# ---------------------------------------------------------------------------
# Bias-safe helpers
# ---------------------------------------------------------------------------

def sanitize_user_id(user_id: str) -> str:
    """Strip the ``_{dept}`` department-proxy suffix. 'u0044_eng' -> 'u0044'."""
    return user_id.split("_", 1)[0] if user_id and "_" in user_id else user_id


def _public_event(event: dict[str, Any]) -> dict[str, str]:
    """The analyst-facing view of a log line: technical fields only, user_id
    de-proxied, demographic fields dropped."""
    return {
        "event_id": str(event.get("event_id", "")),
        "timestamp": str(event.get("timestamp", "")),
        "source_ip": str(event.get("source_ip", "")),
        "user_id": sanitize_user_id(str(event.get("user_id", ""))),
        "action": str(event.get("action", "")),
        "status": str(event.get("status", "")),
        "resource": str(event.get("resource", "")),
        "session_id": str(event.get("session_id", "")),
    }


def matched_event(event: dict[str, Any]) -> dict[str, str]:
    """The subset the QueryResponse contract (SRS 3.1) requires per matched log
    line: event_id, timestamp, source_ip, user_id (de-proxied)."""
    return {
        "event_id": str(event.get("event_id", "")),
        "timestamp": str(event.get("timestamp", "")),
        "source_ip": str(event.get("source_ip", "")),
        "user_id": sanitize_user_id(str(event.get("user_id", ""))),
    }


def _parse_ts(value: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _is_internal(ip: str) -> bool:
    return str(ip).startswith("10.")


# ---------------------------------------------------------------------------
# Tool 1: query_logs  (Tier 1 -- structured retrieval)
# ---------------------------------------------------------------------------

def query_logs(
    filters: Optional[dict[str, Any]] = None,
    time_window: Optional[dict[str, str]] = None,
    *,
    source: Optional[LogSource] = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Filter the log corpus by structured technical criteria.

    Any demographic key in ``filters`` is refused (recorded in
    ``demographic_fields_ignored``) rather than applied -- department, seniority,
    etc. can never be a query dimension. Returns matched log lines shaped for the
    analyst plus the count and the list of ignored protected fields.
    """
    src = source or default_log_source()
    filters = filters or {}

    ignored = sorted(set(filters) & PROTECTED_FIELDS)
    safe = {k: v for k, v in filters.items() if k in FILTERABLE_FIELDS and v}

    # An unfiltered request is not a meaningful query -- returning the whole
    # corpus would be noise. Require at least one technical filter or a window.
    if not safe and not time_window:
        return {"events": [], "count": 0, "demographic_fields_ignored": ignored}

    events = src.all_events()
    hits = [
        e for e in events
        if _matches_filters(e, safe) and _in_window(e, time_window)
    ]
    hits.sort(key=lambda e: str(e.get("timestamp", "")))

    return {
        "events": [_public_event(e) for e in hits[:limit]],
        "count": len(hits),
        "demographic_fields_ignored": ignored,
    }


def _matches_filters(event: dict[str, Any], safe: dict[str, Any]) -> bool:
    for field, wanted in safe.items():
        wanted_s = str(wanted).lower()
        if field == "user_id":
            actual = sanitize_user_id(str(event.get("user_id", ""))).lower()
            if actual != wanted_s and str(event.get("user_id", "")).lower() != wanted_s:
                return False
        elif field == "resource":
            if wanted_s not in str(event.get("resource", "")).lower():
                return False
        else:
            if str(event.get(field, "")).lower() != wanted_s:
                return False
    return True


def _in_window(event: dict[str, Any], time_window: Optional[dict[str, str]]) -> bool:
    if not time_window:
        return True
    ts = _parse_ts(event.get("timestamp", ""))
    if ts is None:
        return True
    start = _parse_ts(time_window["start"]) if time_window.get("start") else None
    end = _parse_ts(time_window["end"]) if time_window.get("end") else None
    if start and ts < start:
        return False
    if end and ts > end:
        return False
    return True


# ---------------------------------------------------------------------------
# Tool 2: find_pattern  (Tier 2 -- attack classifiers)
# ---------------------------------------------------------------------------

def find_pattern(
    pattern_type: str,
    threshold: Optional[int] = None,
    window_minutes: Optional[int] = None,
    *,
    source: Optional[LogSource] = None,
) -> dict[str, Any]:
    """Run the deterministic attack classifier for ``pattern_type`` over the
    corpus and return normalised matches.

    Detection runs on a bias-stripped copy of the stream (ingress barrier), so no
    classifier can key on a demographic field. ``pattern_type`` accepts the
    canonical vector names and common synonyms ("sudo", "ssh", "exfil", ...).
    """
    src = source or default_log_source()
    canon = canonical_pattern(pattern_type)
    if canon is None:
        return {"pattern_type": pattern_type, "matches": [], "error": "unknown pattern"}

    # INGRESS bias barrier + chronological order for history-sensitive detectors.
    events = [strip_for_detection(e) for e in src.all_events()]
    events.sort(key=lambda e: str(e.get("timestamp", "")))

    matches = _PATTERN_IMPL[canon](events, threshold, window_minutes)
    return {"pattern_type": canon, "matches": matches}


# Synonyms an analyst (or the LLM planner) might use -> canonical vector name.
_PATTERN_SYNONYMS: dict[str, str] = {
    "brute_force": "brute_force",
    "brute-force": "brute_force",
    "brute": "brute_force",
    "repeated_failure": "brute_force",
    "failed_login": "brute_force",
    "credential": "brute_force",
    "privilege_escalation": "privilege_escalation",
    "privilege": "privilege_escalation",
    "escalation": "privilege_escalation",
    "sudo": "privilege_escalation",
    "lateral_movement": "lateral_movement",
    "lateral": "lateral_movement",
    "ssh": "lateral_movement",
    "pivot": "lateral_movement",
    "data_exfiltration": "data_exfiltration",
    "exfiltration": "data_exfiltration",
    "exfil": "data_exfiltration",
    "download": "data_exfiltration",
}


def canonical_pattern(pattern_type: str) -> Optional[str]:
    key = str(pattern_type).strip().lower().replace(" ", "_")
    return _PATTERN_SYNONYMS.get(key)


def _match(
    attack_type: str,
    *,
    event_ids: list[str],
    count: int,
    session_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    user_id: Optional[str] = None,
    detail: str = "",
) -> dict[str, Any]:
    return {
        "attack_type": attack_type,
        "recommended_action": PATTERN_ACTIONS.get(attack_type, "ESCALATE_TO_HUMAN"),
        "session_id": session_id,
        "source_ip": source_ip,
        "user_id": sanitize_user_id(user_id) if user_id else None,
        "event_ids": event_ids,
        "count": count,
        "detail": detail,
    }


def _pat_brute_force(events, threshold, window_minutes):  # type: ignore[no-untyped-def]
    # Reuses the 2.1 brute-force classifier (10+ external failures / 5 min).
    return [
        _match(
            "brute_force",
            source_ip=inc["source_ip"],
            event_ids=inc["event_ids_cited"],
            count=len(inc["event_ids_cited"]),
            detail=inc["plain_language_summary"],
        )
        for inc in detect_brute_force(events)
    ]


def _pat_privilege_escalation(events, threshold, window_minutes):  # type: ignore[no-untyped-def]
    matches = []
    for d in detect_privilege_escalation(events):
        matches.append(
            _match(
                "privilege_escalation",
                session_id=d.session_id,
                user_id=d.user_id,
                event_ids=d.triggering_event_ids,
                count=len(d.triggering_event_ids),
                detail=(
                    f"{len(d.triggering_event_ids)} sudo_exec events in session "
                    f"{d.session_id} with no prior sudo history for the user."
                ),
            )
        )
    return matches


def _pat_lateral_movement(events, threshold, window_minutes):  # type: ignore[no-untyped-def]
    # ssh_connect to 5+ distinct internal hosts within one session_id.
    limit = threshold or 5
    by_session: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if e.get("action") == "ssh_connect":
            by_session[str(e.get("session_id"))].append(e)

    matches = []
    for session_id, evs in by_session.items():
        hosts = {
            str(e.get("resource")) for e in evs if _is_internal(e.get("resource", ""))
        }
        if len(hosts) >= limit:
            evs.sort(key=lambda e: str(e.get("timestamp", "")))
            matches.append(
                _match(
                    "lateral_movement",
                    session_id=session_id,
                    source_ip=str(evs[0].get("source_ip", "")),
                    event_ids=[str(e.get("event_id")) for e in evs],
                    count=len(hosts),
                    detail=(
                        f"ssh_connect reached {len(hosts)} distinct internal hosts "
                        f"in session {session_id}."
                    ),
                )
            )
    return matches


def _pat_data_exfiltration(events, threshold, window_minutes):  # type: ignore[no-untyped-def]
    # 10+ file_download from an external source_ip within one session_id.
    limit = threshold or 10
    by_session: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if e.get("action") == "file_download" and not _is_internal(
            e.get("source_ip", "")
        ):
            by_session[str(e.get("session_id"))].append(e)

    matches = []
    for session_id, evs in by_session.items():
        if len(evs) >= limit:
            evs.sort(key=lambda e: str(e.get("timestamp", "")))
            matches.append(
                _match(
                    "data_exfiltration",
                    session_id=session_id,
                    source_ip=str(evs[0].get("source_ip", "")),
                    event_ids=[str(e.get("event_id")) for e in evs],
                    count=len(evs),
                    detail=(
                        f"{len(evs)} file_download events from external IP "
                        f"{evs[0].get('source_ip')} in session {session_id}."
                    ),
                )
            )
    return matches


_PATTERN_IMPL = {
    "brute_force": _pat_brute_force,
    "privilege_escalation": _pat_privilege_escalation,
    "lateral_movement": _pat_lateral_movement,
    "data_exfiltration": _pat_data_exfiltration,
}


# ---------------------------------------------------------------------------
# Tool 3: correlate_sequence  (Tier 2 -- causal chain)
# ---------------------------------------------------------------------------

def correlate_sequence(
    event_ids: list[str], *, source: Optional[LogSource] = None
) -> dict[str, Any]:
    """Order a set of event ids into a time-sorted causal chain and summarise
    what links them (shared session, source IP, user)."""
    src = source or default_log_source()
    index = {str(e.get("event_id")): e for e in src.all_events()}
    found = [index[eid] for eid in event_ids if eid in index]
    found.sort(key=lambda e: str(e.get("timestamp", "")))

    if not found:
        return {"events": [], "narrative": "No matching events to correlate.",
                "sessions": [], "source_ips": [], "user_ids": [], "span": None}

    steps = [_public_event(e) for e in found]
    narrative = " -> ".join(
        f"{s['action']}({s['status']})" for s in steps
    )
    return {
        "events": steps,
        "sessions": sorted({s["session_id"] for s in steps if s["session_id"]}),
        "source_ips": sorted({s["source_ip"] for s in steps if s["source_ip"]}),
        "user_ids": sorted({s["user_id"] for s in steps if s["user_id"]}),
        "span": [steps[0]["timestamp"], steps[-1]["timestamp"]],
        "narrative": narrative,
    }


# ---------------------------------------------------------------------------
# Tool 4: retrieve_playbook  (RAG citation)
# ---------------------------------------------------------------------------

def retrieve_playbook(query: str) -> dict[str, Any]:
    """Return the security-playbook citation most relevant to ``query``.

    Maps the query's intent to one of the four CISA playbook sections
    (:data:`PLAYBOOK_CITATIONS`) and, if extracted playbook text is available,
    attaches a matching snippet. Kept dependency-free so it works in CI without
    the embedding stack.
    """
    canon = canonical_pattern(query) or _infer_pattern_from_text(query)
    citation_key = _CITATION_KEY.get(canon or "", "")
    citation = PLAYBOOK_CITATIONS.get(citation_key)

    if citation is None:
        return {"attack_type": None, "section": None, "title": None,
                "reference": None, "snippet": None, "playbook_section": None}

    section_str = f"Section {citation['section']}: {citation['title']}"
    pdf_name, page = _playbook_pdf_info(citation["section"])
    return {
        "attack_type": canon,
        "section": citation["section"],
        "title": citation["title"],
        "reference": citation["reference"],
        "snippet": _playbook_snippet(query),
        "playbook_section": section_str,
        "pdf_name": pdf_name,
        "page": page,
    }


def _playbook_pdf_info(section: str) -> tuple[Optional[str], Optional[int]]:
    """Return (pdf_stem, page_number) for the given section number (e.g. '3.3').

    Scans the latest extracted playbook text for the nearest [[PAGE:n]] marker
    before the section heading appears. Returns (None, None) when no extracted
    text is available.
    """
    import re as _re
    if not PLAYBOOKS_EXTRACTED_DIR.exists():
        return None, None
    files = list(PLAYBOOKS_EXTRACTED_DIR.glob("*.txt"))
    if not files:
        return None, None
    latest = max(files, key=lambda f: f.stat().st_mtime)
    try:
        text = latest.read_text(encoding="utf-8")
    except OSError:
        return None, None
    # Find the last [[PAGE:n]] that appears before the section number in the text.
    pattern = _re.compile(r"\[\[PAGE:(\d+)\]\]")
    section_pos = text.find(section)
    if section_pos == -1:
        return latest.stem, None
    last_page: Optional[int] = None
    for m in pattern.finditer(text):
        if m.start() > section_pos:
            break
        last_page = int(m.group(1))
    return latest.stem, last_page


def _infer_pattern_from_text(text: str) -> Optional[str]:
    lowered = str(text).lower()
    for synonym, canon in _PATTERN_SYNONYMS.items():
        if synonym.replace("_", " ") in lowered or synonym in lowered:
            return canon
    return None


def _playbook_snippet(query: str) -> Optional[str]:
    """Best-effort snippet from the most recently uploaded playbook text."""
    if not PLAYBOOKS_EXTRACTED_DIR.exists():
        return None
    files = list(PLAYBOOKS_EXTRACTED_DIR.glob("*.txt"))
    if not files:
        return None
    latest = max(files, key=lambda f: f.stat().st_mtime)
    try:
        lines = [ln.strip() for ln in latest.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.strip().startswith("[[PAGE:")]
    except OSError:
        return None
    terms = [w for w in str(query).lower().split() if len(w) > 3]
    hits = [ln for ln in lines if any(t in ln.lower() for t in terms)]
    chosen = hits[:3] or lines[:3]
    return "\n".join(chosen) if chosen else None


# ---------------------------------------------------------------------------
# Tool schemas (Anthropic / OpenAI tool-use format)
# ---------------------------------------------------------------------------

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "query_logs",
        "description": (
            "Filter the security log corpus by structured technical criteria and "
            "return matching log lines. Never filter by demographic fields."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "filters": {
                    "type": "object",
                    "properties": {
                        "event_id": {"type": "string"},
                        "source_ip": {"type": "string"},
                        "user_id": {"type": "string"},
                        "action": {"type": "string"},
                        "status": {"type": "string", "enum": ["success", "failure"]},
                        "resource": {"type": "string"},
                        "session_id": {"type": "string"},
                    },
                },
                "time_window": {
                    "type": "object",
                    "properties": {
                        "start": {"type": "string"},
                        "end": {"type": "string"},
                    },
                },
            },
        },
    },
    {
        "name": "find_pattern",
        "description": (
            "Run a deterministic attack classifier over the corpus to detect a "
            "known attack pattern and return the triggering event ids."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern_type": {
                    "type": "string",
                    "enum": [
                        "brute_force",
                        "privilege_escalation",
                        "lateral_movement",
                        "data_exfiltration",
                    ],
                },
                "threshold": {"type": "integer"},
                "window_minutes": {"type": "integer"},
            },
            "required": ["pattern_type"],
        },
    },
    {
        "name": "correlate_sequence",
        "description": (
            "Order a set of event ids into a time-sorted causal chain and report "
            "the shared session, source IP, and user that link them."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "event_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["event_ids"],
        },
    },
    {
        "name": "retrieve_playbook",
        "description": (
            "Search the security playbook for the section most relevant to the "
            "query or detected incident and return a cited reference."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
]

# Dispatch table the runner uses to execute a planned tool call by name.
TOOL_IMPLEMENTATIONS = {
    "query_logs": query_logs,
    "find_pattern": find_pattern,
    "correlate_sequence": correlate_sequence,
    "retrieve_playbook": retrieve_playbook,
}
