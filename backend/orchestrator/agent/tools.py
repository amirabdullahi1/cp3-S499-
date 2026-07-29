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
    """True for internal hosts (10.0.x.x per attack_signatures.md §2).

    The playbook defines internal hosts as 10.0.x.x; attacker IPs use RFC 5737
    documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x).
    """
    return bool(ip) and str(ip).startswith("10.0.")


# ---------------------------------------------------------------------------
# Tool 1: query_logs  (Tier 1 -- structured retrieval)
# ---------------------------------------------------------------------------

def query_logs(
    filters: Optional[dict[str, Any]] = None,
    time_window: Optional[dict[str, str]] = None,
    *,
    source: Optional[LogSource] = None,
    limit: int = 100,
    sort: str = "asc",
) -> dict[str, Any]:
    """Filter the log corpus by structured technical criteria.

    Any demographic key in ``filters`` is refused (recorded in
    ``demographic_fields_ignored``) rather than applied -- department, seniority,
    etc. can never be a query dimension. Returns matched log lines shaped for the
    analyst plus the count and the list of ignored protected fields.

    ``sort``: "asc" (default, oldest first) or "desc" (newest first).
    """
    src = source or default_log_source()
    filters = filters or {}

    ignored = sorted(set(filters) & PROTECTED_FIELDS)
    safe = {k: v for k, v in filters.items() if k in FILTERABLE_FIELDS and v}

    # Unfiltered requests with default sort return everything — the planner
    # controls scope via limit/sort, so the guard is only for truly empty
    # accidental calls (no filters, no time_window, default limit).
    if not safe and not time_window and sort == "asc" and limit == 100:
        return {"events": [], "count": 0, "demographic_fields_ignored": ignored}

    events = src.all_events()
    hits = [
        e for e in events
        if _matches_filters(e, safe) and _in_window(e, time_window)
    ]
    reverse = str(sort).lower().startswith("desc")
    hits.sort(key=lambda e: str(e.get("timestamp", "")), reverse=reverse)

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
# Tool 1b: aggregate_logs  (Tier 1 -- grouped counts / analytics)
# ---------------------------------------------------------------------------

def aggregate_logs(
    group_by: str,
    filters: Optional[dict[str, Any]] = None,
    metric: str = "count",
    *,
    source: Optional[LogSource] = None,
    limit: int = 20,
) -> dict[str, Any]:
    """Group log events by a field and compute a metric.

    Args:
        group_by:  field to group by — must be in FILTERABLE_FIELDS.
        filters:   optional pre-filter (same keys as query_logs).
        metric:    "count"          — number of events per group (default)
                   "distinct_users" — number of unique user_ids per group
                   "distinct_ips"   — number of unique source_ips per group
        limit:     max groups returned, sorted descending by metric value.
    """
    if group_by not in FILTERABLE_FIELDS:
        return {
            "error": f"Cannot group by protected or unknown field: {group_by!r}",
            "groups": [],
        }

    src = source or default_log_source()
    safe = {k: v for k, v in (filters or {}).items() if k in FILTERABLE_FIELDS and v}

    events = src.all_events()
    if safe:
        events = [e for e in events if _matches_filters(e, safe)]

    buckets_count: dict[str, int] = defaultdict(int)
    buckets_set: dict[str, set[str]] = defaultdict(set)

    for e in events:
        key = str(e.get(group_by, ""))
        if group_by == "user_id":
            key = sanitize_user_id(key)
        if not key or key == "-":
            continue

        buckets_count[key] += 1
        if metric == "distinct_users":
            buckets_set[key].add(sanitize_user_id(str(e.get("user_id", ""))))
        elif metric == "distinct_ips":
            buckets_set[key].add(str(e.get("source_ip", "")))

    if metric in ("distinct_users", "distinct_ips"):
        groups = [{"value": k, "count": len(v)} for k, v in buckets_set.items()]
    else:
        groups = [{"value": k, "count": v} for k, v in buckets_count.items()]

    groups.sort(key=lambda g: g["count"], reverse=True)

    # limit <= 0 means "return all groups" (guards against LLM passing 0).
    capped = groups if limit <= 0 else groups[:limit]

    return {
        "group_by": group_by,
        "metric": metric,
        "filters_applied": safe,
        "total_events_scanned": len(events),
        "total_groups": len(groups),
        "groups": capped,
    }


# ---------------------------------------------------------------------------
# Tool 2: find_pattern  (Tier 2 -- attack classifiers)
# ---------------------------------------------------------------------------

def find_pattern(
    pattern_type: str,
    threshold: Optional[int] = None,
    window_minutes: Optional[int] = None,
    filters: Optional[dict[str, str]] = None,
    *,
    source: Optional[LogSource] = None,
) -> dict[str, Any]:
    """Run the deterministic attack classifier for ``pattern_type`` over the
    corpus and return normalised matches.

    Detection runs on a bias-stripped copy of the stream (ingress barrier), so no
    classifier can key on a demographic field. ``pattern_type`` accepts the
    canonical vector names and common synonyms ("sudo", "ssh", "exfil", ...).

    When ``filters`` are provided (e.g. ``{"source_ip": "198.51.100.55"}``),
    only incidents whose attributes match are returned. This scopes the
    results to the analyst's actual question rather than the full corpus.
    """
    src = source or default_log_source()
    canon = canonical_pattern(pattern_type)
    if canon is None:
        return {"pattern_type": pattern_type, "matches": [], "error": "unknown pattern"}

    # INGRESS bias barrier + chronological order for history-sensitive detectors.
    events = [strip_for_detection(e) for e in src.all_events()]
    events.sort(key=lambda e: str(e.get("timestamp", "")))

    matches = _PATTERN_IMPL[canon](events, threshold, window_minutes)

    # Post-filter: keep only incidents that match the query's scope.
    if filters:
        matches = _filter_matches(matches, filters)

    return {"pattern_type": canon, "matches": matches}


def _filter_matches(
    matches: list[dict[str, Any]], filters: dict[str, str]
) -> list[dict[str, Any]]:
    """Keep only pattern matches whose attributes overlap with ``filters``.

    A match passes if every filter key present in the match dict is equal to
    the filter value.  For ``user_id``, the match's value is sanitized before
    comparison.  For ``source_ip``, we also check whether any of the match's
    event_ids originate from that IP (handles incidents where the match-level
    ``source_ip`` is the *target*, not the attacker).
    """
    result = []
    for m in matches:
        if not _match_passes_filters(m, filters):
            continue
        result.append(m)
    return result


def _match_passes_filters(m: dict[str, Any], filters: dict[str, str]) -> bool:
    """True when match ``m`` is relevant to the analyst's ``filters``."""
    for key, value in filters.items():
        if key not in FILTERABLE_FIELDS:
            continue
        match_val = m.get(key)
        if match_val is None:
            # Field not on the match object — can't disqualify
            continue
        if key == "user_id":
            if sanitize_user_id(str(match_val)) != sanitize_user_id(str(value)):
                return False
        elif str(match_val) != str(value):
            return False
    return True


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
    window_start: Optional[str] = None,
    window_end: Optional[str] = None,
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
        "window_start": window_start,
        "window_end": window_end,
    }


def _pat_brute_force(events, threshold, window_minutes):  # type: ignore[no-untyped-def]
    # Reuses the 2.1 brute-force classifier (10+ external failures / 5 min).
    # Build an index from the already-loaded bias-stripped events so we can
    # pull session_id, user_id, and timestamps through without re-querying.
    event_index = {str(e.get("event_id")): e for e in events}
    matches = []
    for inc in detect_brute_force(events):
        eids = inc["event_ids_cited"]
        evts = [event_index[eid] for eid in eids if eid in event_index]
        # The success event carries the compromised session_id and user_id.
        success_ev = next((e for e in evts if e.get("status") == "success"), None)
        ts_list = [_parse_ts(str(e.get("timestamp", ""))) for e in evts]
        ts_list = [t for t in ts_list if t is not None]
        matches.append(_match(
            "brute_force",
            source_ip=inc["source_ip"],
            event_ids=eids,
            count=len(eids),
            detail=inc["plain_language_summary"],
            session_id=success_ev.get("session_id") if success_ev else None,
            user_id=(
                success_ev.get("user_id")
                if success_ev
                else (inc.get("user_ids") or [None])[0]
            ),
            window_start=min(ts_list).isoformat() if ts_list else None,
            window_end=max(ts_list).isoformat() if ts_list else None,
        ))
    return matches


def _pat_privilege_escalation(events, threshold, window_minutes):  # type: ignore[no-untyped-def]
    event_index = {str(e.get("event_id")): e for e in events}
    matches = []
    for d in detect_privilege_escalation(events):
        evts = [event_index[eid] for eid in d.triggering_event_ids if eid in event_index]
        ts_list = [_parse_ts(str(e.get("timestamp", ""))) for e in evts]
        ts_list = [t for t in ts_list if t is not None]
        matches.append(
            _match(
                "privilege_escalation",
                session_id=d.session_id,
                user_id=d.user_id,
                source_ip=str(evts[0].get("source_ip", "")) if evts else None,
                event_ids=d.triggering_event_ids,
                count=len(d.triggering_event_ids),
                detail=(
                    f"{len(d.triggering_event_ids)} sudo_exec events in session "
                    f"{d.session_id} with no prior sudo history for the user."
                ),
                window_start=min(ts_list).isoformat() if ts_list else None,
                window_end=max(ts_list).isoformat() if ts_list else None,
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
            ts_list = [_parse_ts(str(e.get("timestamp", ""))) for e in evs]
            ts_list = [t for t in ts_list if t is not None]
            matches.append(
                _match(
                    "lateral_movement",
                    session_id=session_id,
                    source_ip=str(evs[0].get("source_ip", "")),
                    user_id=str(evs[0].get("user_id", "")) or None,
                    event_ids=[str(e.get("event_id")) for e in evs],
                    count=len(hosts),
                    detail=(
                        f"ssh_connect reached {len(hosts)} distinct internal hosts "
                        f"in session {session_id}."
                    ),
                    window_start=min(ts_list).isoformat() if ts_list else None,
                    window_end=max(ts_list).isoformat() if ts_list else None,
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
            ts_list = [_parse_ts(str(e.get("timestamp", ""))) for e in evs]
            ts_list = [t for t in ts_list if t is not None]
            matches.append(
                _match(
                    "data_exfiltration",
                    session_id=session_id,
                    source_ip=str(evs[0].get("source_ip", "")),
                    user_id=str(evs[0].get("user_id", "")) or None,
                    event_ids=[str(e.get("event_id")) for e in evs],
                    count=len(evs),
                    detail=(
                        f"{len(evs)} file_download events from external IP "
                        f"{evs[0].get('source_ip')} in session {session_id}."
                    ),
                    window_start=min(ts_list).isoformat() if ts_list else None,
                    window_end=max(ts_list).isoformat() if ts_list else None,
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
# Tool 3: correlate_causal_chain  (Tier 3 -- cross-incident causal graph)
# ---------------------------------------------------------------------------

_SENSITIVE_ACTIONS = {"file_download", "sudo_exec", "role_change"}
_CAUSAL_SLACK_MINUTES = 60


def _post_compromise_events(
    events: list[dict[str, Any]],
    session_id: str,
    after_ts: "datetime",
    window_minutes: int = _CAUSAL_SLACK_MINUTES,
) -> list[dict[str, Any]]:
    """Events in session_id with a sensitive action occurring after after_ts."""
    from datetime import timedelta
    cutoff = after_ts + timedelta(minutes=window_minutes)
    return [
        e for e in events
        if str(e.get("session_id")) == session_id
        and e.get("action") in _SENSITIVE_ACTIONS
        and after_ts <= (_parse_ts(str(e.get("timestamp", ""))) or after_ts) <= cutoff
    ]


def _shared_attribute(
    a: dict[str, Any], b: dict[str, Any]
) -> Optional[tuple[str, str]]:
    """Return (attribute_name, value) for the highest-priority shared field."""
    for attr in ("session_id", "user_id", "source_ip"):
        va = a.get(attr)
        vb = b.get(attr)
        if va and vb and va == vb and va != "-":
            return (attr, va)
    return None


def correlate_causal_chain(
    query_hint: Optional[str] = None,
    temporal_slack_minutes: int = _CAUSAL_SLACK_MINUTES,
    *,
    source: Optional[LogSource] = None,
) -> dict[str, Any]:
    """Discover multi-step causal attack chains across all four detectors.

    Runs all four attack classifiers (via find_pattern), links incidents that
    share a session_id, user_id, or source_ip with the correct temporal order,
    and extends BF chains with any post-compromise sensitive access in the
    compromised session. Returns the chains sorted by length (longest first).
    """
    from datetime import timedelta

    src = source or default_log_source()

    # Step 1: Run all four detectors through the existing find_pattern dispatch.
    # This ensures the bias barrier and synonym mapping are applied consistently.
    incidents: list[dict[str, Any]] = []
    for vector in ("brute_force", "lateral_movement", "privilege_escalation", "data_exfiltration"):
        result = find_pattern(vector, source=src)
        incidents.extend(result.get("matches", []))

    if not incidents:
        return {"causal_chains": [], "matches": []}

    # Step 2: Load full event list for post-compromise lookup and BF step splitting.
    all_events = src.all_events()
    event_index = {str(e.get("event_id")): e for e in all_events}

    # Step 3: Build causal edges between incidents.
    slack = timedelta(minutes=temporal_slack_minutes)
    edges: list[tuple[int, int, str, str]] = []  # (from_idx, to_idx, attr, value)
    for i, a in enumerate(incidents):
        wend_a = _parse_ts(str(a.get("window_end", ""))) if a.get("window_end") else None
        if wend_a is None:
            continue
        for j, b in enumerate(incidents):
            if i == j:
                continue
            wstart_b = _parse_ts(str(b.get("window_start", ""))) if b.get("window_start") else None
            if wstart_b is None:
                continue
            # Forward causality: A must end before B starts, and B must
            # start within `slack` of A ending (not arbitrarily far later).
            if wend_a <= wstart_b <= wend_a + slack:
                link = _shared_attribute(a, b)
                if link:
                    edges.append((i, j, link[0], link[1]))

    # Step 4: Walk from root incidents (no incoming edge) to build chains.
    has_incoming = {j for (_, j, _, _) in edges}
    roots = [i for i in range(len(incidents)) if i not in has_incoming]
    edge_map: dict[int, list[tuple[int, str, str]]] = defaultdict(list)
    for fi, ti, attr, val in edges:
        edge_map[fi].append((ti, attr, val))

    def walk(idx: int, visited: set[int]) -> list[list[dict[str, Any]]]:
        """BFS/DFS returning all chain continuations from this incident."""
        nexts = [(ti, attr) for (ti, attr, _) in edge_map.get(idx, [])]
        if not nexts or idx in visited:
            return [[incidents[idx]]]
        results = []
        for ti, attr in nexts:
            if ti in visited:
                results.append([incidents[idx]])
                continue
            for sub in walk(ti, visited | {idx}):
                step = dict(incidents[idx])
                step["_link_to_next"] = attr
                results.append([step] + sub)
        return results or [[incidents[idx]]]

    raw_chains: list[list[dict[str, Any]]] = []
    for root in roots:
        for chain in walk(root, set()):
            if len(chain) >= 2:
                raw_chains.append(chain)

    # Step 5: Convert incident chains into CausalChainStep-shaped dicts.
    # BF incidents are split into two steps: brute_force (failures) and
    # credential_compromise (success). Then we look for post-compromise
    # sensitive access in the compromised session.
    causal_chains = []
    for chain_idx, raw_chain in enumerate(raw_chains):
        steps: list[dict[str, Any]] = []
        for step_i, inc in enumerate(raw_chain):
            is_last = step_i == len(raw_chain) - 1
            link_to_next = inc.get("_link_to_next") if not is_last else None

            if inc.get("attack_type") == "brute_force":
                eids = inc.get("event_ids", [])
                failure_ids = [
                    eid for eid in eids
                    if event_index.get(eid, {}).get("status") == "failure"
                ]
                success_ids = [
                    eid for eid in eids
                    if event_index.get(eid, {}).get("status") == "success"
                ]
                failure_ts = [
                    _parse_ts(str(event_index[eid].get("timestamp", "")))
                    for eid in failure_ids if eid in event_index
                ]
                failure_ts = [t for t in failure_ts if t]

                steps.append({
                    "label": "brute_force",
                    "event_ids": failure_ids or eids,
                    "window_start": inc.get("window_start"),
                    "window_end": min(failure_ts).isoformat() if failure_ts else inc.get("window_start"),
                    "source_ip": inc.get("source_ip"),
                    "user_id": sanitize_user_id(inc["user_id"]) if inc.get("user_id") else None,
                    "session_id": None,
                    "action_summary": (
                        f"{len(failure_ids)} failed login attempt(s) from "
                        f"{inc.get('source_ip', 'unknown IP')}"
                    ),
                    "link_to_next": "source_ip",
                })

                if success_ids:
                    success_ev = event_index.get(success_ids[-1], {})
                    session_id = str(success_ev.get("session_id", "") or "")
                    success_ts_obj = _parse_ts(str(success_ev.get("timestamp", "")))
                    steps.append({
                        "label": "credential_compromise",
                        "event_ids": success_ids,
                        "window_start": inc.get("window_end"),
                        "window_end": inc.get("window_end"),
                        "source_ip": inc.get("source_ip"),
                        "user_id": sanitize_user_id(inc["user_id"]) if inc.get("user_id") else None,
                        "session_id": session_id or None,
                        "action_summary": (
                            f"Successful login from {inc.get('source_ip', 'unknown IP')} "
                            f"— credentials confirmed compromised"
                        ),
                        "link_to_next": "session_id" if session_id else link_to_next,
                    })

                    # Look for post-compromise sensitive access in this session.
                    if session_id and success_ts_obj:
                        post_evts = _post_compromise_events(
                            all_events, session_id, success_ts_obj
                        )
                        if post_evts:
                            post_ids = [str(e.get("event_id")) for e in post_evts]
                            post_ts = [
                                _parse_ts(str(e.get("timestamp", "")))
                                for e in post_evts
                            ]
                            post_ts = [t for t in post_ts if t]
                            action_counts: dict[str, int] = defaultdict(int)
                            for e in post_evts:
                                action_counts[str(e.get("action", ""))] += 1
                            action_desc = ", ".join(
                                f"{v} {k}" for k, v in action_counts.items()
                            )
                            steps.append({
                                "label": "sensitive_access",
                                "event_ids": post_ids,
                                "window_start": min(post_ts).isoformat() if post_ts else None,
                                "window_end": max(post_ts).isoformat() if post_ts else None,
                                "source_ip": inc.get("source_ip"),
                                "user_id": sanitize_user_id(inc["user_id"]) if inc.get("user_id") else None,
                                "session_id": session_id,
                                "action_summary": (
                                    f"{action_desc} in compromised session {session_id}"
                                ),
                                "link_to_next": None,
                            })
            else:
                steps.append({
                    "label": inc.get("attack_type", "unknown"),
                    "event_ids": inc.get("event_ids", []),
                    "window_start": inc.get("window_start"),
                    "window_end": inc.get("window_end"),
                    "source_ip": inc.get("source_ip"),
                    "user_id": sanitize_user_id(inc["user_id"]) if inc.get("user_id") else None,
                    "session_id": inc.get("session_id"),
                    "action_summary": inc.get("detail", ""),
                    "link_to_next": link_to_next,
                })

        # Only emit chains with at least 2 steps.
        if len(steps) >= 2:
            attack_types = list(dict.fromkeys(s["label"] for s in steps))
            narrative = " → ".join(attack_types)
            causal_chains.append({
                "chain_id": f"chain-{chain_idx + 1}",
                "steps": steps,
                "narrative": narrative,
                "attack_types_involved": attack_types,
            })

    # Deduplicate chains (same set of step labels) and sort longest first.
    seen_sigs: set[str] = set()
    unique_chains = []
    for c in sorted(causal_chains, key=lambda c: len(c["steps"]), reverse=True):
        sig = "|".join(s["label"] for s in c["steps"])
        if sig not in seen_sigs:
            seen_sigs.add(sig)
            unique_chains.append(c)

    # If the analyst's query_hint names a specific vector or entity, promote
    # chains that involve it so the answer is relevant to the question asked.
    if query_hint and unique_chains:
        hint_lower = (query_hint or "").lower()
        hint_patterns = _infer_all_patterns_from_text(query_hint)
        _cp = canonical_pattern(query_hint)
        if _cp and _cp not in hint_patterns:
            hint_patterns.insert(0, _cp)
        # Back-compat: single pattern for user/IP matching below
        hint_pattern = hint_patterns[0] if hint_patterns else None
        # Also check for user/IP mentions in the hint.
        import re as _re
        hint_user = _re.search(r"\bu\d{3,}", hint_lower)
        hint_ip = _re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", hint_lower)

        def _relevance(chain: dict[str, Any]) -> int:
            """Higher = more relevant to the query hint."""
            score = 0
            labels = {s.get("label") for s in chain.get("steps", [])}
            matched_types = sum(1 for hp in hint_patterns if hp in labels)
            score += matched_types * 10
            # Bonus if chain covers ALL requested types
            if hint_patterns and matched_types == len(hint_patterns):
                score += 20
            if hint_user:
                stem = hint_user.group(0).lower()
                if any(
                    str(s.get("user_id", "")).lower().startswith(stem)
                    for s in chain.get("steps", [])
                ):
                    score += 5
            if hint_ip:
                ip = hint_ip.group(0)
                if any(s.get("source_ip") == ip for s in chain.get("steps", [])):
                    score += 5
            return score

        unique_chains.sort(key=lambda c: (_relevance(c), len(c["steps"])), reverse=True)

        # Drop chains that scored 0 when the hint names an entity that
        # actually exists in the detected incidents.  If the entity doesn't
        # appear anywhere we keep everything — the analyst may have mistyped
        # or be asking about a user/IP with no incidents at all.
        all_users = {str(inc.get("user_id", "")).lower() for inc in incidents}
        all_ips = {inc.get("source_ip") for inc in incidents}
        all_types = {inc.get("attack_type") for inc in incidents}

        entity_exists = False
        if hint_user and any(u.startswith(hint_user.group(0)) for u in all_users):
            entity_exists = True
        if hint_ip and hint_ip.group(0) in all_ips:
            entity_exists = True
        if hint_patterns and any(p in all_types for p in hint_patterns):
            entity_exists = True

        if entity_exists:
            filtered = [c for c in unique_chains if _relevance(c) > 0]
            if filtered:
                unique_chains = filtered

    # Fallback: if no cross-incident chain but BF exists, produce the
    # 2-step BF-only chain (failures → success). This guarantees >= 2 steps
    # whenever a BF is detected, even without downstream activity.
    if not unique_chains:
        bf_incidents = [inc for inc in incidents if inc.get("attack_type") == "brute_force"]
        for inc in bf_incidents:
            eids = inc.get("event_ids", [])
            failure_ids = [eid for eid in eids if event_index.get(eid, {}).get("status") == "failure"]
            success_ids = [eid for eid in eids if event_index.get(eid, {}).get("status") == "success"]
            if failure_ids and success_ids:
                success_ev = event_index.get(success_ids[-1], {})
                session_id = str(success_ev.get("session_id", "") or "")
                success_ts_obj = _parse_ts(str(success_ev.get("timestamp", "")))
                steps = [
                    {
                        "label": "brute_force",
                        "event_ids": failure_ids,
                        "window_start": inc.get("window_start"),
                        "window_end": inc.get("window_start"),
                        "source_ip": inc.get("source_ip"),
                        "user_id": sanitize_user_id(inc["user_id"]) if inc.get("user_id") else None,
                        "session_id": None,
                        "action_summary": (
                            f"{len(failure_ids)} failed login attempt(s) from "
                            f"{inc.get('source_ip', 'unknown IP')}"
                        ),
                        "link_to_next": "source_ip",
                    },
                    {
                        "label": "credential_compromise",
                        "event_ids": success_ids,
                        "window_start": inc.get("window_end"),
                        "window_end": inc.get("window_end"),
                        "source_ip": inc.get("source_ip"),
                        "user_id": sanitize_user_id(inc["user_id"]) if inc.get("user_id") else None,
                        "session_id": session_id or None,
                        "action_summary": (
                            f"Successful login from {inc.get('source_ip', 'unknown IP')} "
                            f"— credentials confirmed compromised"
                        ),
                        "link_to_next": None,
                    },
                ]
                if success_ts_obj and session_id:
                    post_evts = _post_compromise_events(all_events, session_id, success_ts_obj)
                    if post_evts:
                        post_ids = [str(e.get("event_id")) for e in post_evts]
                        post_ts = [_parse_ts(str(e.get("timestamp", ""))) for e in post_evts]
                        post_ts = [t for t in post_ts if t]
                        action_counts2: dict[str, int] = defaultdict(int)
                        for e in post_evts:
                            action_counts2[str(e.get("action", ""))] += 1
                        action_desc2 = ", ".join(f"{v} {k}" for k, v in action_counts2.items())
                        steps[-1]["link_to_next"] = "session_id"
                        steps.append({
                            "label": "sensitive_access",
                            "event_ids": post_ids,
                            "window_start": min(post_ts).isoformat() if post_ts else None,
                            "window_end": max(post_ts).isoformat() if post_ts else None,
                            "source_ip": inc.get("source_ip"),
                            "user_id": sanitize_user_id(inc["user_id"]) if inc.get("user_id") else None,
                            "session_id": session_id,
                            "action_summary": f"{action_desc2} in compromised session {session_id}",
                            "link_to_next": None,
                        })
                attack_types = list(dict.fromkeys(s["label"] for s in steps))
                unique_chains.append({
                    "chain_id": "chain-1",
                    "steps": steps,
                    "narrative": " → ".join(attack_types),
                    "attack_types_involved": attack_types,
                })
                break  # one fallback chain is enough

    # Scope raw incident matches to the query hint so the events table only
    # shows incidents relevant to the analyst's question.
    filtered_incidents = incidents
    if query_hint:
        import re as _re2
        hint_lower2 = query_hint.lower()
        hint_user2 = _re2.search(r"\bu\d{3,}", hint_lower2)
        hint_ip2 = _re2.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", hint_lower2)
        hint_session2 = _re2.search(r"\bsess_[0-9a-f]+", hint_lower2)
        hint_patterns2 = _infer_all_patterns_from_text(query_hint)
        _cp2 = canonical_pattern(query_hint)
        if _cp2 and _cp2 not in hint_patterns2:
            hint_patterns2.insert(0, _cp2)

        if hint_user2 or hint_ip2 or hint_session2 or hint_patterns2:
            def _match_incident(inc: dict[str, Any]) -> bool:
                if hint_patterns2 and inc.get("attack_type") in hint_patterns2:
                    return True
                if hint_user2 and str(inc.get("user_id", "")).lower().startswith(hint_user2.group(0)):
                    return True
                if hint_ip2 and inc.get("source_ip") == hint_ip2.group(0):
                    return True
                if hint_session2 and str(inc.get("session_id", "")) == hint_session2.group(0):
                    return True
                return False

            scoped = [inc for inc in incidents if _match_incident(inc)]
            if scoped:
                filtered_incidents = scoped

    return {"causal_chains": unique_chains, "matches": filtered_incidents}


# ---------------------------------------------------------------------------
# Tool 3 (legacy): correlate_sequence  (Tier 2 -- causal chain)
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

    Tries the RAG vector store first (when the API layer has registered one via
    ``reasoning_trace.set_policy_store``). Falls back to the static
    :data:`PLAYBOOK_CITATIONS` dict so CI and offline runs still work.
    """
    # --- RAG path: real vector-similarity search against ingested playbook PDFs.
    rag_result = _try_rag_citation(query)
    if rag_result is not None:
        return rag_result

    # --- Static fallback: hardcoded PLAYBOOK_CITATIONS dict.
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


def _try_rag_citation(query: str) -> dict[str, Any] | None:
    """Attempt a RAG vector-similarity lookup. Returns None if unavailable."""
    try:
        from backend.orchestrator.reasoning_trace import _policy_store
    except ImportError:
        return None
    if _policy_store is None:
        return None
    try:
        hit = _policy_store.get_playbook_citation(query)
    except Exception:
        return None
    if hit is None:
        return None

    section = hit.get("section") or ""
    title = hit.get("title") or ""
    section_str = f"Section {section}: {title}" if section and title else None
    canon = canonical_pattern(query) or _infer_pattern_from_text(query)
    return {
        "attack_type": canon,
        "section": section,
        "title": title,
        "reference": None,
        "snippet": hit.get("text"),
        "playbook_section": section_str,
        "pdf_name": hit.get("name"),
        "page": hit.get("page"),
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


def _infer_all_patterns_from_text(text: str) -> list[str]:
    """Return ALL canonical attack patterns mentioned in *text*."""
    lowered = str(text).lower()
    found: list[str] = []
    seen: set[str] = set()
    for synonym, canon in _PATTERN_SYNONYMS.items():
        if canon in seen:
            continue
        if synonym.replace("_", " ") in lowered or synonym in lowered:
            found.append(canon)
            seen.add(canon)
    return found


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
                "sort": {
                    "type": "string",
                    "enum": ["asc", "desc"],
                    "description": "Sort order by timestamp: 'asc' (oldest first, default) or 'desc' (newest first).",
                },
                "limit": {
                    "type": "integer",
                    "description": "Max events to return. Default 100.",
                },
            },
        },
    },
    {
        "name": "aggregate_logs",
        "description": (
            "Group log events by a field and count occurrences. Use this for "
            "questions like 'which IP had the most failed logins?', 'how many "
            "distinct users logged in?', 'what are the top source IPs?'. "
            "Never group by demographic fields."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "group_by": {
                    "type": "string",
                    "enum": ["source_ip", "user_id", "action", "status", "resource", "session_id"],
                    "description": "Field to group events by.",
                },
                "filters": {
                    "type": "object",
                    "description": "Optional pre-filter (same keys as query_logs filters).",
                    "properties": {
                        "source_ip": {"type": "string"},
                        "user_id": {"type": "string"},
                        "action": {"type": "string"},
                        "status": {"type": "string", "enum": ["success", "failure"]},
                        "resource": {"type": "string"},
                        "session_id": {"type": "string"},
                    },
                },
                "metric": {
                    "type": "string",
                    "enum": ["count", "distinct_users", "distinct_ips"],
                    "description": "What to count per group. Default: 'count' (number of events).",
                },
                "limit": {
                    "type": "integer",
                    "description": "Max groups to return, sorted descending. Default 20.",
                },
            },
            "required": ["group_by"],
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
                "filters": {
                    "type": "object",
                    "description": (
                        "Optional scope filters (source_ip, user_id, session_id) "
                        "to return only incidents matching the analyst's question."
                    ),
                },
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
        "name": "correlate_causal_chain",
        "description": (
            "Discover multi-step causal attack chains across all detectors. "
            "Use for compound temporal questions like 'did X lead to Y?' or "
            "'did the brute-force login result in sensitive file access?'. "
            "Returns walkable step-by-step chains linking incident types."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "query_hint": {
                    "type": "string",
                    "description": "Optional free-text to filter which attack types to include.",
                },
                "temporal_slack_minutes": {
                    "type": "integer",
                    "description": "Maximum minutes between incident window_end and next window_start. Default 60.",
                },
            },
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
    "aggregate_logs": aggregate_logs,
    "find_pattern": find_pattern,
    "correlate_sequence": correlate_sequence,
    "correlate_causal_chain": correlate_causal_chain,
    "retrieve_playbook": retrieve_playbook,
}
