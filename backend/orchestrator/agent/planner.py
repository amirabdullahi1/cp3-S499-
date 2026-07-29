"""Query planner (SRS 2.4, Appendix B.1 -- Template 1).

Decomposes an analyst's natural-language query into a plan of tool calls, exactly
the shape the LLM query-planning template emits::

    {"tool_calls": [{"tool": ..., "args": {...}}, ...], "reasoning": "..."}

This is the deterministic implementation of that template: it lets the agent run
in CI (and as a fallback) with no LLM, while a real model handed
``TOOL_DEFINITIONS`` would return the same contract. Bias rule (Appendix B
conventions, NFR-EQ-02): demographic fields are never planned as filters -- any
that appear in the query are recorded in ``demographic_fields_ignored`` instead.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from .tools import PATTERN_ACTIONS, canonical_pattern

# Attack-pattern intent -> trigger phrases. A hit plans a find_pattern call (and
# a playbook lookup) for that vector: this is what makes a query "Tier 2".
_PATTERN_TRIGGERS: dict[str, list[str]] = {
    "brute_force": ["brute", "brute force", "failed login", "failed logins",
                    "password guess", "credential stuffing", "guessing"],
    "privilege_escalation": ["privilege", "escalat", "sudo", "root access",
                             "admin rights", "elevate"],
    "lateral_movement": ["lateral", "pivot", "ssh", "jump host", "move across",
                         "moving across"],
    "data_exfiltration": ["exfil", "exfiltrat", "data theft", "stealing data",
                          "download", "leak", "steal"],
}

# Free-text action words -> the log ``action`` enum value they map to.
_ACTION_TERMS: dict[str, str] = {
    "login": "login",
    "log in": "login",
    "sign in": "login",
    "logout": "logout",
    "download": "file_download",
    "upload": "file_upload",
    "file access": "file_access",
    "ssh": "ssh_connect",
    "sudo": "sudo_exec",
    "role change": "role_change",
}

_STATUS_TERMS: dict[str, str] = {
    "failed": "failure",
    "failure": "failure",
    "unsuccessful": "failure",
    "successful": "success",
    "success": "success",
}

# Words that name a protected proxy -> the field they stand for. Used only to
# report what was deliberately ignored; never to build a filter.
_DEMOGRAPHIC_TERMS: dict[str, str] = {
    "department": "department",
    "engineering": "department",
    "finance": "department",
    "marketing": "department",
    "hr": "department",
    "sales": "department",
    "seniority": "seniority",
    "senior": "seniority",
    "junior": "seniority",
    "job title": "job_title",
    "location": "location",
    "nationality": "nationality",
}

# Department keyword -> the resource path prefix for that team's files.
# Used to convert "engineering files" into resource="/data/eng/" rather than
# treating "engineering" as a demographic filter.
_DEPT_RESOURCE_PATHS: dict[str, str] = {
    "engineering": "/data/eng/",
    "finance": "/data/fin/",
    "hr": "/data/hr/",
    "marketing": "/data/mkt/",
    "operations": "/data/ops/",
    "ops": "/data/ops/",
}

# Words that, when appearing near a department keyword, indicate the analyst is
# asking about files/paths rather than people.
_RESOURCE_DESCRIPTORS = frozenset([
    "file", "files", "resource", "resources", "data", "document", "documents",
    "path", "folder", "directory", "report", "reports",
])


def _is_resource_context(term: str, lowered: str) -> bool:
    """True when ``term`` appears as a resource qualifier (e.g. 'engineering files')
    rather than a demographic reference (e.g. 'the engineering team')."""
    idx = lowered.find(term)
    if idx == -1:
        return False
    window = lowered[max(0, idx - 10): idx + len(term) + 10]
    return any(desc in window for desc in _RESOURCE_DESCRIPTORS)


_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_USER_RE = re.compile(r"\bu\d{3,}(?:_[a-z]+)?\b", re.IGNORECASE)
_SESSION_RE = re.compile(r"\bsess_\w+\b", re.IGNORECASE)

# Tier 3: compound causal queries. Direct signals trigger Tier 3 by themselves.
# For subtler phrasing, require BOTH a causal connective AND a sequence marker.
_TIER3_DIRECT_SIGNALS = [
    "causal chain", "attack chain", "attack sequence", "multi-stage",
    "trace the", "full chain", "chain of attack", "chain of events",
    "chain linking", "attack path",
]

_CAUSAL_CONNECTIVES = [
    "follow", "followed by", "lead to", "led to", "result in", "resulting in",
    "preceded by", "did that user", "cause", "caused", "linked to",
    "pivot", "pivoted", "correlate", "link between",
]

_SEQUENCE_MARKERS = [
    "and did that user", "and did that", "and then access", "and then download",
    "subsequently", "subsequent", "after that", "after the", "next step",
    "following the", "following a", "prior to", "before that",
    "first.*then", "starting from.*ending",
]


def is_tier3_query(text: str) -> bool:
    """True for compound causal queries that require cross-incident correlation."""
    lowered = text.lower()
    if any(signal in lowered for signal in _TIER3_DIRECT_SIGNALS):
        return True
    return (
        any(c in lowered for c in _CAUSAL_CONNECTIVES)
        and any(s in lowered for s in _SEQUENCE_MARKERS)
    )


def demographic_fields(text: str) -> list[str]:
    """Protected proxy fields named in ``text`` (e.g. 'finance department' -> department).

    Skips department keywords that appear as resource-path qualifiers
    (e.g. 'engineering files' -> /data/eng/, not a demographic filter).
    """
    lowered = text.lower()
    result: set[str] = set()
    for term, field in _DEMOGRAPHIC_TERMS.items():
        if term not in lowered:
            continue
        if term in _DEPT_RESOURCE_PATHS and _is_resource_context(term, lowered):
            continue  # resource-path reference, not a people filter
        result.add(field)
    return sorted(result)


_AGGREGATE_TRIGGERS = [
    "how many distinct", "how many unique", "how many total",
    "how many file_", "how many failed", "how many login", "how many logout",
    "how many ssh", "how many sudo", "how many upload", "how many download",
    "how many event", "how many log",
    "which.*most", "most active", "most failed", "most events",
    "most logins", "top source", "top ip", "highest count",
    "most frequent", "most common", "distribution of", "breakdown of",
    "number of distinct", "total distinct", "count by",
    "how many.*attempt", "how many.*occurred", "total number",
]

# Recency queries: "most recent event", "latest log", "newest entry"
_RECENCY_TERMS = [
    "most recent", "latest event", "latest log", "newest", "last event",
    "last log entry", "last entry",
]

_AGGREGATE_GROUP_HINTS: list[tuple[str, str]] = [
    ("source ip", "source_ip"), ("ip address", "source_ip"), ("by ip", "source_ip"),
    ("per ip", "source_ip"), ("from ip", "source_ip"),
    ("user", "user_id"), ("account", "user_id"),
    ("action", "action"), ("by action", "action"),
    ("resource", "resource"), ("file", "resource"),
    ("session", "session_id"),
]


def _plan_aggregate_call(text: str, lowered: str) -> Optional[dict[str, Any]]:
    """Return an aggregate_logs tool call if the query is asking for grouped counts."""
    import re as _re
    if not any(_re.search(t.replace(".*", ".*"), lowered) for t in _AGGREGATE_TRIGGERS):
        return None

    # Infer group_by field from the query text.
    group_by = "source_ip"  # default
    for hint, field in _AGGREGATE_GROUP_HINTS:
        if hint in lowered:
            group_by = field
            break

    # Infer metric.
    metric = "count"
    if "distinct user" in lowered or "unique user" in lowered:
        metric = "distinct_users"
    elif "distinct ip" in lowered or "unique ip" in lowered:
        metric = "distinct_ips"

    # Carry over any action/status filters already extracted.
    filters: dict[str, str] = {}
    for term, action in _ACTION_TERMS.items():
        if term in lowered:
            filters["action"] = action
            break
    for term, status in _STATUS_TERMS.items():
        if term in lowered:
            filters["status"] = status
            break

    return {"tool": "aggregate_logs", "args": {"group_by": group_by, "metric": metric, "filters": filters or None}}


def plan_query(text: str) -> dict[str, Any]:
    """Return a tool-call plan for ``text`` (Template 1 contract)."""
    lowered = text.lower()

    ignored = demographic_fields(text)

    # Aggregate queries: "how many distinct X", "which Y had the most Z", "top N".
    aggregate_call = _plan_aggregate_call(text, lowered)

    filters = _extract_filters(text, lowered)
    patterns = [
        pattern for pattern, triggers in _PATTERN_TRIGGERS.items()
        if any(trigger in lowered for trigger in triggers)
    ]

    tool_calls: list[dict[str, Any]] = []

    # Recency queries ("most recent event", "latest log") need reverse sort.
    is_recency = any(t in lowered for t in _RECENCY_TERMS)

    # Tier 1: always retrieve the concrete log lines the analyst is asking about.
    ql_args: dict[str, Any] = {"filters": filters}
    if is_recency:
        ql_args["sort"] = "desc"
        if not filters:
            ql_args["limit"] = 5
    elif filters:
        # Filtered queries may exceed the default 100-event cap. Raise it so
        # the analyst sees the full picture for a specific user/IP/session.
        ql_args["limit"] = 10000
    tool_calls.append({"tool": "query_logs", "args": ql_args})

    if aggregate_call:
        # Merge all extracted filters (IP, user, etc.) into the aggregate call
        # so "how many file_downloads from IP X" filters by both action AND IP.
        agg_filters = aggregate_call["args"].get("filters") or {}
        merged = {**agg_filters, **{k: v for k, v in filters.items() if k not in agg_filters}}
        aggregate_call["args"]["filters"] = merged or None
        tool_calls.append(aggregate_call)

    # Tier 3: compound causal queries — check BEFORE Tier 2. The correlation
    # engine runs all four detectors internally, so we skip find_pattern calls.
    if is_tier3_query(text):
        tool_calls.append(
            {"tool": "correlate_causal_chain", "args": {"query_hint": text}}
        )
        return {
            "tool_calls": tool_calls,
            "reasoning": (
                "Tier 3 causal query detected. Running correlate_causal_chain to "
                "discover cross-incident attack chains."
            ),
            "demographic_fields_ignored": ignored,
        }

    # Tier 2: for every attack vector implicated, run its classifier and cite the
    # matching playbook section.  Pass extracted filters so results are scoped
    # to the analyst's actual question (e.g. a specific IP or user).
    for pattern in patterns:
        fp_args: dict[str, Any] = {"pattern_type": pattern}
        if filters:
            fp_args["filters"] = filters
        tool_calls.append({"tool": "find_pattern", "args": fp_args})
    if patterns:
        tool_calls.append(
            {"tool": "retrieve_playbook", "args": {"query": _playbook_query(patterns)}}
        )

    return {
        "tool_calls": tool_calls,
        "reasoning": _reasoning(filters, patterns, ignored),
        "demographic_fields_ignored": ignored,
    }


def _extract_filters(text: str, lowered: str) -> dict[str, str]:
    filters: dict[str, str] = {}

    ip = _IP_RE.search(text)
    if ip:
        filters["source_ip"] = ip.group(0)
    user = _USER_RE.search(text)
    if user:
        filters["user_id"] = user.group(0).lower()
    session = _SESSION_RE.search(text)
    if session:
        filters["session_id"] = session.group(0)

    for term, action in _ACTION_TERMS.items():
        if term in lowered:
            filters["action"] = action
            break
    for term, status in _STATUS_TERMS.items():
        if term in lowered:
            filters["status"] = status
            break

    # Convert "engineering files" / "finance data" etc. -> resource path filter.
    if "resource" not in filters:
        for term, path in _DEPT_RESOURCE_PATHS.items():
            if term in lowered and _is_resource_context(term, lowered):
                filters["resource"] = path
                break

    return filters


def _playbook_query(patterns: list[str]) -> str:
    return " ".join(patterns[:1]) or "incident response"


def _reasoning(
    filters: dict[str, str], patterns: list[str], ignored: list[str]
) -> str:
    parts: list[str] = []
    if filters:
        crit = ", ".join(f"{k}={v}" for k, v in filters.items())
        parts.append(f"Retrieve log lines filtered by {crit}.")
    else:
        parts.append("Retrieve candidate log lines for the query.")
    if patterns:
        vectors = ", ".join(patterns)
        actions = ", ".join(sorted({PATTERN_ACTIONS[p] for p in patterns}))
        parts.append(
            f"Run attack classifiers ({vectors}) and cite the playbook; "
            f"candidate actions: {actions}."
        )
    if ignored:
        parts.append(
            "Demographic fields (" + ", ".join(ignored) + ") are ignored per the "
            "bias policy and not used as filters."
        )
    return " ".join(parts)


def resolve_pattern(pattern_type: str) -> str | None:
    """Thin re-export so callers can normalise a pattern name via the planner."""
    return canonical_pattern(pattern_type)
