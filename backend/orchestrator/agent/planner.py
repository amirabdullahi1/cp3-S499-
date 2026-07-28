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
from typing import Any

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

_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_USER_RE = re.compile(r"\bu\d{3,}\b", re.IGNORECASE)
_SESSION_RE = re.compile(r"\bsess_\w+\b", re.IGNORECASE)

# Tier 3: compound causal queries require BOTH a causal connective AND a
# temporal/sequential marker. Using AND (not OR) prevents single-clause Tier 2
# queries like "Did the brute force succeed?" from false-triggering on "did the".
_CAUSAL_CONNECTIVES = [
    "follow", "followed by", "lead to", "led to", "result in", "resulting in",
    "preceded by", "did that user", "cause", "caused", "linked to",
]
# Keep sequence markers unambiguous multi-clause patterns only.
_SEQUENCE_MARKERS = [
    "and did that user", "and did that", "and then access", "and then download",
    "subsequently", "after that", "next step", "following the",
]


def is_tier3_query(text: str) -> bool:
    """True for compound causal queries that require cross-incident correlation."""
    lowered = text.lower()
    return (
        any(c in lowered for c in _CAUSAL_CONNECTIVES)
        and any(s in lowered for s in _SEQUENCE_MARKERS)
    )


def demographic_fields(text: str) -> list[str]:
    """Protected proxy fields named in ``text`` (e.g. 'finance' -> department).

    Used both to record what a plan deliberately ignored and, at answer time, to
    guarantee the bias-exclusion note is stated.
    """
    lowered = text.lower()
    return sorted({
        field for term, field in _DEMOGRAPHIC_TERMS.items() if term in lowered
    })


def plan_query(text: str) -> dict[str, Any]:
    """Return a tool-call plan for ``text`` (Template 1 contract)."""
    lowered = text.lower()

    ignored = demographic_fields(text)

    filters = _extract_filters(text, lowered)
    patterns = [
        pattern for pattern, triggers in _PATTERN_TRIGGERS.items()
        if any(trigger in lowered for trigger in triggers)
    ]

    tool_calls: list[dict[str, Any]] = []

    # Tier 1: always retrieve the concrete log lines the analyst is asking about.
    # Even with no explicit filter we run query_logs so a broad question still
    # returns evidence to ground the answer.
    tool_calls.append({"tool": "query_logs", "args": {"filters": filters}})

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
    # matching playbook section.
    for pattern in patterns:
        tool_calls.append({"tool": "find_pattern", "args": {"pattern_type": pattern}})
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
