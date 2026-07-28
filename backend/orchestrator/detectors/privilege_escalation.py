"""
Privilege Escalation Detector

Attack Vector: 2+ sudo_exec in same session_id with no prior sudo history for that user.
IoC Fields: action, session_id, user_id
Recommended Action: REVOKE_ACCESS
"""

from dataclasses import dataclass
from typing import Any
from collections import defaultdict


@dataclass
class Detection:
    """Represents a single attack detection."""
    user_id: str
    session_id: str
    triggering_event_ids: list[str]
    confidence: float
    # Optional: set by IP-centric detectors (e.g. brute force) so the
    # reasoning trace can cite the source IP. None for session-centric vectors.
    source_ip: str | None = None


def detect_privilege_escalation(logs: list[dict[str, Any]]) -> list[Detection]:
    """
    Detect privilege escalation attacks: 2+ sudo_exec in same session_id
    with no prior sudo history for that user.

    Args:
        logs: List of log event dicts, sorted by timestamp.

    Returns:
        List of Detection objects for privilege escalation attacks.
    """
    detections = []

    # Determine "first sudo" by actual event time, not input order — logs
    # aren't guaranteed to arrive pre-sorted.
    logs = sorted(logs, key=lambda e: e["timestamp"])

    # Map each user to their first sudo_exec event globally (if any)
    user_first_sudo: dict[str, dict[str, Any]] = {}
    for log in logs:
        if log["action"] == "sudo_exec" and log["user_id"] not in user_first_sudo:
            user_first_sudo[log["user_id"]] = log

    # Group sudo_exec by session_id within each user
    user_sudo_sessions: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for log in logs:
        if log["action"] == "sudo_exec":
            key = (log["user_id"], log["session_id"])
            user_sudo_sessions[key].append(log)

    def _earliest(events: list[dict[str, Any]]) -> str:
        """Earliest timestamp in a session (string compare is safe: all
        timestamps are ISO-8601 UTC, so lexical order == chronological)."""
        return min(e["timestamp"] for e in events)

    # A session that is itself an escalation burst (2+ sudos) is an *attack*,
    # not evidence that the user routinely uses sudo. Excluding bursts from the
    # history baseline is what lets a repeat offender be detected more than
    # once -- previously the user's first burst became their "first sudo" and
    # silently immunised every later escalation by that same user.
    routine_sudo_by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for (user_id, _session_id), sudo_events in user_sudo_sessions.items():
        if len(sudo_events) < 2:
            routine_sudo_by_user[user_id].extend(sudo_events)

    # Check each sudo session: 2+ sudos + no prior routine sudo = alert
    for (user_id, session_id), sudo_events in user_sudo_sessions.items():
        if len(sudo_events) < 2:
            continue

        session_start = _earliest(sudo_events)
        # Prior history = routine (non-burst) sudo by this user, in another
        # session, before this session's first sudo.
        has_prior_history = any(
            e["session_id"] != session_id and e["timestamp"] < session_start
            for e in routine_sudo_by_user.get(user_id, [])
        )

        if not has_prior_history:
            event_ids = sorted([e["event_id"] for e in sudo_events])
            detections.append(Detection(
                user_id=user_id,
                session_id=session_id,
                triggering_event_ids=event_ids,
                confidence=0.95,  # High confidence: deterministic rule
            ))

    return detections
