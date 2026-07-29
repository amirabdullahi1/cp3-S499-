"""
Lateral Movement Detector

Attack Vector: A single user session initiating successful SSH connections to
5+ distinct internal hosts (attack_signatures.md §2).
IoC Fields: action, resource, session_id, source_ip
Recommended Action: ESCALATE_TO_HUMAN
"""

from collections import defaultdict

from .privilege_escalation import Detection

# 5+ distinct internal hosts in one session (attack_signatures.md §2).
THRESHOLD = 5


def is_internal_host(resource: str) -> bool:
    """True for internal hosts (10.0.x.x). Lateral movement is defined as
    hopping across *internal* hosts, so only 10.0.x.x targets count toward the
    threshold (attack_signatures.md §2)."""
    from backend.orchestrator.agent.tools import _is_internal
    return _is_internal(resource)


def detect_lateral_movement(logs: list[dict]) -> list[Detection]:
    """
    Detect lateral movement: successful ssh_connect to 5+ distinct internal
    hosts within a single session_id.

    Args:
        logs: List of log event dicts (schema: event_id, source_ip, user_id,
            action, status, timestamp, session_id, resource, ...).

    Returns:
        List of Detection objects, one per lateral-movement incident.
    """
    # A failed connection never reached the host, so only successful
    # ssh_connect events count toward a lateral-movement chain.
    ssh_success = [
        e for e in logs
        if e.get("action") == "ssh_connect" and e.get("status") == "success"
    ]

    # Lateral movement is bounded by a single session, so group by session_id.
    by_session: dict[str, list[dict]] = defaultdict(list)
    for event in ssh_success:
        by_session[event["session_id"]].append(event)

    detections: list[Detection] = []
    for session_id, events in by_session.items():
        # Only internal hosts count toward the distinct-host count.
        internal_events = [
            e for e in events if is_internal_host(e.get("resource", ""))
        ]
        distinct_hosts = {e["resource"] for e in internal_events}

        if len(distinct_hosts) >= THRESHOLD:
            internal_events.sort(key=lambda e: e["timestamp"])
            detections.append(Detection(
                user_id=internal_events[0]["user_id"],
                session_id=session_id,
                triggering_event_ids=sorted(
                    e["event_id"] for e in internal_events
                ),
                confidence=0.95,  # Deterministic threshold rule -> high confidence
            ))

    return detections
