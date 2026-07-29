"""
Data Exfiltration Detector

Attack Vector: 10+ file_download events from an external source_ip within a
single session (attack_signatures.md §4).
IoC Fields: action, source_ip, session_id, resource
Recommended Action: BLOCK_IP
"""

from collections import defaultdict

from .privilege_escalation import Detection

# 10+ downloads in one session (attack_signatures.md §4).
THRESHOLD = 10


def is_external_ip(ip: str) -> bool:
    """True for external (non-RFC 1918) addresses. Exfiltration requires an
    *external* destination; high-volume downloads within private ranges are
    normal activity, not exfiltration (attack_signatures.md §4)."""
    from backend.orchestrator.agent.tools import _is_internal
    return bool(ip) and not _is_internal(ip)


def detect_data_exfiltration(logs: list[dict]) -> list[Detection]:
    """
    Detect data exfiltration: 10+ successful file_download events from an
    external source_ip within a single session_id.

    Args:
        logs: List of log event dicts (schema: event_id, source_ip, user_id,
            action, status, timestamp, session_id, resource, ...).

    Returns:
        List of Detection objects, one per exfiltration incident.
    """
    # Only *successful* file_download events to an external destination count. A
    # failed download transferred no data (so it is not exfiltration), and bulk
    # downloads inside the internal 10.0.x.x network are normal activity; both
    # are excluded.
    downloads = [
        e for e in logs
        if e.get("action") == "file_download"
        and e.get("status") == "success"
        and is_external_ip(e.get("source_ip", ""))
    ]

    # Exfiltration is bounded by a single session, so group by session_id.
    by_session: dict[str, list[dict]] = defaultdict(list)
    for event in downloads:
        by_session[event["session_id"]].append(event)

    detections: list[Detection] = []
    for session_id, events in by_session.items():
        if len(events) >= THRESHOLD:
            events.sort(key=lambda e: e["timestamp"])
            detections.append(Detection(
                user_id=events[0]["user_id"],
                session_id=session_id,
                triggering_event_ids=sorted(e["event_id"] for e in events),
                confidence=0.95,  # Deterministic threshold rule -> high confidence
            ))
    return detections
