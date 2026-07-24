"""
End-to-end test: lateral_movement.py detector -> reasoning_trace.py system.

Verifies the session-centric lateral-movement detector plugs into the
reasoning-trace pipeline and produces a well-formed ReasoningTrace.
"""

from datetime import datetime, timedelta, timezone

from backend.orchestrator.detectors import detect_lateral_movement
from backend.orchestrator.reasoning_trace import build_reasoning_trace

BASE = datetime(2026, 6, 24, 10, 0, 0, tzinfo=timezone.utc)


def _ssh(event_id: str, host: str, offset_s: int,
         status: str = "success", session_id: str = "sess_abcd1234",
         user_id: str = "alice") -> dict:
    """Build a single ssh_connect log event matching the corpus schema."""
    ts = (BASE + timedelta(seconds=offset_s)).isoformat().replace("+00:00", "Z")
    return {
        "event_id": event_id,
        "source_ip": "185.44.12.3",
        "user_id": user_id,
        "action": "ssh_connect",
        "status": status,
        "timestamp": ts,
        "session_id": session_id,
        "resource": host,
    }


def _lateral_movement_logs() -> list[dict]:
    """6 successful ssh_connects to distinct internal hosts in one session."""
    return [
        _ssh(f"LM-{i:05d}", f"10.0.5.{i}", offset_s=i * 20)
        for i in range(1, 7)  # 6 distinct internal hosts
    ]


def test_detector_finds_single_lateral_movement_incident() -> None:
    detections = detect_lateral_movement(_lateral_movement_logs())
    assert len(detections) == 1

    det = detections[0]
    assert det.session_id == "sess_abcd1234"
    assert det.user_id == "alice"
    assert det.confidence == 0.95
    assert len(det.triggering_event_ids) == 6


def test_no_incident_below_threshold() -> None:
    logs = [
        _ssh(f"LM-{i:05d}", f"10.0.5.{i}", offset_s=i * 20)
        for i in range(1, 5)  # only 4 distinct hosts -> below threshold of 5
    ]
    assert detect_lateral_movement(logs) == []


def test_external_hosts_not_counted() -> None:
    """External (non-10.0.x.x) hosts don't count toward the threshold."""
    logs = [
        _ssh("LM-1", "10.0.5.1", offset_s=0),
        _ssh("LM-2", "10.0.5.2", offset_s=20),
        _ssh("LM-3", "10.0.5.3", offset_s=40),
        _ssh("LM-4", "10.0.5.4", offset_s=60),
        # These external hosts push the raw count to 6, but only 4 are internal.
        _ssh("LM-5", "203.0.113.9", offset_s=80),
        _ssh("LM-6", "198.51.100.7", offset_s=100),
    ]
    assert detect_lateral_movement(logs) == []


def test_failed_ssh_connect_not_counted() -> None:
    """A failed connection never reached the host, so it isn't a hop."""
    logs = [
        _ssh(f"LM-{i:05d}", f"10.0.5.{i}", offset_s=i * 20)
        for i in range(1, 6)  # 5 successful hosts
    ]
    # A failed connect to a 6th host must not push us over on its own, and
    # removing one success must drop us below threshold.
    logs = logs[:4]  # 4 successful internal hosts
    logs.append(_ssh("LM-99999", "10.0.5.99", offset_s=200, status="failure"))
    assert detect_lateral_movement(logs) == []


def test_distinct_hosts_only() -> None:
    """Repeated connects to the SAME host count as one distinct host."""
    logs = [
        _ssh(f"LM-{i:05d}", "10.0.5.1", offset_s=i * 20)
        for i in range(6)  # 6 events, but all to a single host
    ]
    assert detect_lateral_movement(logs) == []


def test_lateral_movement_flows_into_reasoning_trace() -> None:
    detections = detect_lateral_movement(_lateral_movement_logs())
    logs = _lateral_movement_logs()

    trace = build_reasoning_trace(
        detection=detections[0],
        attack_type="lateral_movement",
        logs=logs,
    )

    # Session-centric vectors have no source_ip, so the incident id keys on the
    # full (unique) session id.
    assert trace.incident_id == "INC-lateral_movement-sess_abcd1234"
    assert trace.attack_type == "lateral_movement"
    assert trace.recommended_action == "ESCALATE_TO_HUMAN"
    assert trace.playbook_section.startswith("Section 3.1")
    assert trace.confidence == 0.95
    assert len(trace.triggering_event_ids) == 6
    assert "lateral movement" in trace.plain_language_summary
