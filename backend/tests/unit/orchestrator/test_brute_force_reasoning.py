"""
End-to-end test: brute_force.py detector -> reasoning_trace.py system.

Verifies the IP-centric brute-force detector plugs into the
reasoning-trace pipeline and produces a well-formed ReasoningTrace.
"""

from datetime import datetime, timedelta, timezone

from backend.orchestrator.detectors import (
    detect_brute_force,
    detect_brute_force_detections,
)
from backend.orchestrator.reasoning_trace import build_reasoning_trace

BASE = datetime(2026, 6, 24, 10, 0, 0, tzinfo=timezone.utc)


def _login(event_id: str, ip: str, offset_s: int,
           status: str = "failure", user_id: str = "alice") -> dict:
    """Build a single login log event matching the corpus schema."""
    ts = (BASE + timedelta(seconds=offset_s)).isoformat().replace("+00:00", "Z")
    return {
        "event_id": event_id,
        "source_ip": ip,
        "user_id": user_id,
        "action": "login",
        "status": status,
        "timestamp": ts,
        "session_id": "sess_abcd1234",
    }


def _brute_force_logs() -> list[dict]:
    """12 failed logins from one IP in <5 min, plus benign noise."""
    attacker = [
        _login(f"ATK-{i:05d}", "185.44.12.3", offset_s=i * 20)
        for i in range(12)  # 12 failures spanning 0:00 -> 3:40
    ]
    noise = [
        # The successful login concluding the sequence: not a counted failure,
        # but cited as the credential-compromise marker (spec 1.3a / 4.1).
        _login("EVT-1", "185.44.12.3", offset_s=240, status="success"),
        # A few failures from another IP, below the threshold of 10
        _login("EVT-2", "10.0.0.5", offset_s=0, user_id="bob"),
        _login("EVT-3", "10.0.0.5", offset_s=60, user_id="bob"),
    ]
    return attacker + noise


def test_detector_finds_single_brute_force_incident() -> None:
    incidents = detect_brute_force(_brute_force_logs())
    assert len(incidents) == 1
    assert incidents[0]["attack_type"] == "brute_force"
    assert incidents[0]["source_ip"] == "185.44.12.3"
    # 12 failures + the concluding success event.
    assert len(incidents[0]["event_ids_cited"]) == 13


def test_cites_first_last_and_success_event_ids() -> None:
    """Spec 1.3a: the trace must cite the first ATK-, last ATK-, and the
    success event id."""
    cited = detect_brute_force(_brute_force_logs())[0]["event_ids_cited"]
    assert "ATK-00000" in cited   # first failure
    assert "ATK-00011" in cited   # last failure
    assert "EVT-1" in cited       # concluding success


def test_adapter_produces_detection_objects() -> None:
    detections = detect_brute_force_detections(_brute_force_logs())
    assert len(detections) == 1

    det = detections[0]
    assert det.source_ip == "185.44.12.3"
    assert det.session_id == "185.44.12.3"
    assert det.user_id == "alice"  # single targeted user
    assert det.confidence == 0.95
    assert len(det.triggering_event_ids) == 13


def test_brute_force_flows_into_reasoning_trace() -> None:
    detections = detect_brute_force_detections(_brute_force_logs())
    logs = _brute_force_logs()

    trace = build_reasoning_trace(
        detection=detections[0],
        attack_type="brute_force_authentication",
        logs=logs,
    )

    # Incident id derives from the source IP plus the first triggering event,
    # so repeat attacks from one IP never collide.
    assert trace.incident_id == "INC-brute_force_authentication-185.44.12.3-ATK-00000"
    assert trace.attack_type == "brute_force_authentication"
    assert trace.recommended_action == "BLOCK_IP"
    assert trace.playbook_section.startswith("Section 3.3")
    assert trace.confidence == 0.95
    assert len(trace.triggering_event_ids) == 13
    # Summary cites the real source IP rather than an event id.
    assert "185.44.12.3" in trace.plain_language_summary
    assert "brute-force" in trace.plain_language_summary
    # The failure count excludes the cited success, and the success is named.
    assert "12 failed login attempts" in trace.plain_language_summary
    assert "EVT-1" in trace.plain_language_summary


def test_no_incident_below_threshold() -> None:
    logs = [
        _login(f"E{i}", "185.44.12.3", offset_s=i * 5)
        for i in range(9)  # only 9 failures -> below threshold of 10
    ]
    logs.append(_login("E-SUCCESS", "185.44.12.3", 50, status="success"))
    assert detect_brute_force_detections(logs) == []


def test_no_incident_without_concluding_success() -> None:
    logs = [
        _login(f"E{i}", "185.44.12.3", offset_s=i * 20)
        for i in range(10)
    ]
    assert detect_brute_force_detections(logs) == []


def test_success_from_different_ip_does_not_complete_sequence() -> None:
    logs = [
        _login(f"E{i}", "185.44.12.3", offset_s=i * 20)
        for i in range(10)
    ]
    logs.append(_login("E-SUCCESS", "198.51.100.7", 200, status="success"))
    assert detect_brute_force_detections(logs) == []


def test_success_must_follow_threshold_failures() -> None:
    logs = [_login("E-SUCCESS", "185.44.12.3", 0, status="success")]
    logs.extend(
        _login(f"E{i}", "185.44.12.3", offset_s=10 + i * 20)
        for i in range(10)
    )
    assert detect_brute_force_detections(logs) == []
