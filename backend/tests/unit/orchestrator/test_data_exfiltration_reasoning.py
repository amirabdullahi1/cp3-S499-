"""
End-to-end test: data_exfiltration.py detector -> reasoning_trace.py system.

Verifies the session-centric data-exfiltration detector plugs into the
reasoning-trace pipeline and produces a well-formed ReasoningTrace.
"""

from datetime import datetime, timedelta, timezone

from backend.orchestrator.detectors import detect_data_exfiltration
from backend.orchestrator.reasoning_trace import build_reasoning_trace

BASE = datetime(2026, 6, 24, 10, 0, 0, tzinfo=timezone.utc)


def _download(event_id: str, offset_s: int, source_ip: str = "198.51.100.7",
              session_id: str = "sess_abcd1234", user_id: str = "alice",
              action: str = "file_download", status: str = "success") -> dict:
    """Build a single file_download log event matching the corpus schema."""
    ts = (BASE + timedelta(seconds=offset_s)).isoformat().replace("+00:00", "Z")
    return {
        "event_id": event_id,
        "source_ip": source_ip,
        "user_id": user_id,
        "action": action,
        "status": status,
        "timestamp": ts,
        "session_id": session_id,
        "resource": f"/data/finance/q3_{event_id}.xlsx",
    }


def _exfiltration_logs() -> list[dict]:
    """12 external file_downloads within one session."""
    return [
        _download(f"EXF-{i:05d}", offset_s=i * 20)
        for i in range(12)  # 12 external downloads -> over threshold of 10
    ]


def test_detector_finds_single_exfiltration_incident() -> None:
    detections = detect_data_exfiltration(_exfiltration_logs())
    assert len(detections) == 1

    det = detections[0]
    assert det.session_id == "sess_abcd1234"
    assert det.user_id == "alice"
    assert det.confidence == 0.95
    assert len(det.triggering_event_ids) == 12


def test_no_incident_below_threshold() -> None:
    logs = [
        _download(f"EXF-{i:05d}", offset_s=i * 20)
        for i in range(9)  # only 9 downloads -> below threshold of 10
    ]
    assert detect_data_exfiltration(logs) == []


def test_exactly_ten_downloads_triggers_incident() -> None:
    """Exactly 10 successful downloads is the specified minimum -> 1 incident."""
    logs = [
        _download(f"EXF-{i:05d}", offset_s=i * 20)
        for i in range(10)  # exactly at the threshold of 10
    ]
    detections = detect_data_exfiltration(logs)
    assert len(detections) == 1
    assert len(detections[0].triggering_event_ids) == 10


def test_failed_downloads_not_counted() -> None:
    """A failed download transferred no data, so it is not exfiltration."""
    logs = [
        _download(f"EXF-{i:05d}", offset_s=i * 20, status="failure")
        for i in range(15)  # 15 external but FAILED downloads -> no alert
    ]
    assert detect_data_exfiltration(logs) == []


def test_internal_downloads_not_counted() -> None:
    """Downloads from an internal (10.0.x.x) ip are normal, not exfiltration."""
    logs = [
        _download(f"EXF-{i:05d}", offset_s=i * 20, source_ip="10.0.3.7")
        for i in range(15)  # 15 internal downloads -> still no alert
    ]
    assert detect_data_exfiltration(logs) == []


def test_file_access_not_counted() -> None:
    """file_access (reading) is not file_download (exfiltration)."""
    logs = [
        _download(f"EXF-{i:05d}", offset_s=i * 20, action="file_access")
        for i in range(15)  # 15 external file_access events -> no alert
    ]
    assert detect_data_exfiltration(logs) == []


def test_exfiltration_flows_into_reasoning_trace() -> None:
    detections = detect_data_exfiltration(_exfiltration_logs())
    logs = _exfiltration_logs()

    trace = build_reasoning_trace(
        detection=detections[0],
        attack_type="data_exfiltration",
        logs=logs,
    )

    # Session-centric vectors have no source_ip, so the incident id keys on the
    # full (unique) session id.
    assert trace.incident_id == "INC-data_exfiltration-sess_abcd1234"
    assert trace.attack_type == "data_exfiltration"
    assert trace.recommended_action == "BLOCK_IP"
    assert trace.playbook_section.startswith("Section 3.4")
    assert trace.confidence == 0.95
    assert len(trace.triggering_event_ids) == 12
    assert "data exfiltration" in trace.plain_language_summary
