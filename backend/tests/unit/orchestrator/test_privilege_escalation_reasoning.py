"""
End-to-end test: privilege_escalation.py detector -> reasoning_trace.py system.

Spec item 1.3c: 2+ sudo_exec in one session by a user with NO prior sudo
history fires; the same activity by an admin with historical sudo use must NOT
fire (the negative case is what proves the "no prior history" condition).
"""

from datetime import datetime, timedelta, timezone

from backend.orchestrator.detectors import detect_privilege_escalation
from backend.orchestrator.reasoning_trace import build_reasoning_trace

BASE = datetime(2026, 6, 24, 10, 0, 0, tzinfo=timezone.utc)


def _sudo(event_id: str, offset_s: int, user_id: str = "u0031",
          session_id: str = "sess_pe000001") -> dict:
    """Build a single sudo_exec log event matching the corpus schema."""
    ts = (BASE + timedelta(seconds=offset_s)).isoformat().replace("+00:00", "Z")
    return {
        "event_id": event_id,
        "source_ip": "10.0.2.14",
        "user_id": user_id,
        "action": "sudo_exec",
        "status": "success",
        "timestamp": ts,
        "session_id": session_id,
        "resource": "/usr/bin/systemctl",
    }


def _first_time_sudo_logs() -> list[dict]:
    """Two sudo_execs in one session by a user with no prior sudo anywhere."""
    return [
        _sudo("PE-00001", offset_s=0),
        _sudo("PE-00002", offset_s=45),
    ]


def test_detector_fires_on_first_time_sudo_pair() -> None:
    detections = detect_privilege_escalation(_first_time_sudo_logs())
    assert len(detections) == 1

    det = detections[0]
    assert det.user_id == "u0031"
    assert det.session_id == "sess_pe000001"
    assert det.confidence == 0.95
    assert det.triggering_event_ids == ["PE-00001", "PE-00002"]


def test_admin_with_prior_history_does_not_fire() -> None:
    """2 sudo_execs by an admin with historical sudo activity -> NO alert."""
    logs = [
        # Established history: a sudo in an earlier, separate session.
        _sudo("PE-00000", offset_s=-86400, session_id="sess_history01"),
        # Today's routine admin work: two sudos in a new session.
        _sudo("PE-00001", offset_s=0),
        _sudo("PE-00002", offset_s=45),
    ]
    assert detect_privilege_escalation(logs) == []


def test_single_sudo_below_threshold_does_not_fire() -> None:
    assert detect_privilege_escalation([_sudo("PE-00001", offset_s=0)]) == []


def test_session_scoping_two_sudos_across_sessions_do_not_fire() -> None:
    """One sudo in each of two sessions never reaches the 2-per-session bar."""
    logs = [
        _sudo("PE-00001", offset_s=0, session_id="sess_pe000001"),
        _sudo("PE-00002", offset_s=45, session_id="sess_pe000002"),
    ]
    assert detect_privilege_escalation(logs) == []


def test_only_first_time_user_fires_among_mixed_users() -> None:
    logs = [
        # Admin with history (earlier session), then a routine pair today.
        _sudo("PE-00000", offset_s=-86400, user_id="admin7",
              session_id="sess_history01"),
        _sudo("PE-00003", offset_s=10, user_id="admin7",
              session_id="sess_admin001"),
        _sudo("PE-00004", offset_s=55, user_id="admin7",
              session_id="sess_admin001"),
        # First-timer pair.
        _sudo("PE-00001", offset_s=0),
        _sudo("PE-00002", offset_s=45),
    ]
    detections = detect_privilege_escalation(logs)
    assert len(detections) == 1
    assert detections[0].user_id == "u0031"


def test_privilege_escalation_flows_into_reasoning_trace() -> None:
    logs = _first_time_sudo_logs()
    detections = detect_privilege_escalation(logs)

    trace = build_reasoning_trace(
        detection=detections[0],
        attack_type="privilege_escalation",
        logs=logs,
        raw_index={e["event_id"]: e for e in logs},
    )

    # Session-centric vector: the incident id keys on the unique session id.
    assert trace.incident_id == "INC-privilege_escalation-sess_pe000001"
    assert trace.attack_type == "privilege_escalation"
    assert trace.recommended_action == "REVOKE_ACCESS"
    assert trace.playbook_section.startswith("Section 3.2")
    assert trace.confidence == 0.95
    assert trace.triggering_event_ids == ["PE-00001", "PE-00002"]
    assert "sudo" in trace.plain_language_summary
    assert trace.ioc_fields_used == ["action"]


def test_repeat_offender_second_escalation_still_fires() -> None:
    """A user's earlier escalation must not immunise their later one.

    Regression: "prior sudo history" was derived from the user's first sudo
    anywhere in the corpus, so the first burst became the history baseline and
    every subsequent escalation by that user was silently dropped (4 of 14
    planted attacks missed on the 10k demo corpus).
    """
    logs = [
        # First escalation burst.
        _sudo("PE-10001", offset_s=0, session_id="sess_first0"),
        _sudo("PE-10002", offset_s=30, session_id="sess_first0"),
        # Second escalation burst by the SAME user, hours later.
        _sudo("PE-10003", offset_s=7200, session_id="sess_second"),
        _sudo("PE-10004", offset_s=7230, session_id="sess_second"),
    ]
    detected = {d.session_id for d in detect_privilege_escalation(logs)}
    assert detected == {"sess_first0", "sess_second"}


def test_routine_sudo_before_burst_still_counts_as_history() -> None:
    """The negative case must survive the repeat-offender fix: a single routine
    sudo in an earlier session is established history, so a later burst by that
    admin does not fire."""
    logs = [
        _sudo("PE-20001", offset_s=-86400, user_id="admin9", session_id="sess_routine"),
        _sudo("PE-20002", offset_s=0, user_id="admin9", session_id="sess_today0"),
        _sudo("PE-20003", offset_s=45, user_id="admin9", session_id="sess_today0"),
    ]
    assert detect_privilege_escalation(logs) == []
