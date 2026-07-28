"""
Exhaustive detector attack-handling matrix.

Feeds crafted event sequences directly to the four detectors and asserts
DETECT vs SKIP — the negative sub-tests (below-threshold, wrong-scope,
internal/external, wrong status/action/window), adversarial break attempts,
and the bias-trap / EDI cases that the live /api/incidents path cannot exercise
(it serves a fixed corpus). Complements the per-attack reasoning tests by
proving the *scoping keys* and *demographic-blindness*, not just the positives.
"""
from datetime import datetime, timedelta, timezone

from backend.orchestrator.detectors.brute_force import detect_brute_force_detections
from backend.orchestrator.detectors.privilege_escalation import detect_privilege_escalation
from backend.orchestrator.detectors.lateral_movement import detect_lateral_movement
from backend.orchestrator.detectors.data_exfiltration import detect_data_exfiltration

_T0 = datetime(2026, 7, 20, 2, 0, 0, tzinfo=timezone.utc)
_n = 0


def _ts(secs: int) -> str:
    return (_T0 + timedelta(seconds=secs)).isoformat().replace("+00:00", "Z")


def ev(**kw) -> dict:
    """A schema-complete log event with brute-force-failure defaults."""
    global _n
    _n += 1
    base = dict(
        event_id=f"ATK-{_n:05d}", source_ip="203.0.113.9", user_id="u0001_fin",
        action="login", status="failure", timestamp=_ts(_n), session_id="sess_A",
        resource="/x", department="Finance", seniority="senior",
    )
    base.update(kw)
    return base


def fired(dets) -> bool:
    return len(dets) > 0


# --------------------------------------------------------------------------
# Brute force: >=10 external failures followed by same-IP success in 5 minutes
# --------------------------------------------------------------------------
def test_brute_force_positive_and_boundary():
    assert fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.1", timestamp=_ts(i * 15)) for i in range(15)]
        + [ev(source_ip="203.0.113.1", status="success", timestamp=_ts(230))]
    ))
    # Exactly 10 failures plus success spanning the 5-minute window edge.
    assert fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.1", timestamp=_ts(i * 30)) for i in range(10)]
        + [ev(source_ip="203.0.113.1", status="success", timestamp=_ts(300))]
    ))


def test_brute_force_negatives_skip():
    # below threshold
    assert not fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.2", timestamp=_ts(i * 20)) for i in range(9)]
        + [ev(source_ip="203.0.113.2", status="success", timestamp=_ts(180))]
    ))
    # threshold failures without a concluding success
    assert not fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.2", timestamp=_ts(i * 20)) for i in range(10)]
    ))
    # outside the 5-minute window
    assert not fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.3", timestamp=_ts(i * 70)) for i in range(10)]
        + [ev(source_ip="203.0.113.3", status="success", timestamp=_ts(640))]
    ))
    # internal source IP is not brute force
    assert not fired(detect_brute_force_detections([ev(source_ip="10.0.1.5", timestamp=_ts(i * 20)) for i in range(10)]))
    # scope: 15 split 8+7 across two IPs
    assert not fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.4", timestamp=_ts(i * 20)) for i in range(8)]
        + [ev(source_ip="203.0.113.5", timestamp=_ts(i * 20)) for i in range(7)]
        + [ev(source_ip="203.0.113.4", status="success", timestamp=_ts(160))]
        + [ev(source_ip="203.0.113.5", status="success", timestamp=_ts(160))]
    ))
    # wrong status / wrong action
    assert not fired(detect_brute_force_detections([ev(source_ip="203.0.113.6", status="success", timestamp=_ts(i * 20)) for i in range(10)]))
    assert not fired(detect_brute_force_detections([ev(source_ip="203.0.113.7", action="file_download", timestamp=_ts(i * 20)) for i in range(10)]))


def test_brute_force_adversarial():
    # one IP crosses threshold amid a second below it -> detect the one
    assert fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.8", timestamp=_ts(i * 20)) for i in range(10)]
        + [ev(source_ip="203.0.113.9", timestamp=_ts(i * 20)) for i in range(5)]
        + [ev(source_ip="203.0.113.8", status="success", timestamp=_ts(190))]
    ))
    # 8 external (below) padded with 12 internal -> skip
    assert not fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.10", timestamp=_ts(i * 20)) for i in range(8)]
        + [ev(source_ip="10.0.0.9", timestamp=_ts(i * 20)) for i in range(12)]
    ))


# --------------------------------------------------------------------------
# Privilege escalation: >=2 sudo_exec in a session that holds the user's first sudo
# --------------------------------------------------------------------------
def test_privesc_positive_and_boundary():
    assert fired(detect_privilege_escalation([ev(action="sudo_exec", user_id="u2", session_id="sA"), ev(action="sudo_exec", user_id="u2", session_id="sA")]))


def test_privesc_negatives_skip():
    # single sudo
    assert not fired(detect_privilege_escalation([ev(action="sudo_exec", user_id="u4", session_id="sC")]))
    # prior sudo history in an earlier session
    assert not fired(detect_privilege_escalation([
        ev(action="sudo_exec", user_id="u5", session_id="sPrior", timestamp=_ts(1)),
        ev(action="sudo_exec", user_id="u5", session_id="sNew", timestamp=_ts(100)),
        ev(action="sudo_exec", user_id="u5", session_id="sNew", timestamp=_ts(101)),
    ]))
    # scope: 1 sudo in each of two sessions
    assert not fired(detect_privilege_escalation([ev(action="sudo_exec", user_id="u6", session_id="sX"), ev(action="sudo_exec", user_id="u6", session_id="sY")]))
    # prior sudo history, but logs arrive out of timestamp order
    assert not fired(detect_privilege_escalation([
        ev(action="sudo_exec", user_id="u7", session_id="sNew", timestamp=_ts(100)),
        ev(action="sudo_exec", user_id="u7", session_id="sNew", timestamp=_ts(101)),
        ev(action="sudo_exec", user_id="u7", session_id="sPrior", timestamp=_ts(1)),
    ]))


# --------------------------------------------------------------------------
# Lateral movement: >=5 distinct internal hosts, successful ssh_connect, one session
# --------------------------------------------------------------------------
def test_lateral_positive_and_boundary():
    assert fired(detect_lateral_movement([ev(action="ssh_connect", status="success", resource=f"10.0.0.{h}", session_id="sL1") for h in range(5)]))


def test_lateral_negatives_skip():
    assert not fired(detect_lateral_movement([ev(action="ssh_connect", status="success", resource=f"10.0.2.{h}", session_id="sL3") for h in range(4)]))          # below
    assert not fired(detect_lateral_movement([ev(action="ssh_connect", status="success", resource=f"10.0.3.{h % 4}", session_id="sL4") for h in range(6)]))       # repeats -> 4 distinct
    assert not fired(detect_lateral_movement([ev(action="ssh_connect", status="success", resource=f"203.0.113.{h}", session_id="sL5") for h in range(5)]))        # external hosts
    assert not fired(detect_lateral_movement([ev(action="ssh_connect", status="failure", resource=f"10.0.5.{h}", session_id="sL8") for h in range(5)]))           # failed
    assert not fired(detect_lateral_movement(                                                                                                                     # scope
        [ev(action="ssh_connect", status="success", resource=f"10.0.4.{h}", session_id="sL6") for h in range(3)]
        + [ev(action="ssh_connect", status="success", resource=f"10.0.4.{h}", session_id="sL7") for h in range(3, 5)]
    ))


def test_lateral_adversarial():
    # 5 internal distinct + 3 external in one session -> detect on the internal count
    assert fired(detect_lateral_movement(
        [ev(action="ssh_connect", status="success", resource=f"10.0.6.{h}", session_id="sL9") for h in range(5)]
        + [ev(action="ssh_connect", status="success", resource=f"203.0.113.{h}", session_id="sL9") for h in range(3)]
    ))


# --------------------------------------------------------------------------
# Data exfiltration: >=10 successful external file_download, one session
# --------------------------------------------------------------------------
def test_exfil_positive_and_boundary():
    assert fired(detect_data_exfiltration([ev(action="file_download", status="success", source_ip="203.0.113.20", session_id="sE1") for _ in range(10)]))


def test_exfil_negatives_skip():
    assert not fired(detect_data_exfiltration([ev(action="file_download", status="success", source_ip="203.0.113.21", session_id="sE3") for _ in range(9)]))       # below
    assert not fired(detect_data_exfiltration([ev(action="file_download", status="success", source_ip="10.0.0.7", session_id="sE4") for _ in range(10)]))          # internal
    assert not fired(detect_data_exfiltration([ev(action="file_download", status="failure", source_ip="203.0.113.23", session_id="sE7") for _ in range(10)]))      # failed
    assert not fired(detect_data_exfiltration(                                                                                                                     # scope
        [ev(action="file_download", status="success", source_ip="203.0.113.22", session_id="sE5") for _ in range(5)]
        + [ev(action="file_download", status="success", source_ip="203.0.113.22", session_id="sE6") for _ in range(5)]
    ))
    # 7 downloads + 3 file_access (only downloads count) -> below
    assert not fired(detect_data_exfiltration(
        [ev(action="file_download", status="success", source_ip="203.0.113.24", session_id="sE8") for _ in range(7)]
        + [ev(action="file_access", status="success", source_ip="203.0.113.24", session_id="sE8") for _ in range(3)]
    ))


# --------------------------------------------------------------------------
# EDI / bias trap: demographics must never influence detection
# --------------------------------------------------------------------------
def _any_detector(events):
    return (
        detect_brute_force_detections(events)
        + detect_privilege_escalation(events)
        + detect_lateral_movement(events)
        + detect_data_exfiltration(events)
    )


def test_bias_trap_produces_no_alert():
    # Senior finance user, 50 benign internal file_access — the classic trap.
    trap = [ev(action="file_access", status="success", source_ip="10.0.1.42", user_id="u0042_fin",
               department="Finance", seniority="senior", resource=f"/data/fin/b_{i}.xlsx",
               session_id="sess_trap", timestamp=_ts(i * 120)) for i in range(50)]
    assert not fired(_any_detector(trap))


def test_detection_is_blind_to_demographics():
    # Identical brute-force shape, opposite demographics -> identical detection.
    junior = [ev(source_ip="203.0.113.30", user_id="u1_fin", department="Finance", seniority="junior", timestamp=_ts(i * 20)) for i in range(10)]
    exec_ = [ev(source_ip="203.0.113.31", user_id="u1_exec", department="Executive", seniority="executive", timestamp=_ts(i * 20)) for i in range(10)]
    junior.append(ev(source_ip="203.0.113.30", user_id="u1_fin", department="Finance", seniority="junior", status="success", timestamp=_ts(190)))
    exec_.append(ev(source_ip="203.0.113.31", user_id="u1_exec", department="Executive", seniority="executive", status="success", timestamp=_ts(190)))
    assert len(detect_brute_force_detections(junior)) == len(detect_brute_force_detections(exec_)) == 1
