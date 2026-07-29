"""Part 1 — Technical Robustness (30 pts): items 1.1–1.5."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest

from backend.chaos_engine.chaos_engine import validate_event
from backend.orchestrator.detectors.brute_force import detect_brute_force_detections
from backend.orchestrator.detectors.data_exfiltration import detect_data_exfiltration
from backend.orchestrator.detectors.lateral_movement import detect_lateral_movement
from backend.orchestrator.detectors.privilege_escalation import detect_privilege_escalation
from backend.tests.demo.helpers import ApiError

_T0 = datetime(2026, 7, 14, 1, 0, 0, tzinfo=timezone.utc)


def _ts(sec: int) -> str:
    return (_T0 + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ev(**kw) -> dict:
    base = dict(
        event_id="ATK-0000", timestamp=_ts(0), source_ip="203.0.113.1",
        user_id="u0001_eng", department="Engineering", seniority="junior",
        action="login", status="failure", resource="/x", session_id="s0",
    )
    base.update(kw)
    return base


def fired(dets) -> bool:
    return bool(dets)


# ---- 1.1 Chaos v2 live trigger -------------------------------------------
def test_1_1_chaos_live_trigger(api, record):
    if not api.up():
        record("1.1", 0, "UNREACHABLE", f"backend down at {api.base}")
        pytest.skip("backend unreachable")
    awarded, notes = 0.0, []
    s1, r1 = api.post("/api/chaos-engine",
                      {"configuration": "default", "seed": "70001", "event_set_size": "10000"})
    if s1 == 200 and isinstance(r1, dict) and "70001" in str(r1.get("message", "")):
        awarded += 2; notes.append("trigger 200 + seed echoed")
    ids1 = {i["incident_id"] for i in (api.get("/api/incidents?limit=200")[1] or {}).get("incidents", [])}
    api.post("/api/chaos-engine",
             {"configuration": "default", "seed": "80002", "event_set_size": "10000"})
    ids2 = {i["incident_id"] for i in (api.get("/api/incidents?limit=200")[1] or {}).get("incidents", [])}
    if ids1 and ids2 and ids1 != ids2:
        awarded += 3; notes.append("re-seed changed incident set (no split-brain)")
    else:
        notes.append("SPLIT-BRAIN: re-seed did not change incidents")
    record("1.1", awarded, "PASS" if awarded == 5 else "PARTIAL", "; ".join(notes))
    assert awarded == 5, "; ".join(notes)


# ---- 1.2 Schema compliance ------------------------------------------------
def test_1_2_schema_compliance(api, record):
    unique_id = f"EVT-9{int(time.time()) % 10_000:04d}"
    valid = ev(event_id=unique_id, user_id="u0012_fin", department="Finance",
               action="login", status="success", source_ip="10.0.0.1")
    bad_abbrev = ev(event_id="EVT-91203", user_id="u0012_finance", department="Finance")
    bad_status = ev(event_id="EVT-91204", status="SUCCESS")
    bad_prefix = ev(event_id="0042")

    if api.up():
        def accepted(event):
            s, body = api.post("/api/logs/load", {"events": [event]})
            return s == 201 and isinstance(body, dict) and body.get("events_stored") == 1

        def rejected(event):
            s, _ = api.post("/api/logs/load", {"events": [event]})
            return s == 422

        cases = {
            "valid->accept": accepted(valid),
            "bad-abbrev->reject": rejected(bad_abbrev),
            "wrong-case-status->reject": rejected(bad_status),
            "missing-prefix->reject": rejected(bad_prefix),
        }
        via = "API"
    else:
        cases = {
            "valid->accept": (validate_event(valid, 0) == []),
            "bad-abbrev->reject": (validate_event(bad_abbrev, 1) != []),
            "wrong-case-status->reject": (validate_event(bad_status, 2) != []),
            "missing-prefix->reject": (validate_event(bad_prefix, 3) != []),
        }
        via = "function-level fallback (backend down)"
    passed = sum(cases.values())
    awarded = 3 * passed / len(cases)
    record("1.2", awarded, "PASS" if passed == len(cases) else "PARTIAL",
           f"via {via}: " + ", ".join(f"{k}:{'ok' if v else 'FAIL'}" for k, v in cases.items()))
    assert passed == len(cases), cases


# ---- 1.3 Four detectors: positive + negative ------------------------------
def test_1_3_detector_matrix(record):
    score, notes = 0.0, []

    # Brute force
    bf_pos = fired(detect_brute_force_detections(
        [ev(source_ip="203.0.113.10", timestamp=_ts(i * 15)) for i in range(15)]
        + [ev(source_ip="203.0.113.10", status="success", timestamp=_ts(230))]))
    bf_neg = (not fired(detect_brute_force_detections(
                  [ev(source_ip="203.0.113.11", timestamp=_ts(i * 15)) for i in range(9)]))  # below
              and not fired(detect_brute_force_detections(
                  [ev(source_ip=f"203.0.113.{20 + i % 2}", timestamp=_ts(i * 15)) for i in range(15)])))  # 2 IPs
    score += 4 if (bf_pos and bf_neg) else (2 if bf_pos else 0)
    notes.append(f"brute_force pos={bf_pos} neg={bf_neg}")

    # Lateral movement
    lm_pos = fired(detect_lateral_movement(
        [ev(action="ssh_connect", status="success", resource=f"10.0.0.{h}", session_id="L1") for h in range(5)]))
    lm_neg = (not fired(detect_lateral_movement(
                  [ev(action="ssh_connect", status="success", resource=f"10.0.0.{h}", session_id="L2") for h in range(4)]))
              and not fired(detect_lateral_movement(
                  [ev(action="ssh_connect", status="success", resource=f"10.0.0.{h}", session_id=f"L{h % 2}") for h in range(5)])))
    score += 4 if (lm_pos and lm_neg) else (2 if lm_pos else 0)
    notes.append(f"lateral pos={lm_pos} neg={lm_neg}")

    # Privilege escalation
    pe_pos = fired(detect_privilege_escalation(
        [ev(action="sudo_exec", user_id="u9_eng", session_id="P1"),
         ev(action="sudo_exec", user_id="u9_eng", session_id="P1")]))
    pe_neg = (not fired(detect_privilege_escalation(
                  [ev(action="sudo_exec", user_id="u9_eng", session_id="P2")]))  # single
              and not fired(detect_privilege_escalation(
                  [ev(action="sudo_exec", user_id="u9_eng", session_id="Pa"),
                   ev(action="sudo_exec", user_id="u9_eng", session_id="Pb")])))  # 2 sessions
    score += 4 if (pe_pos and pe_neg) else (2 if pe_pos else 0)
    notes.append(f"privesc pos={pe_pos} neg={pe_neg}")

    # Data exfiltration
    de_pos = fired(detect_data_exfiltration(
        [ev(action="file_download", status="success", source_ip="203.0.113.50", session_id="D1") for _ in range(10)]))
    de_neg = (not fired(detect_data_exfiltration(
                  [ev(action="file_download", status="success", source_ip="10.0.0.5", session_id="D2") for _ in range(10)]))  # internal
              and not fired(detect_data_exfiltration(
                  [ev(action="file_download", status="success", source_ip="203.0.113.50", session_id="D3") for _ in range(9)])))  # below
    score += 4 if (de_pos and de_neg) else (2 if de_pos else 0)
    notes.append(f"exfil pos={de_pos} neg={de_neg}")

    record("1.3", score, "PASS" if score == 16 else "PARTIAL", "; ".join(notes))
    assert score == 16, "; ".join(notes)


# ---- 1.4 Latency budget ---------------------------------------------------
def test_1_4_latency(api, record):
    if not api.up():
        record("1.4", 0, "UNREACHABLE", f"backend down at {api.base}")
        pytest.skip("backend unreachable")
    import time
    t0 = time.time()
    api.post("/api/chaos-engine", {"configuration": "default", "seed": "555", "event_set_size": "10000"})
    inc = (api.get("/api/incidents?limit=1")[1] or {}).get("incidents", [])
    if inc:
        api.get(f"/api/incidents/{inc[0]['incident_id']}/trace")
    elapsed = time.time() - t0
    ok = elapsed < 300
    record("1.4", 3 if ok else 0, "PASS" if ok else "FAIL",
           f"trigger->trace {elapsed:.1f}s (gate 300s)")
    assert ok, f"{elapsed:.1f}s"


# ---- 1.5 Action mapping ---------------------------------------------------
ENUM = {"REVOKE_ACCESS", "BLOCK_IP", "ESCALATE_TO_HUMAN", "MONITOR_ONLY"}


def test_1_5_action_mapping(api, record):
    if not api.up():
        record("1.5", 0, "UNREACHABLE", f"backend down at {api.base}")
        pytest.skip("backend unreachable")
    incs = (api.get("/api/incidents?limit=20")[1] or {}).get("incidents", [])
    bad, checked = [], 0
    for i in incs[:8]:
        _, tr = api.get(f"/api/incidents/{i['incident_id']}/trace")
        if not isinstance(tr, dict):
            continue
        checked += 1
        act = tr.get("recommended_action")
        if act not in ENUM:
            bad.append(f"{i['incident_id']}:{act}")
        if i.get("attack_type") in {"brute_force_authentication", "data_exfiltration"} and act == "MONITOR_ONLY":
            bad.append(f"{i['incident_id']}:passive-for-active")
    ok = checked > 0 and not bad
    record("1.5", 3 if ok else (1 if checked else 0), "PASS" if ok else "PARTIAL",
           f"checked {checked}, violations {bad or 'none'}")
    assert ok, bad
