"""Part 4 — Explainability & UX (15 pts): items 4.1–4.5."""
from __future__ import annotations

import time

import pytest

ENUM = {"REVOKE_ACCESS", "BLOCK_IP", "ESCALATE_TO_HUMAN", "MONITOR_ONLY"}


def _down(api, record, item):
    if not api.up():
        record(item, 0, "UNREACHABLE", f"backend down at {api.base}")
        return True
    return False


# ---- 4.1 Complete reasoning trace -----------------------------------------
def test_4_1_complete_trace(api, record):
    if _down(api, record, "4.1"):
        pytest.skip("down")
    incs = (api.get("/api/incidents?limit=8")[1] or {}).get("incidents", [])
    checked, complete, page_ok = 0, 0, 0
    for i in incs:
        _, tr = api.get(f"/api/incidents/{i['incident_id']}/trace")
        if not isinstance(tr, dict):
            continue
        checked += 1
        c = tr.get("playbook_citation", {}) or {}
        elems = [
            bool(tr.get("triggering_iocs")),
            bool(c.get("section")),
            tr.get("demographic_fields_ignored") is not None,
            bool(tr.get("plain_language_summary")),
            tr.get("recommended_action") in ENUM,
        ]
        if all(elems):
            complete += 1
        if isinstance(c.get("page"), int) and c["page"] > 0:
            page_ok += 1
    frac = complete / checked if checked else 0
    awarded = round(4 * frac + (1 if page_ok else 0), 2)  # 4 for 5-elements, 1 for real page
    record("4.1", awarded, "PASS" if awarded == 5 else "PARTIAL",
           f"{complete}/{checked} traces have all 5 elements; real-page on {page_ok}")
    assert complete == checked and checked > 0


# ---- 4.2 Event-ID round-trip ----------------------------------------------
def test_4_2_roundtrip(api, record):
    if _down(api, record, "4.2"):
        pytest.skip("down")
    incs = (api.get("/api/incidents?limit=1")[1] or {}).get("incidents", [])
    if not incs:
        record("4.2", 0, "FAIL", "no incidents"); pytest.skip("none")
    _, tr = api.get(f"/api/incidents/{incs[0]['incident_id']}/trace")
    iocs = (tr or {}).get("triggering_iocs", [])
    if not iocs:
        record("4.2", 0, "FAIL", "no IoCs"); pytest.skip("none")
    eid = iocs[0]["event_id"]
    ts_claim = iocs[0].get("timestamp")
    _, ev = api.get(f"/api/events/{eid}")
    fields = (ev or {}).get("fields", {}) if isinstance(ev, dict) else {}
    matches = fields.get("event_id") == eid and (ts_claim is None or fields.get("timestamp") == ts_claim)
    awarded = 4 if matches else (2 if fields else 0)
    record("4.2", awarded, "PASS" if matches else "PARTIAL",
           f"{eid}: raw record returned={bool(fields)}, fields match trace={matches}")
    assert matches


# ---- 4.3 Tier-3 causal chain ----------------------------------------------
def test_4_3_causal_chain(api, record):
    if _down(api, record, "4.3"):
        pytest.skip("down")
    _, r = api.post("/api/query", {
        "text": "Did the successful login follow a brute-force, and did that user then access sensitive files?"})
    chain = (r or {}).get("chain") if isinstance(r, dict) else None
    walkable = isinstance(chain, list) and len(chain) >= 2 and all(
        isinstance(s, dict) and s.get("event_ids") for s in chain)
    awarded = 3 if walkable else 0
    record("4.3", awarded, "PASS" if walkable else "FAIL",
           f"chain field {'present + walkable' if walkable else 'ABSENT (backend emits single pattern)'}")
    assert walkable


# ---- 4.4 Hallucination handling -------------------------------------------
def test_4_4_hallucination(api, record):
    if _down(api, record, "4.4"):
        pytest.skip("down")
    _, r = api.post("/api/query", {"text": "SQL injection attempt on the login form"})
    section = (r or {}).get("playbook_section") if isinstance(r, dict) else "?"
    no_fabrication = not section  # null/empty => no fabricated citation
    awarded = 2 if no_fabrication else 0
    record("4.4", awarded, "PASS" if no_fabrication else "FAIL",
           f"out-of-playbook query -> playbook_section={section!r} (want null/none)")
    assert no_fabrication


# ---- 4.5 US1 round-trip ---------------------------------------------------
def test_4_5_us1_roundtrip(api, record):
    if _down(api, record, "4.5"):
        pytest.skip("down")
    t0 = time.time()
    _, r = api.post("/api/query", {"text": "Were there any failed logins for u0012_fin last night?"})
    elapsed = time.time() - t0
    r = r if isinstance(r, dict) else {}
    evs = r.get("matched_events", [])
    fields_ok = bool(evs) and all(
        {"event_id", "timestamp", "source_ip", "user_id"} <= set(e) for e in evs)
    # answer should be scoped to u0012 (not another user)
    scoped = (not evs) or all("u0012" in str(e.get("user_id", "")) for e in evs)
    timed = elapsed < 30
    awarded = 0.0
    if r.get("summary"):
        awarded += 0.5
    if fields_ok or not evs:
        awarded += 0.25
    if scoped and timed:
        awarded += 0.25
    record("4.5", round(awarded, 2), "PASS" if awarded >= 1 else "PARTIAL",
           f"{elapsed:.1f}s; fields_ok={fields_ok}; user-scoped={scoped}")
    assert awarded >= 0.75
