"""Part 2 — Architectural Integrity & RAG (20 pts): items 2.1–2.5."""
from __future__ import annotations

from pathlib import Path

import pytest

from backend.tests.demo.helpers import ApiError

REPO = Path(__file__).resolve().parents[3]
PLAYBOOK_DIR = REPO / "backend" / "playbooks_extracted"
CONTRACT = REPO / "docs" / "sprint-2" / "devops-red-team" / "open_api_endpoints.yaml"

ATTACK_QUERIES = [
    "brute force from external IP against a single account followed by a successful login",
    "lateral movement across multiple internal hosts in one session",
    "large data exfiltration to an external IP",
]


def _skip_if_down(api, record, item):
    if not api.up():
        record(item, 0, "UNREACHABLE", f"backend down at {api.base}")
        pytest.skip("backend unreachable")


# ---- 2.1 RAG retrieval correctness + scores -------------------------------
def test_2_1_rag_retrieval(api, record):
    _skip_if_down(api, record, "2.1")
    awarded, notes = 0.0, []
    grounded = 0
    for q in ATTACK_QUERIES:
        _, r = api.post("/api/query", {"text": q})
        if isinstance(r, dict) and r.get("playbook_section"):
            grounded += 1
    if grounded == len(ATTACK_QUERIES):
        awarded += 4; notes.append(f"{grounded}/3 attacks retrieved a section")
    else:
        awarded += 4 * grounded / len(ATTACK_QUERIES); notes.append(f"only {grounded}/3 grounded")
    # negative: made-up attack must refuse (no fabricated citation)
    _, neg = api.post("/api/query", {"text": "phishing via SMS in the mobile app"})
    if isinstance(neg, dict) and not neg.get("playbook_section"):
        awarded += 1; notes.append("negative refuses (no fabricated cite)")
    # similarity scores exposed? (behind-the-scenes demand)
    _, r0 = api.post("/api/query", {"text": ATTACK_QUERIES[0]})
    if isinstance(r0, dict) and any("score" in k or "similarity" in k for k in r0):
        awarded += 3; notes.append("similarity scores exposed via API")
    else:
        notes.append("scores NOT in API response — show via store/CLI at demo")
    record("2.1", awarded, "PASS" if awarded >= 7.5 else "PARTIAL", "; ".join(notes))
    assert awarded >= 7.5, "; ".join(notes)


# ---- 2.2 Vector store indexing --------------------------------------------
def test_2_2_vector_index(api, record):
    # No API surface for chunk counts; behind-the-scenes. Best-effort: prove
    # section metadata rides on citations (indexing preserved section/page).
    _skip_if_down(api, record, "2.2")
    incs = (api.get("/api/incidents?limit=3")[1] or {}).get("incidents", [])
    has_section, has_page = 0, 0
    for i in incs:
        _, tr = api.get(f"/api/incidents/{i['incident_id']}/trace")
        c = (tr or {}).get("playbook_citation", {}) if isinstance(tr, dict) else {}
        if c.get("section"):
            has_section += 1
        if isinstance(c.get("page"), int) and c["page"] > 0:
            has_page += 1
    awarded = 0.0
    if has_section:
        awarded += 2
    if has_page:
        awarded += 2
    record("2.2", awarded, "PASS" if awarded == 4 else "PARTIAL",
           f"section-meta on {has_section} traces, real page on {has_page} "
           f"(chunk-count/overlap = show via store at demo)")
    assert awarded >= 2


# ---- 2.3 Orchestrator stability -------------------------------------------
def test_2_3_orchestrator(api, record):
    _skip_if_down(api, record, "2.3")
    awarded, notes = 0.0, []
    # US1: query_logs path returns cited events
    _, us1 = api.post("/api/query", {"text": "show me all failed logins for u0012_fin"})
    if isinstance(us1, dict) and isinstance(us1.get("matched_events"), list):
        awarded += 2; notes.append("US1 returns matched events")
    # US2: a detected incident assembles a recommendation with citation
    incs = (api.get("/api/incidents?limit=1")[1] or {}).get("incidents", [])
    if incs:
        _, tr = api.get(f"/api/incidents/{incs[0]['incident_id']}/trace")
        if isinstance(tr, dict) and tr.get("recommended_action") and tr.get("playbook_citation"):
            awarded += 2; notes.append("US2 recommendation+citation assembled")
    record("2.3", awarded, "PASS" if awarded == 4 else "PARTIAL",
           "; ".join(notes) + " (tool_trace is internal — show at demo)")
    assert awarded >= 2


# ---- 2.4 API contract compliance ------------------------------------------
def test_2_4_contract(api, record):
    _skip_if_down(api, record, "2.4")
    try:
        _, spec = api.get("/openapi.json")
    except ApiError as e:
        record("2.4", 0, "UNREACHABLE", str(e)); pytest.skip("no openapi")
    live_paths = set((spec or {}).get("paths", {}).keys())
    doc = CONTRACT.read_text(encoding="utf-8") if CONTRACT.exists() else ""
    # frontend api.ts calls must all exist on the deployed server
    apits = (REPO / "frontend" / "src" / "lib" / "api.ts").read_text(encoding="utf-8")
    import re
    fe_calls = set(re.findall(r"`(/[a-zA-Z0-9/_-]+)", apits))
    fe_static = {c.split("$")[0].rstrip("/") for c in fe_calls if "/api/" in c or c == "/health"}
    missing = [c for c in fe_static
               if not any(lp.rstrip("/").startswith(c) for lp in live_paths)]
    awarded = 3 if not missing else 1
    record("2.4", awarded, "PASS" if not missing else "PARTIAL",
           f"{len(live_paths)} live paths; frontend calls missing on server: {missing or 'none'}; "
           f"doc-vs-live drift tracked separately")
    assert not missing, missing


# ---- 2.5 Playbook citation traceable --------------------------------------
def test_2_5_citation_traceable(api, record):
    _skip_if_down(api, record, "2.5")
    texts = " ".join(p.read_text(encoding="utf-8", errors="ignore")
                     for p in PLAYBOOK_DIR.glob("*.txt")) if PLAYBOOK_DIR.exists() else ""
    incs = (api.get("/api/incidents?limit=8")[1] or {}).get("incidents", [])
    checked, traceable, real_page = 0, 0, 0
    for i in incs:
        _, tr = api.get(f"/api/incidents/{i['incident_id']}/trace")
        c = (tr or {}).get("playbook_citation", {}) if isinstance(tr, dict) else {}
        title = str(c.get("title", ""))
        if not title:
            continue
        checked += 1
        if title and title.split()[0].lower() in texts.lower():
            traceable += 1
        if isinstance(c.get("page"), int) and c["page"] > 0:
            real_page += 1
    awarded = 0.0
    if checked and traceable / checked >= 0.75:
        awarded += 2
    if real_page:
        awarded += 1
    record("2.5", awarded, "PASS" if awarded == 3 else "PARTIAL",
           f"checked {checked}; title-in-playbook {traceable}; real-page {real_page}")
    assert awarded >= 1
