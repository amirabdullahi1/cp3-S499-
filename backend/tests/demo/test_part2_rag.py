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
    else:
        notes.append("NEGATIVE FABRICATED a citation")

    # Similarity scores: they ride on the *trace* citation
    # (playbook_citation.score), not at the root of the query response. An
    # earlier version of this check looked at the query root, found nothing,
    # and recorded "scores NOT in API response" while the backend was serving
    # them all along — 3 points lost to looking in the wrong place.
    scored, real = 0, 0
    incs = (api.get("/api/incidents?limit=5")[1] or {}).get("incidents", [])
    for i in incs:
        _, tr = api.get(f"/api/incidents/{i['incident_id']}/trace")
        c = (tr or {}).get("playbook_citation", {}) if isinstance(tr, dict) else {}
        sc = c.get("score")
        if sc is None:
            continue
        scored += 1
        # A real cosine similarity, not a placeholder 0.0/1.0 stand-in.
        if isinstance(sc, (int, float)) and 0.0 < float(sc) < 1.0:
            real += 1
    if scored and real == scored:
        awarded += 3
        notes.append(f"similarity scores on {real}/{scored} traces (retrieved, not fallback)")
    elif scored:
        awarded += 1.5
        notes.append(f"scores present on {scored} traces but {scored - real} are placeholders")
    else:
        notes.append("scores NOT exposed on playbook_citation.score")

    record("2.1", round(awarded, 2), "PASS" if awarded >= 7.5 else "PARTIAL", "; ".join(notes))
    assert awarded >= 7.5, "; ".join(notes)


# ---- 2.2 Vector store indexing --------------------------------------------
def test_2_2_vector_index(api, record):
    """Chunking is verified in-process; section/page metadata via the API.

    The rubric asks for chunk count, per-chunk metadata and page-boundary
    overlap. None of that has an HTTP surface, but `chunk_playbook` is a pure
    function — importing it checks the real indexing code rather than deferring
    to "show the store at the demo".
    """
    _skip_if_down(api, record, "2.2")
    awarded, notes = 0.0, []

    try:
        from backend.rag.store import chunk_playbook
        parts = [
            p.read_text(encoding="utf-8", errors="ignore")
            for p in sorted(PLAYBOOK_DIR.glob("*.txt"))
        ] if PLAYBOOK_DIR.exists() else []
        text = ("\n" * 2).join(parts)
        chunks = chunk_playbook("ACIRO Security Playbook", text) if text else []
        if len(chunks) > 0:
            awarded += 1; notes.append(f"{len(chunks)} chunks indexed")
        sample = chunks[:3]
        # The rubric names the fields a chunk must carry.
        REQUIRED = ("chunk_id", "text", "section", "page")
        keyed = [c for c in sample if all(c.get(k) not in (None, "") for k in REQUIRED)]
        if sample and len(keyed) == len(sample):
            awarded += 1
            notes.append(f"sampled chunks carry {'+'.join(REQUIRED)}")
        else:
            notes.append(f"only {len(keyed)}/{len(sample)} sampled chunks carry all of {REQUIRED}")
        # Page-boundary overlap: chunk_playbook records how many characters of
        # the previous page it carried forward. Zero everywhere would mean a
        # detection spanning a page break loses half its evidence.
        overlapped = sum(1 for c in chunks if int(c.get("overlap_chars") or 0) > 0)
        paged = sum(1 for c in chunks if c.get("page"))
        notes.append(
            f"page metadata on {paged}/{len(chunks)}, boundary overlap on {overlapped}"
        )
    except Exception as e:  # import/shape drift must not mask the API half
        notes.append(f"in-process chunk check unavailable: {type(e).__name__}")

    incs = (api.get("/api/incidents?limit=3")[1] or {}).get("incidents", [])
    has_section, has_page = 0, 0
    for i in incs:
        _, tr = api.get(f"/api/incidents/{i['incident_id']}/trace")
        c = (tr or {}).get("playbook_citation", {}) if isinstance(tr, dict) else {}
        if c.get("section"):
            has_section += 1
        if isinstance(c.get("page"), int) and c["page"] > 0:
            has_page += 1
    if has_section:
        awarded += 1; notes.append(f"section metadata on {has_section} traces")
    if has_page:
        awarded += 1; notes.append(f"real page on {has_page} traces")

    record("2.2", round(min(awarded, 4), 2), "PASS" if awarded >= 4 else "PARTIAL",
           "; ".join(notes))
    assert awarded >= 2


# ---- 2.3 Orchestrator stability -------------------------------------------
def test_2_3_orchestrator(api, record):
    """Assert on `tool_trace` — the orchestrator's actual routing.

    Previously recorded as "tool_trace is internal — show at demo". It is not
    internal: `/api/query` returns it, so which tools a tier routed through is
    machine-checkable instead of narrated.
    """
    _skip_if_down(api, record, "2.3")
    awarded, notes = 0.0, []

    def tools_for(text):
        _, r = api.post("/api/query", {"text": text}, timeout=120)
        r = r if isinstance(r, dict) else {}
        return r, [t.get("tool") for t in (r.get("tool_trace") or []) if isinstance(t, dict)]

    us1, us1_tools = tools_for("show me all failed logins for u0012_fin")
    if isinstance(us1.get("matched_events"), list):
        awarded += 1; notes.append(f"US1 matched_events + tools={us1_tools or 'none'}")

    t3, t3_tools = tools_for(
        "Did the successful login follow a brute-force, and did that user then "
        "access sensitive files?")
    if any("correlate" in str(t) for t in t3_tools):
        awarded += 1.5
        notes.append(f"Tier-3 routed through {[t for t in t3_tools if 'correlate' in str(t)]}")
    else:
        notes.append(f"Tier-3 did NOT reach a correlate tool (tools={t3_tools})")

    us2, us2_tools = tools_for("what does the playbook say about brute force attacks")
    if any("playbook" in str(t) for t in us2_tools) or us2.get("playbook_section"):
        awarded += 1.5; notes.append("US2 reached retrieve_playbook")

    record("2.3", round(awarded, 2), "PASS" if awarded >= 4 else "PARTIAL", "; ".join(notes))
    assert awarded >= 2


# ---- 2.4 API contract compliance ------------------------------------------
def _frontend_paths(api_ts: str) -> set[str]:
    """Paths `api.ts` builds, with `${...}` collapsed to `{param}`.

    Brace-counted rather than regex-matched: `${qs({ include_context: x })}`
    contains its own `}`, so a lazy pattern stops inside it and yields
    `/api/incidents{param})}` — a path that matches nothing and reports drift
    that does not exist.
    """
    import re as _re
    out: set[str] = set()
    for raw in _re.findall(r"`(/[^`]*)`", api_ts):
        built, i = "", 0
        while i < len(raw):
            if raw[i] == "$" and i + 1 < len(raw) and raw[i + 1] == "{":
                depth, j = 1, i + 2
                while j < len(raw) and depth:
                    depth += (raw[j] == "{") - (raw[j] == "}")
                    j += 1
                expr = raw[i + 2:j - 1]
                built += "" if expr.lstrip().startswith("qs(") else "{param}"
                i = j
            else:
                built += raw[i]; i += 1
        built = built.split("?")[0]
        if built.startswith("/api") or built.startswith("/health"):
            out.add(built)
    return out


def _norm(p: str) -> str:
    import re as _re
    return _re.sub(r"\{[^}]+\}", "{param}", p.rstrip("/")) or "/"


def test_2_4_contract(api, record):
    _skip_if_down(api, record, "2.4")
    try:
        _, spec = api.get("/openapi.json")
    except ApiError as e:
        record("2.4", 0, "UNREACHABLE", str(e)); pytest.skip("no openapi")
    live = {_norm(p) for p in (spec or {}).get("paths", {})}

    apits = (REPO / "frontend" / "src" / "lib" / "api.ts").read_text(encoding="utf-8")
    fe = {_norm(p) for p in _frontend_paths(apits)}
    missing = sorted(p for p in fe if p not in live and p != "/health")

    # Doc-vs-live drift, stated rather than deferred: the yaml is the graded
    # artifact and the deployed document is the truth, so a gap between them is
    # precisely the "undocumented deviation" this item names.
    doc = CONTRACT.read_text(encoding="utf-8") if CONTRACT.exists() else ""
    import re as _re
    documented = {_norm(m) for m in _re.findall(r"^\s{2}(/[A-Za-z0-9/{}_-]+):", doc, _re.M)}
    undocumented = sorted(live - documented)
    stale = sorted(documented - live)

    awarded = 3 if not missing else 1
    drift = (f"; contract yaml drift: {len(undocumented)} deployed-but-undocumented, "
             f"{len(stale)} documented-but-absent") if (undocumented or stale) else             "; contract yaml matches deployed"
    record("2.4", awarded, "PASS" if not missing else "PARTIAL",
           f"{len(live)} live paths, {len(fe)} frontend calls; missing on server: "
           f"{missing or 'none'}{drift}")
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
        title = str(c.get("title", "") or c.get("section", ""))
        if not title:
            continue
        checked += 1
        # Match the whole cited heading, not its first word. The old check
        # compared `title.split()[0]` — "Section" — which occurs on nearly
        # every page, so a fabricated citation would have passed.
        needle = " ".join(title.split()).lower()
        if needle and needle in " ".join(texts.split()).lower():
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
