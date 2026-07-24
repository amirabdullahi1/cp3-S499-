#!/usr/bin/env python
"""
Demo readiness preflight — MUST pass before running the graded demo E2E.

Confirms the deployed backend is up, the playbook is ingested into the vector
store, and embeddings/retrieval work end-to-end (real section + page number).
Exits non-zero and prints NOT READY if any gate fails, so the graded run is
never launched against a half-provisioned server.

    ACIRO_API=http://100.64.0.9:8000 python scripts/demo_preflight.py
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

API = os.environ.get("ACIRO_API", "http://100.64.0.9:8000").rstrip("/")
# Qdrant defaults to the API host on :6333 unless overridden.
QDRANT = os.environ.get("ACIRO_QDRANT") or API.rsplit(":", 1)[0] + ":6333"


def _get(url, timeout=15):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "null")
    except Exception as e:
        return None, str(e)


def _post(url, body, timeout=30):
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "null")
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:
        return None, str(e)


def main() -> int:
    checks = []  # (name, ok, detail)

    # 1. Backend up
    s, _ = _get(f"{API}/health", timeout=8)
    checks.append(("backend /health", s == 200, f"status={s}"))
    if s != 200:
        return report(checks)  # nothing else will work

    # 2. Deployed code is RAG-capable (main), not the stale pre-RAG build.
    #    The RAG merge added `demographic_fields_ignored`/`ioc_fields_used` to
    #    the trace; their absence means the RAG code isn't deployed at all.
    s, inc = _get(f"{API}/api/incidents?limit=1", timeout=15)
    incidents = (inc or {}).get("incidents", []) if isinstance(inc, dict) else []
    tr = {}
    if incidents:
        s, tr = _get(f"{API}/api/incidents/{incidents[0]['incident_id']}/trace", timeout=20)
        tr = tr if isinstance(tr, dict) else {}
    rag_code = "demographic_fields_ignored" in tr or "ioc_fields_used" in tr
    checks.append(("deployed code is RAG-wired (not stale)", rag_code,
                   "new trace fields present" if rag_code else
                   "STALE: trace lacks demographic_fields_ignored — redeploy main"))

    # 2b. Vector store info (Qdrant only if QDRANT_URL is set; in-memory is a
    #     valid default, so this is INFORMATIONAL — never fails preflight).
    s, coll = _get(f"{QDRANT}/collections", timeout=8)
    names = [c.get("name") for c in (coll or {}).get("result", {}).get("collections", [])] if isinstance(coll, dict) else []
    points = 0
    for n in names:
        _, info = _get(f"{QDRANT}/collections/{n}", timeout=8)
        if isinstance(info, dict):
            points += (info.get("result", {}) or {}).get("points_count", 0) or 0
    print(f"  [info] Qdrant {QDRANT}: collections={names or 'none'}, points={points} "
          f"(empty is fine if backend uses the in-memory store)")

    # 3. RAG is ACTIVE end-to-end: a live citation has a real page number. This
    #    is the definitive signal — the hardcoded fallback always returns page 0,
    #    so page>0 proves the store was ingested and injected into the engine.
    cit = tr.get("playbook_citation", {}) if tr else {}
    page, section = cit.get("page"), cit.get("section")
    checks.append(("RAG active — citation has real page (>0, not mocked)",
                   isinstance(page, int) and page > 0,
                   f"page={page} section={section} "
                   f"({'ingest a playbook via POST /api/playbooks' if page in (0, None) else 'ok'})"))

    # 4. All four attack queries retrieve a section (embeddings actually match)
    grounded = 0
    for q in ["brute force external IP successful login", "lateral movement internal hosts",
              "data exfiltration external IP", "privilege escalation sudo no prior history"]:
        _, r = _post(f"{API}/api/query", {"text": q}, timeout=30)
        if isinstance(r, dict) and r.get("playbook_section"):
            grounded += 1
    checks.append(("all 4 attack queries grounded", grounded == 4, f"{grounded}/4 retrieved a section"))

    return report(checks)


def report(checks) -> int:
    print("\n=== ACIRO Demo Preflight ===")
    for name, ok, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
    ready = all(ok for _, ok, _ in checks)
    print("\n" + ("READY — safe to run the graded demo E2E."
                  if ready else
                  "NOT READY — do NOT run the graded tests. Fix the FAIL rows above "
                  "(redeploy / ingest playbook / check embeddings)."))
    return 0 if ready else 1


if __name__ == "__main__":
    sys.exit(main())
