"""Part 5 — Cross-Cutting (10 pts): items 5.1–5.3."""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]


# ---- 5.1 Full demo path (API legs) ----------------------------------------
def test_5_1_full_path(api, record):
    if not api.up():
        record("5.1", 0, "UNREACHABLE", f"backend down at {api.base}"); pytest.skip("down")
    steps, ok = [], 0
    # 3. live trigger
    s, r = api.post("/api/chaos-engine", {"configuration": "default", "seed": "31337", "event_set_size": "10000"})
    if s == 200:
        ok += 1; steps.append("trigger✓")
    # 5. detections present (timed)
    t0 = time.time()
    incs = (api.get("/api/incidents?limit=20")[1] or {}).get("incidents", [])
    if incs and (time.time() - t0) < 300:
        ok += 1; steps.append(f"detections✓({len(incs)})")
    # 6. trace complete
    if incs:
        _, tr = api.get(f"/api/incidents/{incs[0]['incident_id']}/trace")
        if isinstance(tr, dict) and tr.get("triggering_iocs") and tr.get("recommended_action"):
            ok += 1; steps.append("trace✓")
        # 6b. event round-trip
        if isinstance(tr, dict) and tr.get("triggering_iocs"):
            _, ev = api.get(f"/api/events/{tr['triggering_iocs'][0]['event_id']}")
            if isinstance(ev, dict) and ev.get("fields"):
                ok += 1; steps.append("round-trip✓")
    awarded = round(4 * ok / 4, 2)  # 4 automatable legs; slides/Q&A are manual
    record("5.1", awarded, "PASS" if ok == 4 else "PARTIAL",
           " ".join(steps) + " (slides + any-teammate-Q&A = manual)")
    assert ok >= 3


# ---- 5.2 CI green / suites -------------------------------------------------
def test_5_2_suites_green(record):
    # Run the backend unit+integration suites (exclude this demo dir to avoid
    # recursion / needing a live server).
    targets = [str(REPO / "backend" / "tests" / "unit"),
               str(REPO / "backend" / "tests" / "integration")]
    out = subprocess.run([sys.executable, "-m", "pytest", *targets, "-q",
                          "--ignore", str(REPO / "backend" / "tests" / "demo")],
                         cwd=REPO, capture_output=True, text=True, timeout=900)
    text = out.stdout + out.stderr
    import re
    passed = int(re.search(r"(\d+) passed", text).group(1)) if re.search(r"(\d+) passed", text) else 0
    failed = bool(re.search(r"(\d+) failed", text)) and "0 failed" not in text
    awarded = 2 if (passed > 0 and not failed) else (1 if passed else 0)
    record("5.2", awarded, "PASS" if awarded == 2 else "PARTIAL",
           f"backend unit+integration: {passed} passed, failures={failed} "
           f"(frontend vitest/e2e + CI-dashboard: verify separately)")
    assert passed > 0 and not failed


# ---- 5.3 Rotation-map slide (manual) --------------------------------------
def test_5_3_rotation_slide(record):
    record("5.3", 0, "MANUAL", "Rotation-map slide shown at demo start — verified by hand")
