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
def _count(text: str) -> tuple[int, bool]:
    """(passed, any_failed) from a pytest/vitest/playwright summary line."""
    import re
    m = re.search(r"(\d+) passed", text)
    passed = int(m.group(1)) if m else 0
    failed = bool(re.search(r"(?<!0 )([1-9]\d*) failed", text))
    return passed, failed


def test_5_2_suites_green(record):
    """Backend *and* frontend, in one number.

    The earlier version ran only the backend suites and noted "frontend
    vitest/e2e: verify separately" — which meant item 5.2 could report green
    while the frontend suite was red, since nothing here ever looked. CI runs
    both, so this does too.
    """
    results, notes = [], []

    out = subprocess.run(
        [sys.executable, "-m", "pytest",
         str(REPO / "backend" / "tests" / "unit"),
         str(REPO / "backend" / "tests" / "integration"), "-q",
         "--ignore", str(REPO / "backend" / "tests" / "demo")],
        cwd=REPO, capture_output=True, text=True, timeout=1800)
    b_pass, b_fail = _count(out.stdout + out.stderr)
    results.append(("backend pytest", b_pass, b_fail))

    fe = REPO / "frontend"
    npm = "npm.cmd" if sys.platform == "win32" else "npm"
    for label, args, timeout in (
        ("frontend vitest", ["run", "test"], 900),
        ("frontend playwright", ["run", "test:e2e"], 2400),
    ):
        try:
            r = subprocess.run([npm, *args], cwd=fe, capture_output=True,
                               text=True, timeout=timeout)
            p_, f_ = _count(r.stdout + r.stderr)
            if p_ == 0 and r.returncode != 0:
                f_ = True
            results.append((label, p_, f_))
        except Exception as e:
            results.append((label, 0, True))
            notes.append(f"{label} could not run: {type(e).__name__}")

    total = sum(p for _, p, _ in results)
    any_failed = any(f for _, _, f in results)
    ran_all = all(p > 0 for _, p, _ in results)
    awarded = 2 if (ran_all and not any_failed) else (1 if total and not any_failed else 0)

    detail = "; ".join(f"{lab}: {p} passed{' + FAILURES' if f else ''}"
                       for lab, p, f in results)
    record("5.2", awarded, "PASS" if awarded == 2 else "PARTIAL",
           detail + ("; " + "; ".join(notes) if notes else "") +
           " (CI dashboard on main = confirm by eye)")
    assert total > 0 and not any_failed, detail


# ---- 5.3 Rotation-map slide (manual) --------------------------------------
def test_5_3_rotation_slide(record):
    record("5.3", 0, "MANUAL", "Rotation-map slide shown at demo start — verified by hand")
