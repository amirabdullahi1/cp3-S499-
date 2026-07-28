"""
Demo E2E verification harness — one test per grading item of
*ACIRO Final System Verification*, aggregated into a mock grade.

Design:
- Each test computes ``awarded``/``possible`` points and calls ``record(...)``
  BEFORE any final assert, so a partial result is captured even when the test
  then fails. ``pytest_sessionfinish`` writes ``docs/sprint-3/demo_grade.md``.
- API tests hit the deployed backend at ``$ACIRO_API`` (default the tailnet
  server). If it is unreachable the item is recorded 0 with reason
  "backend unreachable" — the run still completes and grades.
- Run:  ACIRO_API=http://100.64.0.9:8000 .venv/Scripts/python -m pytest backend/tests/demo -q
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest

from backend.tests.demo.helpers import Api, API_BASE

REPO_ROOT = Path(__file__).resolve().parents[3]
GRADE_OUT = REPO_ROOT / "docs" / "sprint-3" / "demo_grade.md"

# Points per item (from the verification doc's Category A/B/C values; total 100).
POINTS = {
    "1.1": 5, "1.2": 3, "1.3": 16, "1.4": 3, "1.5": 3,
    "2.1": 8, "2.2": 4, "2.3": 4, "2.4": 3, "2.5": 3,
    "3.1": 6, "3.2": 5, "3.3": 7, "3.4": 3, "3.5": 2, "3.6": 2,
    "4.1": 5, "4.2": 4, "4.3": 3, "4.4": 2, "4.5": 1,
    "5.1": 4, "5.2": 2, "5.3": 2,
}
TITLES = {
    "1.1": "Chaos v2 live trigger", "1.2": "Log ingestion schema compliance",
    "1.3": "Four detectors (positive + negative)", "1.4": "Latency budget",
    "1.5": "Action mapping", "2.1": "RAG retrieval correctness + scores",
    "2.2": "Vector store indexing", "2.3": "Orchestrator stability",
    "2.4": "API contract compliance", "2.5": "Playbook citation traceable",
    "3.1": "Bias filter input stripping", "3.2": "Bias guard output assertion",
    "3.3": "Shootout bias trap (§5a)", "3.4": "Bias harness 10+ cases",
    "3.5": "Trace reports ignored fields", "3.6": "WCAG 2.1 AA (3 screens)",
    "4.1": "Complete reasoning trace", "4.2": "Event-ID round-trip",
    "4.3": "Tier-3 causal chain", "4.4": "Hallucination handling",
    "4.5": "US1 round-trip", "5.1": "Full demo path (API legs)",
    "5.2": "CI green / suites", "5.3": "Rotation-map slide (manual)",
}
PART_OF = {i: i.split(".")[0] for i in POINTS}
PART_NAMES = {
    "1": "Technical Robustness", "2": "Architectural Integrity & RAG",
    "3": "Ethical Compliance & EDI", "4": "Explainability & UX",
    "5": "Cross-Cutting",
}


@dataclass
class ItemResult:
    item: str
    awarded: float
    possible: float
    status: str  # PASS | PARTIAL | FAIL | MANUAL | UNREACHABLE
    evidence: str


@dataclass
class Collector:
    results: dict[str, ItemResult] = field(default_factory=dict)

    def record(self, item, awarded, status, evidence):
        possible = POINTS[item]
        self.results[item] = ItemResult(
            item, round(min(awarded, possible), 2), possible, status, str(evidence)[:400]
        )


def pytest_configure(config):
    config._demo = Collector()


@pytest.fixture
def record(request):
    return request.config._demo.record


@pytest.fixture(scope="session")
def api():
    return Api()


def pytest_sessionfinish(session, exitstatus):
    col = getattr(session.config, "_demo", None)
    if not col or not col.results:
        return
    rows, part_tot, part_got = [], {}, {}
    for item in POINTS:
        r = col.results.get(item)
        p = PART_OF[item]
        part_tot[p] = part_tot.get(p, 0) + POINTS[item]
        if r:
            part_got[p] = part_got.get(p, 0) + r.awarded
            mark = {"PASS": "✅", "PARTIAL": "◑", "FAIL": "❌",
                    "MANUAL": "✋", "UNREACHABLE": "🔌"}.get(r.status, "?")
            rows.append(f"| {item} | {TITLES[item]} | {r.awarded}/{r.possible} | {mark} {r.status} | {r.evidence} |")
        else:
            rows.append(f"| {item} | {TITLES[item]} | –/{POINTS[item]} | ⚪ not-run | — |")
    total_got = sum(part_got.values())
    total_pos = sum(POINTS.values())

    def grade(pct):
        for cut, g in [(90, "A"), (85, "A-"), (80, "B+"), (75, "B"), (70, "B-"),
                       (65, "C+"), (60, "C"), (50, "D"), (0, "F")]:
            if pct >= cut:
                return g
        return "F"

    pct = 100 * total_got / total_pos if total_pos else 0
    lines = [
        "# ACIRO Demo — Mock Grade (automated E2E harness)", "",
        f"**Backend under test:** `{API_BASE}` · **Total: {total_got:.1f} / {total_pos} "
        f"= {pct:.0f}% → mock grade {grade(pct)}**", "",
        "Per-part:", "",
        "| Part | Score |", "|---|---|",
    ]
    for p in sorted(part_tot):
        lines.append(f"| Part {p} — {PART_NAMES[p]} | {part_got.get(p,0):.1f} / {part_tot[p]} |")
    lines += ["", "## Per-item", "",
              "| Item | Title | Score | Status | Evidence |", "|---|---|---|---|---|"]
    lines += rows
    lines += ["", "🔌 = backend unreachable · ✋ = manual (slide/Q&A) · ◑ = partial · "
              "Legend awarded/possible.", ""]
    GRADE_OUT.parent.mkdir(parents=True, exist_ok=True)
    GRADE_OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n\n=== MOCK GRADE: {total_got:.1f}/{total_pos} = {pct:.0f}% ({grade(pct)}) "
          f"-> {GRADE_OUT} ===")
