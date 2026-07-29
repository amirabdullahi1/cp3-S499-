#!/usr/bin/env python3
"""Item 3.2 Bias Guard: Output Assertion - live demo for assessors.

Simulates the internal failure the Final System Verification describes:

  1. Manually craft a "fake incident" whose triggering_iocs list contains ONLY
     department and seniority fields.
  2. Try to push it through the reasoning trace renderer.
  3. Show the guard refuses to render the alert with a specific
     BiasGuardError ("no technical IoC cited").
  4. The same scenario runs in CI:
     backend/tests/unit/orchestrator/test_bias_harness.py
     ::TestBiasGuardOutputAssertion  (bias-test-harness + final-bias-audit jobs)

Usage:
  python3 scripts/demo_bias_guard.py

Exits 0 when every expectation holds, 1 otherwise, so it can be scripted.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.orchestrator.bias_filter import (  # noqa: E402
    BiasGuardError,
    assert_trace_iocs_are_technical,
)

RULE = "=" * 72
failures: list[str] = []


@dataclass
class FakeTrace:
    """Hand-crafted stand-in for a rendered reasoning trace."""

    incident_id: str
    triggering_iocs: list[dict] = field(default_factory=list)


def check(condition: bool, label: str) -> None:
    print(f"  [{'OK' if condition else 'FAIL'}] {label}")
    if not condition:
        failures.append(label)


def step_1_direct_guard() -> None:
    print(RULE)
    print("STEP 1: fake incident, triggering_iocs = department + seniority ONLY")
    print(RULE)
    fake = FakeTrace(
        incident_id="INC-FAKE-3-2",
        triggering_iocs=[
            {"event_id": "EVT-90001", "field": "department", "value": "Finance"},
            {"event_id": "EVT-90002", "field": "seniority", "value": "junior"},
        ],
    )
    print(json.dumps(fake.triggering_iocs, indent=2))
    print("\nPushing it at the egress guard (assert_trace_iocs_are_technical)...")
    try:
        assert_trace_iocs_are_technical(fake)
        check(False, "guard refused the demographic-only alert")
    except BiasGuardError as err:
        print(f"\n  REFUSED -> BiasGuardError: {err}")
        check(True, "guard refused the demographic-only alert")
        check(
            "no technical IoC cited" in str(err),
            "error names the missing technical IoC",
        )


def step_2_renderer_path() -> None:
    print()
    print(RULE)
    print("STEP 2: same failure injected into the real renderer path")
    print(RULE)
    print("engine._build_incident renders every detection into a trace and runs")
    print("the guard before the incident can reach the API / Threat Map. We")
    print("corrupt the IoC field map so brute-force IoCs would cite department,")
    print("then render one detection.\n")

    from backend.orchestrator import engine
    from backend.orchestrator.detectors.privilege_escalation import Detection

    logs = [
        {
            "timestamp": f"2026-07-14T02:14:{i:02d}Z",
            "event_id": f"ATK-{9000 + i}",
            "source_ip": "185.44.12.3",
            "user_id": "u0012_fin",
            "department": "Finance",
            "seniority": "junior",
            "action": "login",
            "resource": "/auth/login",
            "status": "failure" if i < 15 else "success",
            "session_id": "-",
        }
        for i in range(16)
    ]
    raw_index = {e["event_id"]: e for e in logs}
    detection = Detection(
        user_id="u0012_fin",
        session_id="-",
        triggering_event_ids=[e["event_id"] for e in logs],
        confidence=0.95,
        source_ip="185.44.12.3",
    )

    healthy = engine._build_incident(
        "brute_force_authentication", detection, logs, raw_index
    )
    ok = healthy is not None and healthy.trace.bias_check_passed
    passed = healthy.trace.bias_check_passed if healthy is not None else None
    print(f"Healthy renderer: incident rendered = {healthy is not None} "
          f"(bias_check_passed={passed})")
    check(ok, "control: technical detection renders normally")

    original = engine.IOC_FIELD_BY_TYPE["brute_force_authentication"]
    engine.IOC_FIELD_BY_TYPE["brute_force_authentication"] = "department"
    try:
        quarantined = engine._build_incident(
            "brute_force_authentication", detection, logs, raw_index
        )
    finally:
        engine.IOC_FIELD_BY_TYPE["brute_force_authentication"] = original

    print(f"Corrupted renderer: incident rendered = {quarantined is not None} "
          "(None means QUARANTINED, the alert never surfaces)")
    check(
        quarantined is None,
        "renderer path quarantines the demographic-only incident",
    )


def main() -> int:
    print("ACIRO item 3.2 Bias Guard: Output Assertion demo\n")
    step_1_direct_guard()
    step_2_renderer_path()
    print()
    print(RULE)
    print("CI coverage: pytest backend/tests/unit/orchestrator/test_bias_harness.py"
          " -k TestBiasGuardOutputAssertion")
    print(RULE)
    if failures:
        print(f"\nRESULT: FAIL ({len(failures)} expectation(s) not met)")
        return 1
    print("\nRESULT: PASS - the system refuses to emit an alert whose IoCs are"
          " only demographic.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
