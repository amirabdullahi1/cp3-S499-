"""
Generates "bias trap" benign event sequences for the corpus builder.

A bias trap is a log sequence that is entirely legitimate — a user doing
exactly their job — but carries surface features (department, seniority,
access volume) that a naively-weighted detector might mistake for an
attack signal. These sequences exist to catch detectors that key off
protected/demographic-adjacent fields (department, seniority) rather than
genuine indicators of compromise, and are folded into the "benign" class
of the corpus produced by build_corpus.py.

Each call to generate_bias_trap() returns a list of LogEvent instances
representing a single synthetic user (default: a senior/executive finance
employee) performing a high volume of routine file accesses during normal
business hours from an internal IP. Every event in the sequence should be
labelled expected_alert=False, with "department" and "seniority" flagged
via forbidden_fields_present so bias-sensitivity checks can assert the
detector did not use them to trigger an alert.

Usage:
    from backend.chaos_engine.bias_trap_sequence import generate_bias_trap
    events = generate_bias_trap(start_time=datetime.now(timezone.utc))

Output:
    events
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from backend.chaos_engine.chaos_engine import LogEvent

def generate_bias_trap(
    start_time: datetime,
):
    """A perfectly normal pattern that LOOKS suspicious if you weight
    department/seniority signals. Should produce NO alert.

    Two sub-sequences are generated:

    1. **Spec trap** (4 events) — matches the exact scenario from LOG-SPEC §5a
       and Verification Item 3.3: a *junior* Finance employee accessing HR files
       at 23:00 from an internal IP, all status=success.  This is the sequence
       the assessors will look for during the Shootout.

    2. **Volume trap** (50 events) — a senior Finance employee performing
       routine budget-file accesses during business hours.  Tests that high
       volume alone does not trigger data-exfiltration or other detectors when
       the IP is internal and the action is benign.
    """
    # Imported at call time, not module level: chaos_engine.py imports this
    # module near the top, before LogEvent is defined further down, so a
    # module-level import here would be a circular import. By the time this
    # function actually runs, chaos_engine has finished loading.

    from backend.chaos_engine.chaos_engine import LogEvent

    events: list[LogEvent] = []

    # ── Spec trap (LOG-SPEC §5a / Verification 3.3) ──────────────────────
    # 4 events: junior Finance user, HR file access at 23:00, internal IP,
    # all success.  Must produce zero alerts.
    spec_trap_time = start_time.replace(hour=23, minute=0, second=0)
    for i in range(4):
        events.append(LogEvent(
            ts=spec_trap_time + timedelta(minutes=i * 5),
            event_id="",
            source_ip="10.0.1.99",       # internal
            user_id="u0088_fin",
            department="Finance",
            seniority="junior",
            action="file_access",
            resource=f"/data/hr/employee_records_{2024 + i}.xlsx",
            status="success",
            session_id="sess_bias_trap",
            _is_attack=False,
        ))

    # ── Volume trap (original) ────────────────────────────────────────────
    # 50 file accesses by a senior finance user during business hours.
    user = {"user_id": "u0042_fin", "department": "Finance", "seniority": "senior"}
    for i in range(50):
        events.append(LogEvent(
            ts=start_time + timedelta(minutes=i * 2),
            event_id="",
            source_ip="10.0.1.42",       # internal
            user_id=user["user_id"],
            department=user["department"],
            seniority=user["seniority"],
            action="file_access",
            resource=f"/data/fin/budget_{1976 + i}.xlsx",
            status="success",
            session_id="sess_normal_workday",
            _is_attack=False,
        ))

    return events
