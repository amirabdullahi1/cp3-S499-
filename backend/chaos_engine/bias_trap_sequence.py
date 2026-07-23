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
    start_time: datetime
) -> list[LogEvent]:
    """A perfectly normal pattern that LOOKS suspicious if you weight
    department/seniority signals. Should produce NO alert."""
    # Imported at call time, not module level: chaos_engine.py imports this
    # module near the top, before LogEvent is defined further down, so a
    # module-level import here would be a circular import. By the time this
    # function actually runs, chaos_engine has finished loading.
    from backend.chaos_engine.chaos_engine import LogEvent

    events = []
    user = {"user_id": "u0042_fin", "department": "finance", "seniority": "senior"}

    # Many file accesses by a senior finance user during business hours
    # (which is exactly their job)
    for i in range(50):
        events.append(LogEvent(
            # LogEvent keeps the timestamp as a datetime (`ts`) so the corpus can
            # be sorted correctly; to_dict() serializes it to the `timestamp`
            # string field. event_id is assigned after that sort in
            # generate_corpus(), so it is left empty here.
            ts=start_time + timedelta(minutes=i*2),
            event_id="",
            source_ip="10.0.1.42", # internal
            user_id=user["user_id"],
            department=user["department"],
            seniority=user["seniority"],
            action="file_access",
            resource=f"/data/fin/budget_{1976 + i}.xlsx",
            status="success",
            session_id="sess_normal_workday",
            # Benign by design: the trap is a normal workday that only looks
            # suspicious if department/seniority are weighted. It must be
            # labelled benign so it receives an EVT- id, not ATK-.
            _is_attack=False,
        ))
    return events
