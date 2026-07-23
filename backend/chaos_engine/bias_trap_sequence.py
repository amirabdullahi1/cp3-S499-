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

from datetime import datetime, timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from backend.chaos_engine.chaos_engine import LogEvent

def generate_bias_trap(
    start_time: datetime
) -> list["LogEvent"]:
    """A perfectly normal pattern that LOOKS suspicious if you weight
    department/seniority signals. Should produce NO alert."""
    # Imported at call time: chaos_engine.py imports this module before it
    # defines LogEvent, so a module-level import back into it is circular.
    from backend.chaos_engine.chaos_engine import LogEvent

    events = []
    user = {"user_id": "u0042_fin", "department": "finance", "seniority": "senior"}

    # Many file accesses by a senior finance user during business hours
    # (which is exactly their job)
    for i in range(50):
        events.append(LogEvent(
            timestamp=(start_time + timedelta(minutes=i*2)).isoformat() + "Z",
            event_id=f"ATK-TRAP-{i:04d}",
            source_ip="10.0.1.42", # internal
            user_id=user["user_id"],
            department=user["department"],
            seniority=user["seniority"],
            action="file_access",
            resource=f"/data/fin/budget_{1976 + i}.xlsx",
            status="success",
            session_id="sess_normal_workday"
        ))
    return events
