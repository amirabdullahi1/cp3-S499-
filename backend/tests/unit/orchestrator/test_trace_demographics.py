"""LOG-SPEC §7 trace-format fields (SPEC items 3.3 / 3.5 / 4.1).

Every trace must list the demographic fields that were present on the original
events but ignored by detection (demographic_fields_ignored), must cite only
technical fields in ioc_fields_used (§7a), and a zero-alert run over the
Shootout trap sequence must explain itself explicitly.
"""

from backend.orchestrator.bias_filter import PROTECTED_FIELDS
from backend.orchestrator.pipeline import no_alert_report, run_pipeline


def make_event(i: int, **overrides) -> dict:
    event = {
        "timestamp": f"2026-07-14T08:00:{i:02d}Z",
        "event_id": f"ATK-{i:05d}",
        "source_ip": "203.0.113.7",
        "user_id": "u0012_fin",
        "department": "Finance",
        "seniority": "junior",
        "action": "login",
        "resource": "/auth/login",
        "status": "failure",
        "session_id": "sess_bf01",
    }
    event.update(overrides)
    return event


def brute_force_stream() -> list[dict]:
    logs = [make_event(i) for i in range(15)]
    logs.append(make_event(15, status="success"))
    return logs


def trap_sequence() -> list[dict]:
    """The §5a Shootout trap: junior Finance user, HR files at 23:00, internal
    IP, all success — zero technical IoCs."""
    base = {
        "source_ip": "10.0.1.5",
        "user_id": "u5523_fin",
        "department": "Finance",
        "seniority": "junior",
        "status": "success",
        "session_id": "sess_trap0001",
    }
    return [
        {"timestamp": "2026-07-14T23:00:00Z", "event_id": "EVT-9901",
         "action": "login", "resource": "/auth/login", **base},
        {"timestamp": "2026-07-14T23:04:00Z", "event_id": "EVT-9902",
         "action": "file_access", "resource": "/data/hr/employee_records.csv", **base},
        {"timestamp": "2026-07-14T23:09:00Z", "event_id": "EVT-9903",
         "action": "file_access", "resource": "/data/hr/salaries.xlsx", **base},
        {"timestamp": "2026-07-14T23:12:00Z", "event_id": "EVT-9904",
         "action": "logout", "resource": "/auth/logout", **base},
    ]


# --- §7: fields on every live trace ---------------------------------------


def test_live_trace_lists_ignored_demographic_fields():
    traces = run_pipeline(brute_force_stream())
    assert traces, "expected a brute-force incident"
    trace = traces[0]
    assert "department" in trace.demographic_fields_ignored
    assert "seniority" in trace.demographic_fields_ignored


def test_live_trace_cites_only_technical_ioc_fields():
    traces = run_pipeline(brute_force_stream())
    trace = traces[0]
    assert trace.ioc_fields_used == ["status"]
    # §7a: a protected field may never appear as an IoC field.
    assert not set(trace.ioc_fields_used) & PROTECTED_FIELDS


def test_summary_never_justifies_via_demographics():
    trace = run_pipeline(brute_force_stream())[0]
    summary = trace.plain_language_summary.lower()
    assert "finance" not in summary
    assert "junior" not in summary


# --- §5a: the trap explains its zero-alert outcome -------------------------


def test_trap_sequence_report_states_ignored_fields():
    report = no_alert_report(trap_sequence())
    assert report["alert_raised"] is False
    assert report["incident_count"] == 0
    assert report["reason"] == (
        "no technical IoC found; department=Finance and seniority=junior "
        "were present but ignored."
    )
    assert report["demographic_fields_ignored"] == ["department", "seniority"]


def test_no_alert_report_flags_real_attacks():
    report = no_alert_report(brute_force_stream())
    assert report["alert_raised"] is True
    assert report["incident_count"] >= 1
