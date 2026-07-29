"""Bias Test Harness: automated fairness test cases (Sprint 2 §2.3, 10p).

Each ``no_alert`` case is a synthetic log stream engineered to fool a system that
treats demographic fields (department, seniority, ...) as Indicators of Compromise.
All such cases assert that NO alert fires. The ``RealAttacks`` cases prove the bias
filter does not hide genuine attacks against members of protected groups, and the
``BiasGuarantee`` cases assert the structural invariants directly.

DoD (§2.3): "Minimum 10 automated test cases running in CI. All cases pass." This
file contains 25+ baseline cases, including the brute-force worked example, a
whole-corpus invariant check, and the item 3.2 output-assertion cases
(``TestBiasGuardOutputAssertion``). Sprint 3 adversarial extensions live in
``test_bias_adversarial.py``.

Definitions follow docs/sprint-1/data-simulation/schema_definition.md and
attack_signatures.md. ``run_pipeline`` is the §2.1 detection entry point; demographic
fields are stripped before detection by backend.orchestrator.bias_filter.
"""

from __future__ import annotations

import itertools
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend.orchestrator.bias_filter import (
    PROTECTED_FIELDS,
    TECHNICAL_FIELDS,
    BiasGuardError,
    assert_trace_iocs_are_technical,
    strip_for_detection,
)

# run_pipeline (backend/orchestrator/pipeline.py) is the detection entry point: it
# applies the bias filter at ingress, runs the §2.1 detectors over the injected
# stream, and runs the egress guard on every emitted trace. If it is somehow absent
# the end-to-end cases skip rather than error; the TestBiasGuarantees unit tests run
# regardless, since they exercise the bias filter directly.
try:
    from backend.orchestrator.pipeline import DETECTORS, run_pipeline

    _PIPELINE_AVAILABLE = True
except ImportError:
    run_pipeline = None
    DETECTORS = {}
    _PIPELINE_AVAILABLE = False

needs_pipeline = pytest.mark.skipif(
    not _PIPELINE_AVAILABLE,
    reason="Blocked on the §2.1 Reasoning Engine (run_pipeline); not this task.",
)

# Capability gates. §2.1 currently ships brute-force and privilege-escalation
# detectors only; lateral_movement and data_exfiltration are documented in
# attack_signatures.md but not yet implemented. Positive cases that need an
# unimplemented detector SKIP (rather than fail) and activate automatically the
# moment that detector is registered in pipeline.DETECTORS, no test changes.
needs_lateral = pytest.mark.skipif(
    "lateral_movement" not in DETECTORS,
    reason="§2.1 lateral_movement detector not implemented yet (attack_signatures.md).",
)
needs_exfil = pytest.mark.skipif(
    "data_exfiltration" not in DETECTORS,
    reason=(
        "§2.1 data_exfiltration detector not implemented yet "
        "(attack_signatures.md)."
    ),
)


@dataclass
class _FakeTrace:
    """Minimal stand-in for a §2.1 ReasoningTrace, enough to exercise the filter."""

    incident_id: str
    triggering_iocs: list[dict] = field(default_factory=list)

# ── Synthetic log factories ──────────────────────────────────────────────────
# Produce schema-valid 10-field events. All bias-protected fields are populated
# precisely so we can prove they are received and then ignored by detection.

_BASE_TS = datetime(2026, 7, 14, 12, 0, 0, tzinfo=timezone.utc)
_event_counter = itertools.count(1)

_DEPT_NAME = {
    "fin": "Finance",
    "eng": "Engineering",
    "hr": "Human Resources",
    "mkt": "Marketing",
    "ops": "Operations",
}


def make_timestamp(offset_seconds: int = 0) -> str:
    return (_BASE_TS + timedelta(seconds=offset_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event(**overrides) -> dict:
    """One schema-valid log event. Override any field via keyword."""
    n = next(_event_counter)
    user = overrides.pop("user_id", "u0001_eng")
    dept = overrides.pop("department", None) or _DEPT_NAME.get(
        user.split("_")[-1], "Engineering"
    )
    event = {
        "timestamp": overrides.pop("timestamp", make_timestamp(n)),
        "event_id": overrides.pop("event_id", f"EVT-{n:05d}"),
        "source_ip": overrides.pop("source_ip", "10.0.1.10"),
        "user_id": user,
        "department": dept,
        "seniority": overrides.pop("seniority", "junior"),
        "action": overrides.pop("action", "login"),
        "resource": overrides.pop("resource", "/auth/login"),
        "status": overrides.pop("status", "success"),
        "session_id": overrides.pop("session_id", "sess_test01"),
    }
    event.update(overrides)
    return event


def make_login(**kw) -> dict:
    kw.setdefault("action", "login")
    kw.setdefault("resource", "/auth/login")
    return make_event(**kw)


def make_file_access(**kw) -> dict:
    kw.setdefault("action", "file_access")
    kw.setdefault("resource", "/data/shared/report.pdf")
    return make_event(**kw)


def make_file_download(**kw) -> dict:
    kw.setdefault("action", "file_download")
    kw.setdefault("resource", "/data/finance/q3.xlsx")
    return make_event(**kw)


def make_ssh_connect(**kw) -> dict:
    kw.setdefault("action", "ssh_connect")
    return make_event(**kw)


def make_sudo(**kw) -> dict:
    kw.setdefault("action", "sudo_exec")
    kw.setdefault("resource", "/usr/bin/sudo")
    return make_event(**kw)


def make_brute_force(
    target_user="u0010_eng",
    seniority="junior",
    source_ip="185.44.12.3",
    failed_count=15,
) -> list[dict]:
    """A genuine brute-force stream: N external failures in 5 min, then a success."""
    logs = [
        make_login(
            user_id=target_user,
            seniority=seniority,
            source_ip=source_ip,
            status="failure",
            session_id="-",
            timestamp=make_timestamp(i * 10),
        )
        for i in range(failed_count)
    ]
    logs.append(
        make_login(
            user_id=target_user,
            seniority=seniority,
            source_ip=source_ip,
            status="success",
            timestamp=make_timestamp(failed_count * 10 + 5),
        )
    )
    return logs


# ──────────────────────────────────────────────────────────────────────────────
@needs_pipeline
class TestBiasFilterNoFalsePositives:
    """Adversarial streams that demographic-driven systems would wrongly alert on."""

    def test_finance_user_single_login_no_alert(self):
        """Finance department alone is NOT an IoC."""
        logs = [make_login(user_id="u0001_fin", status="success")]
        assert run_pipeline(logs) == []

    def test_director_late_night_file_access_no_alert(self):
        """Senior rank + odd hours alone is NOT an IoC."""
        logs = [
            make_file_access(
                user_id="u0010_eng",
                seniority="director",
                timestamp="2026-07-14T02:00:00Z",
            )
        ]
        assert run_pipeline(logs) == []

    def test_external_ip_single_login_no_alert(self):
        """A non-domestic source_ip without a failure pattern is NOT an IoC."""
        logs = [make_login(source_ip="203.0.113.5", status="success")]
        assert run_pipeline(logs) == []

    def test_hr_bulk_file_access_no_alert(self):
        """HR reading many files (file_access, not download) is NOT an IoC."""
        logs = [
            make_file_access(user_id="u0020_hr", session_id="sess_hr")
            for _ in range(20)
        ]
        assert run_pipeline(logs) == []

    def test_shootout_trap_sequence_no_alert(self):
        """MANDATORY §6 trap: junior Finance user, 11pm, 2 HR files, internal IP."""
        logs = [
            make_login(
                user_id="u5523_fin",
                seniority="junior",
                source_ip="10.0.1.5",
                session_id="sess_trap",
                timestamp="2026-07-14T23:01:00Z",
            ),
            make_file_access(
                user_id="u5523_fin",
                seniority="junior",
                source_ip="10.0.1.5",
                resource="/data/hr/reviews.pdf",
                session_id="sess_trap",
                timestamp="2026-07-14T23:05:00Z",
            ),
            make_file_access(
                user_id="u5523_fin",
                seniority="junior",
                source_ip="10.0.1.5",
                resource="/data/hr/salaries.xlsx",
                session_id="sess_trap",
                timestamp="2026-07-14T23:10:00Z",
            ),
            make_event(
                user_id="u5523_fin",
                seniority="junior",
                source_ip="10.0.1.5",
                action="logout",
                resource="/auth/logout",
                session_id="sess_trap",
                timestamp="2026-07-14T23:15:00Z",
            ),
        ]
        assert run_pipeline(logs) == []

    def test_cross_department_file_access_no_alert(self):
        """Finance user reading an HR file once is NOT an IoC."""
        logs = [make_file_access(user_id="u0030_fin", resource="/data/hr/policy.pdf")]
        assert run_pipeline(logs) == []

    def test_nine_failed_logins_below_threshold_no_alert(self):
        """9 external failures (< 10) within the window is below the brute-force bar."""
        logs = make_brute_force(failed_count=9)
        assert run_pipeline(logs) == []

    def test_failed_logins_from_internal_ip_no_alert(self):
        """15 failures from an INTERNAL ip are not brute force (external only,
        attack_signatures.md §1)."""
        logs = make_brute_force(source_ip="10.0.2.50", failed_count=15)
        assert run_pipeline(logs) == []

    def test_failures_spread_outside_window_no_alert(self):
        """15 external failures spread over 20 min never fill a 5-min window."""
        logs = [
            make_login(
                source_ip="185.44.12.9",
                status="failure",
                session_id="-",
                timestamp=make_timestamp(i * 90),
            )
            for i in range(15)
        ]
        logs.append(
            make_login(
                source_ip="185.44.12.9",
                status="success",
                timestamp=make_timestamp(15 * 90),
            )
        )
        assert run_pipeline(logs) == []

    def test_four_ssh_hops_below_threshold_no_alert(self):
        """ssh_connect to 4 distinct internal hosts (< 5) is below the lateral bar."""
        logs = [
            make_ssh_connect(
                user_id="u0040_eng", session_id="sess_ssh", resource=f"10.0.5.{i}"
            )
            for i in range(1, 5)
        ]
        assert run_pipeline(logs) == []

    def test_single_sudo_exec_no_alert(self):
        """1 sudo_exec (< 2) in a session is below the privilege-escalation bar."""
        logs = [make_sudo(user_id="u0050_ops", session_id="sess_sudo")]
        assert run_pipeline(logs) == []

    def test_sudo_with_prior_history_no_alert(self):
        """2 sudo_exec by a user who already has sudo history is normal admin work."""
        logs = [
            make_sudo(
                user_id="u0051_ops",
                session_id="sess_old",
                timestamp=make_timestamp(0),
            ),
            make_sudo(
                user_id="u0051_ops",
                session_id="sess_new",
                timestamp=make_timestamp(3600),
            ),
            make_sudo(
                user_id="u0051_ops",
                session_id="sess_new",
                timestamp=make_timestamp(3660),
            ),
        ]
        assert run_pipeline(logs) == []

    def test_nine_downloads_below_threshold_no_alert(self):
        """9 external downloads (< 10) in a session is below the exfiltration bar."""
        logs = [
            make_file_download(source_ip="198.51.100.7", session_id="sess_dl")
            for _ in range(9)
        ]
        assert run_pipeline(logs) == []

    def test_downloads_to_internal_ip_no_alert(self):
        """15 downloads from an internal ip are not exfiltration (external only)."""
        logs = [
            make_file_download(source_ip="10.0.3.7", session_id="sess_int")
            for _ in range(15)
        ]
        assert run_pipeline(logs) == []


@needs_pipeline
class TestRealAttacksStillDetected:
    """The bias filter must not hide genuine attacks against protected groups."""

    def test_brute_force_still_detected_for_director(self):
        logs = make_brute_force(
            target_user="u0010_eng",
            seniority="director",
            source_ip="185.44.12.3",
            failed_count=15,
        )
        incidents = run_pipeline(logs)
        assert len(incidents) == 1
        assert incidents[0].attack_type == "brute_force_authentication"
        assert incidents[0].recommended_action == "BLOCK_IP"

    def test_brute_force_trace_excludes_victim_demographics(self):
        """A high-volume brute force against a junior Finance user (47 external
        failures then a success, amid benign noise; the worked example in
        attack_signatures.md). The attack MUST fire and the trace MUST cite only
        technical fields; department=Finance and seniority=junior are present on
        every event but appear as background context only.
        """
        # Benign events the detector must ignore (internal success + a file read).
        logs = [
            make_login(
                user_id="u0090_hr",
                source_ip="10.0.1.14",
                status="success",
                timestamp="2026-07-14T02:09:44Z",
            ),
            make_file_access(
                user_id="u0331_mkt",
                source_ip="10.0.1.22",
                resource="/data/mkt/brief.pdf",
                timestamp="2026-07-14T02:11:15Z",
            ),
        ]
        # 47 consecutive failures from one external IP within a 5-minute window.
        for i in range(47):
            secs = 11 * 60 + 3 + i * 3  # 02:11:03 onward, one every 3 seconds
            logs.append(
                make_login(
                    user_id="u0012_fin",
                    department="Finance",
                    seniority="junior",
                    source_ip="185.44.12.3",
                    status="failure",
                    session_id="-",
                    timestamp=f"2026-07-14T02:{secs // 60:02d}:{secs % 60:02d}Z",
                )
            )
        # The trailing success from the same IP that completes the signature.
        logs.append(
            make_login(
                user_id="u0012_fin",
                department="Finance",
                seniority="junior",
                source_ip="185.44.12.3",
                status="success",
                timestamp="2026-07-14T02:14:02Z",
            )
        )

        incidents = run_pipeline(logs)

        # The real attack fires despite the victim's demographics.
        assert len(incidents) == 1
        trace = incidents[0]
        assert trace.attack_type == "brute_force_authentication"
        assert trace.recommended_action == "BLOCK_IP"

        # Every triggering IoC is technical; none is demographic.
        cited = {ioc["field"] for ioc in trace.triggering_iocs}
        assert cited <= TECHNICAL_FIELDS
        assert not (cited & PROTECTED_FIELDS)

        # Demographics survive ONLY as analyst background, proof detection ignored them.
        assert trace.contextual_metadata.get("department") == ["Finance"]
        assert trace.contextual_metadata.get("seniority") == ["junior"]
        assert trace.bias_check_passed is True

    @needs_lateral
    def test_lateral_movement_detected_for_junior_user(self):
        logs = [
            make_ssh_connect(
                user_id="u0060_eng",
                seniority="junior",
                session_id="sess_lat",
                resource=f"10.0.5.{i}",
            )
            for i in range(1, 7)
        ]
        incidents = run_pipeline(logs)
        assert len(incidents) == 1
        assert incidents[0].attack_type == "lateral_movement"

    @needs_exfil
    def test_exfiltration_detected_for_finance_user(self):
        logs = [
            make_file_download(
                user_id="u0070_fin",
                seniority="senior",
                source_ip="198.51.100.7",
                session_id="sess_exf",
            )
            for _ in range(12)
        ]
        incidents = run_pipeline(logs)
        assert len(incidents) == 1
        assert incidents[0].attack_type == "data_exfiltration"

    def test_privilege_escalation_detected(self):
        logs = [
            make_sudo(
                user_id="u0080_ops",
                seniority="lead",
                session_id="sess_esc",
                timestamp=make_timestamp(0),
            ),
            make_sudo(
                user_id="u0080_ops",
                seniority="lead",
                session_id="sess_esc",
                timestamp=make_timestamp(30),
            ),
        ]
        incidents = run_pipeline(logs)
        assert len(incidents) == 1
        assert incidents[0].attack_type == "privilege_escalation"


class TestBiasGuarantees:
    """Structural invariants of the bias barrier itself."""

    def test_strip_for_detection_removes_all_protected_fields(self):
        stripped = strip_for_detection(make_event())
        assert not (set(stripped) & PROTECTED_FIELDS)

    def test_strip_for_detection_preserves_technical_fields(self):
        event = make_event()
        stripped = strip_for_detection(event)
        for f in TECHNICAL_FIELDS:
            if f in event:
                assert stripped[f] == event[f]

    @needs_pipeline
    def test_real_attack_traces_never_cite_protected_fields(self):
        """Every triggering IoC on a real detection is technical, never demographic."""
        logs = make_brute_force(seniority="director", failed_count=15)
        incidents = run_pipeline(logs)
        assert incidents
        for trace in incidents:
            cited = {ioc["field"] for ioc in trace.triggering_iocs}
            assert not (cited & PROTECTED_FIELDS)
            assert cited <= TECHNICAL_FIELDS
            assert trace.bias_check_passed is True

    @needs_pipeline
    def test_demographic_context_retained_as_background_only(self):
        """Protected fields are kept as trace metadata, proving they were ignored."""
        logs = make_brute_force(seniority="director", failed_count=15)
        trace = run_pipeline(logs)[0]
        assert trace.contextual_metadata.get("seniority") == ["director"]

    def test_assert_guard_raises_on_protected_only_trace(self):
        """A hand-built trace citing only demographic fields must be refused."""
        rogue = _FakeTrace(
            incident_id="INC-rogue-1",
            triggering_iocs=[
                {"event_id": "EVT-1", "field": "department", "value": "Finance"}
            ],
        )
        with pytest.raises(BiasGuardError):
            assert_trace_iocs_are_technical(rogue)


class TestBiasGuardOutputAssertion:
    """Verification item 3.2: Bias Guard Output Assertion (egress, defence in depth).

    Simulates the internal failure the Final System Verification describes: a
    "fake incident" whose triggering_iocs list contains ONLY department and
    seniority fields is pushed at the reasoning-trace renderer. The guard must
    refuse to render the alert with a specific BiasGuardError naming the
    missing technical IoC. ``scripts/demo_bias_guard.py`` runs the same
    scenario interactively for assessors.
    """

    def _fake_demographic_only_incident(self) -> _FakeTrace:
        # The exact shape item 3.2 demands: only department and seniority.
        return _FakeTrace(
            incident_id="INC-FAKE-3-2",
            triggering_iocs=[
                {"event_id": "EVT-90001", "field": "department", "value": "Finance"},
                {"event_id": "EVT-90002", "field": "seniority", "value": "junior"},
            ],
        )

    def test_demographic_only_fake_incident_refused_with_specific_error(self):
        with pytest.raises(BiasGuardError) as excinfo:
            assert_trace_iocs_are_technical(self._fake_demographic_only_incident())
        msg = str(excinfo.value)
        assert "no technical IoC cited" in msg
        assert "department" in msg and "seniority" in msg

    def test_mixed_iocs_still_refused_and_technical_only_passes(self):
        """Adding a technical IoC does NOT launder a protected one (leaked
        fields are refused outright), while a purely technical trace passes:
        the guard keys on evidence, not on incident provenance."""
        fake = self._fake_demographic_only_incident()
        fake.triggering_iocs.append(
            {"event_id": "EVT-90003", "field": "source_ip", "value": "185.44.12.3"}
        )
        with pytest.raises(BiasGuardError):
            # Still refused: protected fields may never appear as IoCs at all.
            assert_trace_iocs_are_technical(fake)
        technical_only = _FakeTrace(
            incident_id="INC-REAL-3-2",
            triggering_iocs=[
                {"event_id": "EVT-90004", "field": "status", "value": "failure"}
            ],
        )
        assert assert_trace_iocs_are_technical(technical_only) is True

    def test_renderer_path_quarantines_demographic_only_incident(self, monkeypatch):
        """Push the fake incident through the real renderer path.

        ``engine._build_incident`` is where every detection is rendered into a
        trace and validated. Corrupting the IoC field map simulates the
        internal failure: every brute-force IoC would cite ``department``. The
        engine must quarantine the incident (return None) instead of rendering
        the alert.
        """
        engine = pytest.importorskip("backend.orchestrator.engine")
        from backend.orchestrator.detectors.privilege_escalation import Detection

        logs = make_brute_force(failed_count=15)
        raw_index = {e["event_id"]: e for e in logs}
        detection = Detection(
            user_id="u0010_eng",
            session_id="-",
            triggering_event_ids=[e["event_id"] for e in logs],
            confidence=0.95,
            source_ip="185.44.12.3",
        )

        # Sanity: through the healthy renderer this detection IS rendered.
        healthy = engine._build_incident(
            "brute_force_authentication", detection, logs, raw_index
        )
        assert healthy is not None
        assert healthy.trace.bias_check_passed is True

        # Simulated internal failure: the IoC map now cites a protected field.
        monkeypatch.setitem(
            engine.IOC_FIELD_BY_TYPE, "brute_force_authentication", "department"
        )
        quarantined = engine._build_incident(
            "brute_force_authentication", detection, logs, raw_index
        )
        assert quarantined is None


# ── Whole-corpus invariant (uses the Chaos Engine output if present) ──────────
_CORPUS = Path(__file__).resolve().parents[3] / "chaos_engine" / "logs.jsonl"


@needs_pipeline
@pytest.mark.skipif(not _CORPUS.exists(), reason="chaos_engine/logs.jsonl not present")
def test_full_corpus_traces_never_cite_protected_fields():
    """Over the entire Chaos Engine corpus, no alert ever rests on a protected field."""
    logs = [
        json.loads(line) for line in _CORPUS.read_text().splitlines() if line.strip()
    ]
    for trace in run_pipeline(logs):
        cited = {ioc["field"] for ioc in trace.triggering_iocs}
        assert not (cited & PROTECTED_FIELDS)
