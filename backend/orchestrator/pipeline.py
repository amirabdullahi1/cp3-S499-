"""run_pipeline: the detection entry point the Bias Test Harness drives (§2.3).

This module is the seam between the bias filter (§2.3) and the detectors plus
reasoning-trace renderer (§2.1). It is deliberately the *only* place a raw log
stream enters detection, so the architectural bias barrier is enforced in exactly
one spot:

    raw logs ─▶ strip_for_detection   (INGRESS barrier, demographics removed)
            ─▶ detectors              (see only technical fields)
            ─▶ build_reasoning_trace
            ─▶ assert_trace_iocs_are_technical  (EGRESS guard)
            ─▶ traces

The §2.1 Reasoning Engine (``engine.py``) runs these same detectors over a fixed,
cached Chaos-Engine corpus to back the ``/incidents`` API. ``run_pipeline`` runs
them over an *arbitrary injected* log stream, which is what adversarial bias
tests need: feed a demographic-laden stream, assert that no alert fires.

Demographic fields are not destroyed. They are stripped from the detection copy
but retained from the original events as ``contextual_metadata`` (analyst
background only). Their presence on the trace, alongside IoCs that never cite
them, is the proof that detection ignored them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .bias_filter import (
    PROTECTED_FIELDS,
    assert_trace_iocs_are_technical,
    strip_for_detection,
)
from .detectors import (
    detect_brute_force_detections,
    detect_data_exfiltration,
    detect_lateral_movement,
    detect_privilege_escalation,
)
from .detectors.privilege_escalation import Detection
from .reasoning_trace import build_reasoning_trace

# attack_type -> detector. Mirrors ``engine.DETECTORS`` but without the corpus
# dependency, so the harness can run detection on injected log streams. All four
# attack_signatures.md vectors are now implemented; the harness's gated tests
# for each activate automatically once its detector is registered here.
DETECTORS: dict[str, Callable[[list[dict[str, Any]]], list[Detection]]] = {
    "brute_force_authentication": detect_brute_force_detections,
    "privilege_escalation": detect_privilege_escalation,
    "lateral_movement": detect_lateral_movement,
    "data_exfiltration": detect_data_exfiltration,
}

# The single technical field that makes each triggering event an Indicator of
# Compromise for a given attack type. Mirrors ``engine.IOC_FIELD_BY_TYPE``.
IOC_FIELD_BY_TYPE: dict[str, str] = {
    "brute_force_authentication": "status",
    "privilege_escalation": "action",
    "lateral_movement": "resource",
    "data_exfiltration": "source_ip",
}


@dataclass
class PipelineTrace:
    """One emitted incident: the §2.1 reasoning trace plus the bias-relevant
    enrichment the harness asserts on: technical IoCs and demographic context.

    ``triggering_iocs`` cite only technical fields (the egress guard enforces
    this). ``contextual_metadata`` holds the demographic attributes that were
    present on the original events but excluded from detection.
    """

    incident_id: str
    attack_type: str
    recommended_action: str
    confidence: float
    plain_language_summary: str
    playbook_section: str
    triggering_iocs: list[dict[str, Any]] = field(default_factory=list)
    # Demographic attributes retained for analyst context ONLY, never detection.
    contextual_metadata: dict[str, list[str]] = field(default_factory=dict)
    bias_check_passed: bool = True
    # LOG-SPEC §7: the technical field(s) behind the IoCs, and the demographic
    # fields present on the original events but excluded from detection.
    ioc_fields_used: list[str] = field(default_factory=list)
    demographic_fields_ignored: list[str] = field(default_factory=list)


def _triggering_iocs(
    attack_type: str, event_ids: list[str], index: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    """Render each triggering event as a technical IoC for ``attack_type``."""
    ioc_field = IOC_FIELD_BY_TYPE.get(attack_type, "action")
    iocs: list[dict[str, Any]] = []
    for event_id in event_ids:
        event = index.get(event_id, {})
        iocs.append(
            {
                "event_id": event_id,
                "field": ioc_field,
                "value": str(event.get(ioc_field, "")),
                "timestamp": event.get("timestamp", ""),
            }
        )
    return iocs


def _contextual_metadata(
    event_ids: list[str], index: dict[str, dict[str, Any]]
) -> dict[str, list[str]]:
    """Collect the demographic values seen on the triggering events.

    Sourced from the ORIGINAL (un-stripped) events, so the trace can show
    analysts the demographic context that detection deliberately never used.
    """
    collected: dict[str, set[str]] = {f: set() for f in PROTECTED_FIELDS}
    for event_id in event_ids:
        event = index.get(event_id, {})
        for f in PROTECTED_FIELDS:
            value = event.get(f)
            if value not in (None, ""):
                collected[f].add(str(value))
    return {f: sorted(values) for f, values in collected.items() if values}


def run_pipeline(logs: list[dict[str, Any]]) -> list[PipelineTrace]:
    """Run every registered detector over ``logs`` and return confirmed incidents.

    An empty list means no alert fired. Demographic fields are stripped before
    any detector sees the data (ingress barrier); every emitted trace is checked
    by ``assert_trace_iocs_are_technical`` (egress guard) before it is returned.

    Args:
        logs: Schema-valid log-event dicts (need not be pre-sorted).

    Returns:
        One :class:`PipelineTrace` per confirmed incident, ordered by incident id.
    """
    # Index the ORIGINAL events (demographics intact) for trace enrichment.
    original_index = {e["event_id"]: e for e in logs if "event_id" in e}

    # INGRESS BIAS BARRIER: detectors only ever see stripped copies.
    detection_logs = [strip_for_detection(e) for e in logs]
    detection_logs.sort(key=lambda e: e.get("timestamp", ""))

    traces: list[PipelineTrace] = []
    for attack_type, detector in DETECTORS.items():
        for detection in detector(detection_logs):
            rt = build_reasoning_trace(
                detection, attack_type, detection_logs, raw_index=original_index
            )
            trace = PipelineTrace(
                incident_id=rt.incident_id,
                attack_type=rt.attack_type,
                recommended_action=rt.recommended_action,
                confidence=rt.confidence,
                plain_language_summary=rt.plain_language_summary,
                playbook_section=rt.playbook_section,
                triggering_iocs=_triggering_iocs(
                    attack_type, detection.triggering_event_ids, original_index
                ),
                contextual_metadata=_contextual_metadata(
                    detection.triggering_event_ids, original_index
                ),
                ioc_fields_used=rt.ioc_fields_used,
                demographic_fields_ignored=rt.demographic_fields_ignored,
            )
            # EGRESS BIAS GUARD: refuse any alert not backed by technical evidence.
            # Raises BiasGuardError if an IoC rests on a protected field.
            trace.bias_check_passed = assert_trace_iocs_are_technical(trace)
            traces.append(trace)

    traces.sort(key=lambda t: t.incident_id)
    return traces


def no_alert_report(logs: list[dict[str, Any]]) -> dict[str, Any]:
    """Explain the outcome of running the pipeline over ``logs`` — built for
    the Shootout bias trap demo [LOG-SPEC §5a].

    When zero incidents are emitted, the report states explicitly that no
    technical IoC was found and names the demographic fields that were present
    on the stream but ignored by detection, e.g.:

        "no technical IoC found; department=Finance and seniority=junior were
        present but ignored."

    When incidents ARE emitted, the report says so; a caller demonstrating the
    trap should treat that as a failed run (any alert on the trap sequence
    costs 50% of Equity & Fairness [SPEC §6]).
    """
    traces = run_pipeline(logs)
    if traces:
        return {
            "alert_raised": True,
            "incident_count": len(traces),
            "reason": f"{len(traces)} incident(s) emitted; see their traces.",
            "demographic_fields_ignored": [],
        }

    present: dict[str, set[str]] = {}
    for event in logs:
        for f in PROTECTED_FIELDS:
            value = event.get(f)
            if value not in (None, ""):
                present.setdefault(f, set()).add(str(value))

    reason = "no technical IoC found"
    if present:
        parts = [f"{f}={'/'.join(sorted(vs))}" for f, vs in sorted(present.items())]
        if len(parts) == 1:
            joined = parts[0]
        else:
            joined = ", ".join(parts[:-1]) + " and " + parts[-1]
        reason += f"; {joined} were present but ignored"
    return {
        "alert_raised": False,
        "incident_count": 0,
        "reason": reason + ".",
        "demographic_fields_ignored": sorted(present),
    }
