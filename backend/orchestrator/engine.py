"""
Reasoning Engine

Ties the detectors, the reasoning-trace renderer, and the log corpus together
into the data that backs the incident API endpoints:

- ``list_incidents()``      -> GET /incidents
- ``get_incident_trace()``  -> GET /incidents/{incident_id}/trace
- ``set_confidence_threshold()`` -> POST /detectors

Detections are computed once over the cached corpus and indexed by incident id.
A global confidence threshold filters which detections surface as incidents.
"""

from functools import lru_cache
from typing import Any, Callable

from backend.log_store.audit import record_detection_run
from backend.log_store.loader import get_corpus, get_event_index

from .bias_filter import (
    BiasGuardError,
    assert_trace_iocs_are_technical,
    strip_for_detection,
)
from .detectors.privilege_escalation import Detection
from .detectors import (
    detect_brute_force_detections,
    detect_data_exfiltration,
    detect_lateral_movement,
    detect_privilege_escalation,
)
from .reasoning_trace import (
    PLAYBOOK_CITATIONS,
    ReasoningTrace,
    build_reasoning_trace,
)

# attack_type -> detector returning Detection objects.
DETECTORS: dict[str, Callable[[list[dict[str, Any]]], list[Detection]]] = {
    "brute_force_authentication": detect_brute_force_detections,
    "privilege_escalation": detect_privilege_escalation,
    "lateral_movement": detect_lateral_movement,
    "data_exfiltration": detect_data_exfiltration,
}

# Per-attack-type severity. Placeholder heuristic until a scoring model exists;
# privilege escalation grants root, so it outranks a (blockable) brute force.
# Lateral movement means an attacker is actively pivoting across internal hosts.
# Data exfiltration means data is actively leaving the network.
SEVERITY_BY_TYPE: dict[str, str] = {
    "privilege_escalation": "critical",
    "lateral_movement": "critical",
    "data_exfiltration": "critical",
    "brute_force_authentication": "high",
}

# The single discriminating field that makes each triggering event an IoC.
# Lateral movement is defined by the set of distinct internal hosts reached, so
# the target host (``resource``) is what makes each event an indicator. For data
# exfiltration the external destination (``source_ip``) is what makes bulk
# downloads suspicious.
IOC_FIELD_BY_TYPE: dict[str, str] = {
    "brute_force_authentication": "status",
    "privilege_escalation": "action",
    "lateral_movement": "resource",
    "data_exfiltration": "source_ip",
}

# Global detector confidence threshold (0.0-1.0). Detections below this are
# suppressed. Updated via POST /detectors.
_confidence_threshold: float = 0.0


def set_confidence_threshold(value: float) -> None:
    """Update the global detector confidence threshold."""
    global _confidence_threshold
    _confidence_threshold = value


def get_confidence_threshold() -> float:
    return _confidence_threshold


class Incident:
    """A detection joined with its reasoning trace and summary metadata."""

    def __init__(self, detection: Detection, attack_type: str, trace: ReasoningTrace):
        self.detection = detection
        self.attack_type = attack_type
        self.trace = trace

    @property
    def incident_id(self) -> str:
        return self.trace.incident_id

    @property
    def confidence(self) -> float:
        return self.trace.confidence

    def _triggering_events(self) -> list[dict[str, Any]]:
        index = get_event_index()
        events = [
            index[eid] for eid in self.detection.triggering_event_ids if eid in index
        ]
        return sorted(events, key=lambda e: e["timestamp"])

    @property
    def detected_at(self) -> str:
        events = self._triggering_events()
        return events[0]["timestamp"] if events else ""

    @property
    def source_ip(self) -> str:
        if self.detection.source_ip:
            return self.detection.source_ip
        events = self._triggering_events()
        return events[0]["source_ip"] if events else "unknown"

    def summary_row(self) -> dict[str, Any]:
        """Shape matching IncidentListResponse.incidents[]."""
        return {
            "incident_id": self.incident_id,
            "attack_type": self.attack_type,
            "severity": SEVERITY_BY_TYPE.get(self.attack_type, "medium"),
            "detected_at": self.detected_at,
            "source_ip": self.source_ip,
            "target_user": self.detection.user_id,
            "summary": self.trace.plain_language_summary,
            "status": "open",
        }

    @property
    def triggering_iocs(self) -> list[dict[str, Any]]:
        """Technical IoC objects, one per triggering event.

        This is the structure the bias egress guard inspects
        (``assert_trace_iocs_are_technical``): each IoC names the single
        technical field that makes its event an indicator for this attack type.
        Exposing it as an attribute lets an ``Incident`` satisfy the bias
        filter's ``ReasoningTrace`` protocol directly.
        """
        ioc_field = IOC_FIELD_BY_TYPE.get(self.attack_type, "action")
        return [
            {
                "event_id": e["event_id"],
                "field": ioc_field,
                "value": str(e.get(ioc_field, "")),
                "timestamp": e["timestamp"],
            }
            for e in self._triggering_events()
        ]

    def trace_response(self, include_context: bool = True) -> dict[str, Any]:
        """Shape matching TracingCitingResponse."""
        events = self._triggering_events()
        triggering_iocs = self.triggering_iocs

        if self.trace.retrieval_score is not None:
            # Citation came from real RAG retrieval (see build_reasoning_trace).
            playbook_citation = {
                "section": self.trace.playbook_section,
                "title": self.trace.playbook_title or self.trace.playbook_section,
                "page": self.trace.playbook_page or 0,
                "url": self.trace.playbook_source or "",
            }
        else:
            # Static fallback: no policy store registered in this process.
            citation = PLAYBOOK_CITATIONS.get(self.attack_type, {})
            playbook_citation = {
                "section": citation.get("section", "TBD"),
                "title": citation.get("title", f"{self.attack_type} Response"),
                "page": 0,
                "url": citation.get("reference", "Playbook TBD"),
            }

        first = events[0] if events else {}
        contextual_metadata = {
            "target_user_department": first.get("department", "unknown"),
            "target_user_seniority": first.get("seniority", "unknown"),
            "note": (
                "Contextual fields are provided for analyst context only and are "
                "excluded from detection logic to avoid bias."
            ),
        }

        return {
            "incident_id": self.incident_id,
            "detected_at": self.detected_at,
            "attack_type": self.attack_type,
            "triggering_iocs": triggering_iocs,
            "playbook_citation": playbook_citation,
            "recommended_action": self.trace.recommended_action,
            "confidence": self.trace.confidence,
            "plain_language_summary": self.trace.plain_language_summary,
            "bias_check_passed": self.trace.bias_check_passed,
            "ioc_fields_used": self.trace.ioc_fields_used,
            "demographic_fields_ignored": self.trace.demographic_fields_ignored,
            "contextual_metadata": contextual_metadata if include_context else {},
        }


@lru_cache(maxsize=1)
def _all_incidents() -> list[Incident]:
    """Run every detector over the corpus and build incidents (unfiltered).

    The bias filter (§2.3) is enforced on both boundaries, mirroring
    ``pipeline.run_pipeline``:

    - INGRESS: demographic fields are stripped before any detector sees the
      corpus (``strip_for_detection``, FR-BF-01). The raw events stay available
      via ``get_event_index()`` so ``contextual_metadata`` can still show the
      demographic background that detection ignored.
    - EGRESS: every built incident is checked by
      ``assert_trace_iocs_are_technical``. An alert that cites no technical
      field (or any protected field) is quarantined -- dropped rather than
      surfaced -- per NFR-EQ-03, and never reaches the API.
    """
    detection_corpus = [strip_for_detection(e) for e in get_corpus()]
    raw_index = get_event_index()
    incidents: list[Incident] = []
    quarantined = 0
    for attack_type, detector in DETECTORS.items():
        for detection in detector(detection_corpus):
            trace = build_reasoning_trace(
                detection, attack_type, detection_corpus, raw_index=raw_index
            )
            incident = Incident(detection, attack_type, trace)
            try:
                trace.bias_check_passed = assert_trace_iocs_are_technical(incident)
            except BiasGuardError:
                # EGRESS quarantine: an alert that cites no technical field is
                # dropped, never surfaced. Counted for the audit trail so the
                # compliance view can see the bias guard fired (the quarantined
                # trace itself is deliberately not persisted).
                quarantined += 1
                continue
            incidents.append(incident)
    incidents.sort(key=lambda inc: inc.detected_at)

    # Persist this detection pass to the append-only audit store. The @lru_cache
    # above means this runs once per corpus load: once at startup, and again
    # each time a chaos-engine re-seed clears the cache (see
    # api/routes/config.py's _invalidate_incident_caches) -- exactly the
    # "append-only history survives a corpus reload" behavior audit.py is
    # designed for. Auditing never breaks detection: record_detection_run
    # swallows and logs its own failures.
    record_detection_run(
        [_audit_row(inc) for inc in incidents],
        quarantined_count=quarantined,
    )
    return incidents


def _audit_row(inc: Incident) -> dict[str, Any]:
    """Flatten an incident into the plain dict the audit store records."""
    return {
        "incident_id": inc.incident_id,
        "detected_at": inc.detected_at,
        "attack_type": inc.attack_type,
        "triggering_event_ids": inc.trace.triggering_event_ids,
        "playbook_section": inc.trace.playbook_section,
        "recommended_action": inc.trace.recommended_action,
        "confidence": inc.trace.confidence,
        "bias_check_passed": inc.trace.bias_check_passed,
    }


def _visible_incidents(attack_type: str | None, severity: str | None) -> list[Incident]:
    incidents = [
        inc for inc in _all_incidents() if inc.confidence >= _confidence_threshold
    ]
    if attack_type:
        incidents = [inc for inc in incidents if inc.attack_type == attack_type]
    if severity:
        incidents = [
            inc
            for inc in incidents
            if SEVERITY_BY_TYPE.get(inc.attack_type, "medium") == severity
        ]
    return incidents


def list_incidents(
    limit: int = 50,
    offset: int = 0,
    attack_type: str | None = None,
    severity: str | None = None,
) -> dict[str, Any]:
    """Return a paginated incident listing (IncidentListResponse shape)."""
    incidents = _visible_incidents(attack_type, severity)
    page = incidents[offset : offset + limit]
    return {
        "incidents": [inc.summary_row() for inc in page],
        "total_count": len(incidents),
        "limit": limit,
        "offset": offset,
    }


def get_incident_trace(
    incident_id: str, include_context: bool = True
) -> dict[str, Any] | None:
    """Return the reasoning trace for an incident, or None if not found."""
    for inc in _all_incidents():
        if inc.incident_id == incident_id and inc.confidence >= _confidence_threshold:
            return inc.trace_response(include_context=include_context)
    return None
