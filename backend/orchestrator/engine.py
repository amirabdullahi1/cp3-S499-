"""
Reasoning Engine

Ties the detectors, the reasoning-trace renderer, and the DuckDB log corpus
together into the data that backs the incident API endpoints:

- ``list_incidents()``             -> GET /incidents
- ``get_incident_trace()``         -> GET /incidents/{incident_id}/trace
- ``set_confidence_threshold()``   -> POST /detectors
- ``invalidate_detection_cache()`` -> called by config routes after corpus changes

Pipeline flow (end-to-end):
  1. Admin Panel triggers the chaos engine (or uploads logs).
  2. raw_logs table in aciro.db is updated with the new corpus.
  3. Config route calls ``invalidate_detection_cache()``.
  4. Next request to /incidents triggers ``_all_incidents()``.
  5. ``_all_incidents()`` reads raw_logs from aciro.db via ``load_corpus_from_db()``.
  6. Demographic fields are stripped (bias ingress guard, FR-BF-01) before any
     detector sees the corpus; the unstripped index is kept separately so
     ``contextual_metadata`` can still show department/seniority to analysts.
  7. All four detectors run over the stripped corpus.
  8. Each detection gets a ReasoningTrace with a RAG playbook citation.
  9. Bias egress guard (NFR-EQ-03) validates every trace; any alert that cites
     a protected field or no technical field is quarantined (dropped).
  10. Surviving incidents are written to the detected_incidents table in aciro.db
      so the Threat Dashboard has a durable, restart-safe snapshot.
"""

import logging
from typing import Any, Callable

from backend.log_store.loader import load_corpus_from_db, upsert_detected_incidents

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

logger = logging.getLogger("aciro.engine")

# ---------------------------------------------------------------------------
# Detector registry
# ---------------------------------------------------------------------------

# Maps attack_type label -> detector callable. Each detector accepts the
# bias-stripped corpus and returns a list of Detection objects.
DETECTORS: dict[str, Callable[[list[dict[str, Any]]], list[Detection]]] = {
    "brute_force_authentication": detect_brute_force_detections,
    "privilege_escalation": detect_privilege_escalation,
    "lateral_movement": detect_lateral_movement,
    "data_exfiltration": detect_data_exfiltration,
}

# Per-attack-type severity. Placeholder heuristic until a scoring model exists.
# Privilege escalation grants root access, so it outranks a blockable brute force.
# Lateral movement means an attacker is actively pivoting across internal hosts.
# Data exfiltration means data is actively leaving the network.
SEVERITY_BY_TYPE: dict[str, str] = {
    "privilege_escalation": "critical",
    "lateral_movement": "critical",
    "data_exfiltration": "critical",
    "brute_force_authentication": "high",
}

# The single discriminating field that makes each triggering event an IoC.
# Lateral movement is defined by the set of distinct internal hosts reached,
# so the target host (``resource``) is what marks each event. For data
# exfiltration the external destination (``source_ip``) is what makes bulk
# downloads suspicious.
IOC_FIELD_BY_TYPE: dict[str, str] = {
    "brute_force_authentication": "status",
    "privilege_escalation": "action",
    "lateral_movement": "resource",
    "data_exfiltration": "source_ip",
}

# ---------------------------------------------------------------------------
# Module-level state
# ---------------------------------------------------------------------------

# Global detector confidence threshold (0.0-1.0). Detections below this are
# suppressed from API responses. Updated via POST /detectors.
_confidence_threshold: float = 0.0

# Incident cache for the current corpus. None means "not yet computed".
# _all_incidents() populates this on first call and returns it on subsequent
# calls. invalidate_detection_cache() resets it to None so the next call
# re-runs the full pipeline over whatever is currently in raw_logs.
#
# This replaces the previous @lru_cache(maxsize=1) approach, which had no
# external invalidation hook and therefore never reflected corpus changes made
# through the Admin Panel after startup.
_incidents_cache: list["Incident"] | None = None


# ---------------------------------------------------------------------------
# Public control functions
# ---------------------------------------------------------------------------

def set_confidence_threshold(value: float) -> None:
    """Update the global detector confidence threshold (0.0–1.0)."""
    global _confidence_threshold
    _confidence_threshold = value


def get_confidence_threshold() -> float:
    """Return the current detector confidence threshold."""
    return _confidence_threshold


def invalidate_detection_cache() -> None:
    """Discard cached detection results so the next request re-runs the pipeline.

    Must be called after any operation that replaces or appends to raw_logs
    in aciro.db so the dashboard reflects the new data:

    - POST /chaos-engine        (chaos engine regeneration)
    - POST /chaos-engine/live-trigger  (live 10 k-event run)
    - POST /logs/load           (manual JSONL upload)

    Without this call the dashboard would continue serving stale incidents
    derived from whatever corpus was loaded at startup.
    """
    global _incidents_cache
    _incidents_cache = None
    logger.info("Detection cache invalidated — next /incidents request re-runs pipeline")


# ---------------------------------------------------------------------------
# Incident class
# ---------------------------------------------------------------------------

class Incident:
    """A detection joined with its reasoning trace and summary metadata.

    ``raw_index`` is the full event_id -> event dict built from the unstripped
    DuckDB corpus (demographic fields still present). It is injected at
    construction time so ``_triggering_events()`` never needs to call a
    module-level function — the old ``get_event_index()`` from loader_S1.py
    pointed at a stale in-memory corpus and is no longer used.
    """

    def __init__(
        self,
        detection: Detection,
        attack_type: str,
        trace: ReasoningTrace,
        raw_index: dict[str, dict[str, Any]],
    ) -> None:
        self.detection = detection
        self.attack_type = attack_type
        self.trace = trace
        self._raw_index = raw_index

    @property
    def incident_id(self) -> str:
        return self.trace.incident_id

    @property
    def confidence(self) -> float:
        return self.trace.confidence

    def _triggering_events(self) -> list[dict[str, Any]]:
        """Return the raw (un-stripped) events that triggered this detection.

        Uses the DuckDB-sourced raw_index injected at construction time.
        Demographic fields are present here because this data is only used for
        ``contextual_metadata`` (analyst transparency), never for detection logic.
        """
        events = [
            self._raw_index[eid]
            for eid in self.detection.triggering_event_ids
            if eid in self._raw_index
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
        """Return the dict shape matching IncidentListResponse.incidents[]."""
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

        This is the structure the bias egress guard inspects via
        ``assert_trace_iocs_are_technical``: each IoC names the single
        technical field that makes its event an indicator for this attack type.
        Exposing it as a property lets ``Incident`` satisfy the bias filter's
        ``ReasoningTrace`` protocol directly.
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
        """Return the dict shape matching TracingCitingResponse."""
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


# ---------------------------------------------------------------------------
# Core detection pipeline
# ---------------------------------------------------------------------------

def _all_incidents() -> list[Incident]:
    """Run every detector over the DuckDB corpus and return all incidents.

    Results are stored in ``_incidents_cache`` for the lifetime of the current
    corpus. Call ``invalidate_detection_cache()`` to force a fresh run after
    the corpus in aciro.db changes (e.g. chaos engine triggered from Admin Panel).

    Pipeline steps executed here:

    1. Read raw_logs from aciro.db via ``load_corpus_from_db()``.
    2. Build a raw event index (event_id -> full event) for contextual lookups.
       Demographic fields are present in this index — they are only surfaced
       to analysts via ``contextual_metadata``, never passed to detectors.
    3. Strip demographic fields from every event (bias ingress guard, FR-BF-01)
       to produce the ``detection_corpus`` that detectors receive.
    4. Run all four detectors over the stripped corpus.
    5. Build a ReasoningTrace (with RAG playbook citation) for each detection.
    6. Validate each trace via the bias egress guard (NFR-EQ-03). Any alert
       that cites a protected field or no technical field is quarantined —
       counted but never surfaced or persisted.
    7. Write surviving incidents to the detected_incidents table in aciro.db
       so the Threat Dashboard has a durable snapshot that survives restarts.
    """
    global _incidents_cache
    if _incidents_cache is not None:
        return _incidents_cache

    # --- Step 1: load corpus from DuckDB --------------------------------------
    raw_corpus = load_corpus_from_db()
    if not raw_corpus:
        logger.warning(
            "raw_logs table is empty or aciro.db does not exist — "
            "returning no incidents. Run the chaos engine from the Admin Panel "
            "to populate the corpus."
        )
        _incidents_cache = []
        return _incidents_cache

    # --- Step 2: build raw index for contextual lookups -----------------------
    # event_id -> full event (with department/seniority intact). Passed into
    # each Incident so _triggering_events() can surface demographic context to
    # analysts without ever letting that context reach detectors.
    raw_index: dict[str, dict[str, Any]] = {
        event["event_id"]: event for event in raw_corpus
    }

    # --- Step 3: bias ingress guard -------------------------------------------
    # Remove all protected fields before any detector sees the corpus.
    detection_corpus = [strip_for_detection(e) for e in raw_corpus]

    logger.info(
        "Detection pass starting: %d events loaded from DuckDB", len(detection_corpus)
    )

    # --- Steps 4–6: detect, trace, egress-guard --------------------------------
    incidents: list[Incident] = []
    quarantined: int = 0

    for attack_type, detector in DETECTORS.items():
        for detection in detector(detection_corpus):
            trace = build_reasoning_trace(
                detection, attack_type, detection_corpus, raw_index=raw_index
            )
            # raw_index is injected into Incident directly so _triggering_events()
            # does not depend on any module-level corpus reference.
            incident = Incident(detection, attack_type, trace, raw_index)
            try:
                trace.bias_check_passed = assert_trace_iocs_are_technical(incident)
            except BiasGuardError:
                # EGRESS quarantine: alert cites a protected field or no
                # technical field. Drop it entirely; only the count is
                # recorded in the audit trail (the trace itself is not stored).
                quarantined += 1
                continue
            incidents.append(incident)

    incidents.sort(key=lambda inc: inc.detected_at)

    logger.info(
        "Detection pass complete: %d incidents surfaced, %d quarantined",
        len(incidents),
        quarantined,
    )

    # --- Step 7: persist detected incidents to aciro.db -----------------------
    # The detected_incidents table is the authoritative output store for the
    # Threat Dashboard. It is rebuilt from scratch on every detection pass so
    # it always mirrors the current corpus exactly.
    try:
        upsert_detected_incidents([_persistence_row(inc) for inc in incidents])
    except Exception:
        # Persistence failure must never break the in-flight request. The
        # in-memory cache still serves the dashboard for this process lifetime,
        # but data will not survive a restart if this path keeps failing.
        logger.exception(
            "Failed to write detected_incidents to aciro.db — "
            "incidents will be served from memory only until next restart"
        )

    # Populate the cache so subsequent calls skip all the above work until the
    # next invalidate_detection_cache() call.
    _incidents_cache = incidents
    return _incidents_cache


# ---------------------------------------------------------------------------
# Helper row builders
# ---------------------------------------------------------------------------

def _persistence_row(inc: Incident) -> dict[str, Any]:
    """Flatten an incident into the shape upsert_detected_incidents() expects.

    Combines the dashboard summary fields from ``summary_row()`` with the
    additional fields the Threat Dashboard detail view needs so the persistent
    store is self-contained and the dashboard never needs to re-run detection
    to fill in missing columns.
    """
    summary = inc.summary_row()
    return {
        **summary,
        "playbook_section": inc.trace.playbook_section,
        "recommended_action": inc.trace.recommended_action,
        "bias_check_passed": inc.trace.bias_check_passed,
        "triggering_event_ids": list(inc.detection.triggering_event_ids),
    }


# ---------------------------------------------------------------------------
# Public query functions (back the API routes)
# ---------------------------------------------------------------------------

def _visible_incidents(
    attack_type: str | None,
    severity: str | None,
) -> list[Incident]:
    """Return incidents that pass the confidence threshold and optional filters."""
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
    incident_id: str,
    include_context: bool = True,
) -> dict[str, Any] | None:
    """Return the full reasoning trace for one incident, or None if not found."""
    for inc in _all_incidents():
        if inc.incident_id == incident_id and inc.confidence >= _confidence_threshold:
            return inc.trace_response(include_context=include_context)
    return None
