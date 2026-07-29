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
  3. Config route calls ``invalidate_detection_cache()`` then schedules
     ``_all_incidents()`` as a FastAPI BackgroundTask, so detection starts
     running immediately — before the first dashboard request arrives.
  4. ``_all_incidents()`` reads raw_logs from aciro.db via ``load_corpus_from_db()``.
  5. Demographic fields are stripped (bias ingress guard, FR-BF-01) before any
     detector sees the corpus; the unstripped index is kept separately so
     ``contextual_metadata`` can show department/seniority to analysts.
  6. All four detectors run in parallel via ThreadPoolExecutor.
  7. Reasoning traces (RAG citation + future LLM reasoning) are built in
     parallel, one per detection. Parallelism here is the primary latency win:
     when LLM reasoning is added each trace will take multiple seconds — running
     them concurrently keeps total time at max(traces) instead of sum(traces).
  8. Bias egress guard (NFR-EQ-03) validates every trace; any alert that cites
     a protected field or no technical field is quarantined (dropped).
  9. Surviving incidents are written to the detected_incidents table in aciro.db
     so the Threat Dashboard has a durable, restart-safe snapshot.

Latency design (spec §6 — first trace within 5 minutes of chaos trigger):
  - Eager start: detection begins the moment ingestion finishes (step 3 above),
    not when the dashboard is first opened. This overlaps chaos-engine idle time
    with detection work.
  - Parallel execution: detectors and trace-builds run concurrently (steps 6–7),
    so adding expensive LLM calls per trace does not multiply total latency.
  - Thread safety: ``_incidents_cache`` is guarded by ``_detection_lock`` with
    double-checked locking so concurrent reads from the dashboard while a
    background write is in progress are safe without contention on the fast path.
"""

import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from backend.log_store.audit import record_detection_run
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
# bias-stripped corpus and returns a list of Detection objects. All four are
# independent and run in parallel during a detection pass.
DETECTORS: dict[str, Callable[[list[dict[str, Any]]], list[Detection]]] = {
    "brute_force_authentication": detect_brute_force_detections,
    "privilege_escalation": detect_privilege_escalation,
    "lateral_movement": detect_lateral_movement,
    "data_exfiltration": detect_data_exfiltration,
}

# Per-attack-type severity floor, escalated per-instance based on how far the
# triggering event count exceeds that vector's minimum threshold. Privilege
# escalation grants root access, so it outranks a blockable brute force even
# at its floor. Lateral movement means an attacker is actively pivoting across
# internal hosts. Data exfiltration means data is actively leaving the network.
#
# _ESCALATE_ABOVE is calibrated to each generator's actual rng.randint() range
# in chaos_engine.py (brute force 12-20, lateral movement 6-10, privilege
# escalation 3-6, exfiltration 12-18) so the cutoff falls inside the real
# range every generator can produce. If those generator ranges change, this
# calibration should be revisited — nothing enforces the two staying in sync.
_ESCALATE_ABOVE: dict[str, int] = {
    "brute_force_authentication": 16,
    "lateral_movement": 8,
    "privilege_escalation": 4,
    "data_exfiltration": 15,
}
_FLOOR_BY_TYPE: dict[str, str] = {
    "brute_force_authentication": "medium",
    "privilege_escalation": "high",
    "lateral_movement": "high",
    "data_exfiltration": "high",
}
_ESCALATED_BY_TYPE: dict[str, str] = {
    "brute_force_authentication": "high",
    "privilege_escalation": "critical",
    "lateral_movement": "critical",
    "data_exfiltration": "critical",
}


def _severity_for(detection: "Detection", attack_type: str) -> str:
    """Per-instance severity: the type's floor, escalated one tier if the
    triggering event count clears that vector's calibrated cutoff."""
    count = len(detection.triggering_event_ids)
    if count >= _ESCALATE_ABOVE.get(attack_type, float("inf")):
        return _ESCALATED_BY_TYPE.get(attack_type, "critical")
    return _FLOOR_BY_TYPE.get(attack_type, "medium")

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

# Incident cache — incrementally populated so the dashboard can show partial
# results while detection is still running (progressive streaming).
#
# _incidents_cache: always a valid list (never None). Starts empty, grows as
#   each _build_incident() call completes during a detection pass.
# _detection_running: True while a background pass is in progress. Exposed to
#   the frontend via list_incidents() so it can poll faster.
# _detection_generation: monotonic counter incremented on each invalidation.
#   A running pass checks this before each append and aborts if the generation
#   has advanced (user re-seeded mid-pass).
#
# _detection_lock guards writes (generation check + append as an atomic pair).
# API reads do NOT acquire the lock — they iterate the list directly, which is
# safe under CPython's GIL (list.append is atomic, and the for-loop in
# as_completed is the sole appender).
_incidents_cache: list["Incident"] = []
_detection_running: bool = False
_detection_generation: int = 0
_detection_lock = threading.Lock()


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
    """Discard cached detection results so the next run re-processes the corpus.

    Must be called (and is called) by config routes after any operation that
    replaces or appends to raw_logs in aciro.db:

    - POST /chaos-engine              (chaos engine regeneration)
    - POST /logs/load                 (manual JSONL upload)

    After calling this, the config route schedules ``_run_detection_pass()`` as
    a FastAPI BackgroundTask so detection starts immediately — before the first
    dashboard request arrives — maximising the time available to meet the
    spec §6 latency gate (first trace within 5 minutes of chaos trigger).
    """
    global _incidents_cache, _detection_running, _detection_generation
    with _detection_lock:
        _detection_generation += 1
        _incidents_cache = []
        _detection_running = False
    logger.info("Detection cache invalidated (gen %d) — background detection pass starting",
                _detection_generation)


def is_detection_running() -> bool:
    """Whether a background detection pass is currently in progress."""
    return _detection_running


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

    @property
    def severity(self) -> str:
        return _severity_for(self.detection, self.attack_type)

    def _triggering_events(self) -> list[dict[str, Any]]:
        """Return the raw (un-stripped) events that triggered this detection.

        Uses the DuckDB-sourced raw_index injected at construction time.
        Demographic fields are present here because this data is only surfaced
        to analysts via ``contextual_metadata``, never passed to detectors.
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
            "severity": self.severity,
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
                # Retrieval provenance (item 2.1 asks for the similarity score;
                # pdf_name + page let the UI deep-link into the source PDF).
                "score": self.trace.retrieval_score,
                "pdf_name": self.trace.playbook_pdf_name,
                "excerpt": self.trace.playbook_excerpt,
            }
        else:
            # Static fallback: no policy store registered in this process.
            citation = PLAYBOOK_CITATIONS.get(self.attack_type, {})
            playbook_citation = {
                "section": citation.get("section", "TBD"),
                "title": citation.get("title", f"{self.attack_type} Response"),
                "page": 0,
                "url": citation.get("reference", "Playbook TBD"),
                # Static fallback: nothing was retrieved, so no score/PDF.
                "score": None,
                "pdf_name": None,
                "excerpt": None,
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

def _run_detector(
    attack_type: str,
    detector: Callable[[list[dict[str, Any]]], list[Detection]],
    detection_corpus: list[dict[str, Any]],
) -> tuple[str, list[Detection]]:
    """Run one detector and return (attack_type, detections).

    Isolated as a named function so ThreadPoolExecutor can pickle it on
    platforms that require it, and so exceptions surface with the attack_type
    in the log rather than a generic future error.
    """
    try:
        return attack_type, detector(detection_corpus)
    except Exception:
        logger.exception("Detector %s raised an unexpected error", attack_type)
        return attack_type, []


def _build_incident(
    attack_type: str,
    detection: Detection,
    detection_corpus: list[dict[str, Any]],
    raw_index: dict[str, dict[str, Any]],
) -> "Incident | None":
    """Build a trace and validate one detection; return None if quarantined.

    This function is the unit of work executed by the trace-building thread
    pool (step 7 of the pipeline). Each call is independent: it reads shared
    data (detection_corpus, raw_index) but never writes to it. When LLM
    reasoning is added here, all N calls will execute concurrently, keeping
    total trace-build time at max(N trace times) instead of sum(N trace times).
    """
    trace = build_reasoning_trace(
        detection, attack_type, detection_corpus, raw_index=raw_index
    )
    incident = Incident(detection, attack_type, trace, raw_index)
    try:
        trace.bias_check_passed = assert_trace_iocs_are_technical(incident)
        return incident
    except BiasGuardError:
        # EGRESS quarantine: alert cites a protected field or no technical
        # field. Return None so the caller counts it without surfacing it.
        return None


def _run_detection_pass() -> None:
    """Run every detector over the DuckDB corpus, streaming results into
    ``_incidents_cache`` incrementally so the dashboard shows partial results
    while detection is still in progress.

    Called as a FastAPI BackgroundTask after corpus ingestion. Each completed
    incident is appended to the shared cache immediately, so API reads (which
    never acquire the lock) see it on their next poll.

    Pipeline steps:

    1. Read raw_logs from aciro.db via ``load_corpus_from_db()``.
    2. Build a raw event index (event_id -> full event) for contextual lookups.
    3. Strip demographic fields from every event (bias ingress guard, FR-BF-01).
    4. Run all four detectors in parallel (ThreadPoolExecutor).
    5. Build traces in parallel; each completed incident is appended to the
       shared cache under a brief lock (generation check + append).
    6. Final sort + DuckDB persistence after all futures complete.
    """
    global _incidents_cache, _detection_running, _detection_generation

    # Capture the generation we're working for — if it advances mid-pass
    # (user re-seeded), we abort rather than clobber the new pass's results.
    with _detection_lock:
        gen = _detection_generation
        _detection_running = True

    try:
        _run_detection_pass_inner(gen)
    finally:
        with _detection_lock:
            # Only clear running flag if we're still the active generation
            if _detection_generation == gen:
                _detection_running = False


def _run_detection_pass_inner(gen: int) -> None:
    """Inner implementation of the detection pass, separated for clean
    try/finally in the outer wrapper."""
    global _incidents_cache, _detection_running

    # --- Step 1: load corpus from DuckDB ----------------------------------
    raw_corpus = load_corpus_from_db()
    if not raw_corpus:
        logger.warning(
            "raw_logs table is empty or aciro.db does not exist — "
            "returning no incidents. Run the chaos engine from the Admin Panel."
        )
        return

    # --- Step 2: build raw index for contextual lookups ------------------
    raw_index: dict[str, dict[str, Any]] = {
        event["event_id"]: event for event in raw_corpus
    }

    # --- Step 3: bias ingress guard ---------------------------------------
    detection_corpus = [strip_for_detection(e) for e in raw_corpus]

    logger.info(
        "Detection pass starting (gen %d): %d events from DuckDB, "
        "%d detectors running in parallel",
        gen, len(detection_corpus), len(DETECTORS),
    )

    # --- Step 4: run all detectors in parallel ----------------------------
    all_detections: list[tuple[str, Detection]] = []
    with ThreadPoolExecutor(max_workers=len(DETECTORS)) as pool:
        detector_futures = {
            pool.submit(_run_detector, attack_type, detector, detection_corpus): attack_type
            for attack_type, detector in DETECTORS.items()
        }
        for future in as_completed(detector_futures):
            attack_type, detections = future.result()
            for detection in detections:
                all_detections.append((attack_type, detection))

    logger.info(
        "Detectors produced %d raw detections; building traces in parallel",
        len(all_detections),
    )

    # --- Step 5: build traces, appending each to cache incrementally ------
    quarantined: int = 0

    if all_detections:
        max_workers = min(len(all_detections), 8)
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            trace_futures = [
                pool.submit(
                    _build_incident,
                    attack_type,
                    detection,
                    detection_corpus,
                    raw_index,
                )
                for attack_type, detection in all_detections
            ]
            for future in as_completed(trace_futures):
                result = future.result()
                with _detection_lock:
                    # Abort if generation advanced (user re-seeded)
                    if _detection_generation != gen:
                        logger.info(
                            "Detection pass gen %d aborted — generation advanced to %d",
                            gen, _detection_generation,
                        )
                        return
                    if result is None:
                        quarantined += 1
                    else:
                        _incidents_cache.append(result)

    # --- Step 6: final sort -----------------------------------------------
    # During streaming, incidents appeared in completion order. Now snap to
    # chronological. Readers may briefly see the unsorted→sorted transition,
    # which is fine — the frontend re-renders the full list on each poll.
    with _detection_lock:
        if _detection_generation != gen:
            return
        _incidents_cache.sort(key=lambda inc: inc.detected_at)

    logger.info(
        "Detection pass complete (gen %d): %d incidents surfaced, %d quarantined",
        gen, len(_incidents_cache), quarantined,
    )

    # --- Step 7: audit trail (append-only) --------------------------------
    record_detection_run(
        [_persistence_row(inc) for inc in _incidents_cache],
        quarantined_count=quarantined,
    )

    # --- Step 8: persist to aciro.db --------------------------------------
    try:
        upsert_detected_incidents([_persistence_row(inc) for inc in _incidents_cache])
    except Exception:
        logger.exception(
            "Failed to write detected_incidents to aciro.db — "
            "incidents served from memory only until next restart"
        )


# ---------------------------------------------------------------------------
# Helper row builders
# ---------------------------------------------------------------------------

def _persistence_row(inc: Incident) -> dict[str, Any]:
    """Flatten an incident into the shape upsert_detected_incidents() expects.

    Combines the dashboard summary fields from ``summary_row()`` with the
    additional fields the Threat Dashboard detail view needs so the persistent
    store is self-contained.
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
    """Return incidents that pass the confidence threshold and optional filters.

    Reads ``_incidents_cache`` directly (no lock, no blocking). During a
    detection pass the cache grows incrementally, so each poll sees whatever
    incidents have been classified so far.
    """
    incidents = [
        inc for inc in _incidents_cache if inc.confidence >= _confidence_threshold
    ]
    if attack_type:
        incidents = [inc for inc in incidents if inc.attack_type == attack_type]
    if severity:
        incidents = [inc for inc in incidents if inc.severity == severity]
    return incidents


def list_incidents(
    limit: int = 50,
    offset: int = 0,
    attack_type: str | None = None,
    severity: str | None = None,
) -> dict[str, Any]:
    """Return a paginated incident listing (IncidentListResponse shape).

    Includes ``detection_in_progress`` so the frontend can poll faster while
    incidents are still being classified.
    """
    incidents = _visible_incidents(attack_type, severity)
    page = incidents[offset : offset + limit]
    return {
        "incidents": [inc.summary_row() for inc in page],
        "total_count": len(incidents),
        "limit": limit,
        "offset": offset,
        "detection_in_progress": _detection_running,
    }


def get_incident_trace(
    incident_id: str,
    include_context: bool = True,
) -> dict[str, Any] | None:
    """Return the full reasoning trace for one incident, or None if not found."""
    for inc in _incidents_cache:
        if inc.incident_id == incident_id and inc.confidence >= _confidence_threshold:
            return inc.trace_response(include_context=include_context)
    return None
