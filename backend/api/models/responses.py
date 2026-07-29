from pydantic import BaseModel
from typing import Literal, Optional


class MatchedLogEvent(BaseModel):
    """Log event matched by the Chat query"""
    event_id: str
    timestamp: str
    source_ip: str
    user_id: str


class CausalChainStep(BaseModel):
    """One step in a multi-phase causal attack chain (Tier 3)."""
    label: str
    event_ids: list[str]
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    source_ip: Optional[str] = None
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    action_summary: str = ""
    link_to_next: Optional[str] = None


class MatchedIncident(BaseModel):
    """Incident-level grouping surfaced for Tier 2/3 chat queries."""
    attack_type: str
    severity: str = "medium"
    source_ip: Optional[str] = None
    target_user: Optional[str] = None
    event_count: int
    event_ids: list[str] = []
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    detail: Optional[str] = None
    recommended_action: Optional[str] = None


class IncidentResponse(BaseModel):
    incident_id: str
    attack_type: str
    iocs: list[str]
    playbook_section: str
    recommended_action: Literal[
        "REVOKE_ACCESS",
        "BLOCK_IP",
        "ESCALATE_TO_HUMAN",
        "MONITOR_ONLY",
    ]
    summary: str


class QueryResponse(BaseModel):
    """Response from Chat route - plain language query over log corpus"""
    summary: str
    matched_events: list[MatchedLogEvent]
    playbook_section: Optional[str] = None
    playbook_page: Optional[int] = None
    playbook_pdf_name: Optional[str] = None
    tool_trace: list[dict] = []
    total_elapsed_ms: float = 0.0
    chain: list[CausalChainStep] = []
    incidents: list[MatchedIncident] = []


class UpdateDetectorConfidenceThresholdResponse(BaseModel):
    status: str
    message: str


class AddUpdateSecurityPlaybookResponse(BaseModel):
    status: str
    message: str


class HealthStateResponse(BaseModel):
    status: str

# --- POST /chaos-engine -------------------------------------------------------

class ChaosConfigurationResponse(BaseModel):
    status: str
    message: str

# --- POST /chaos-engine/live-trigger ------------------------------------------

class ChaosEngineLiveTriggerResponse(BaseModel):
    """Chaos Engine v2 live trigger — Sprint 3 Incident Shootout.

    seed is generated server-side at request time (never client-supplied) so
    the Admin Panel button and CLI script cannot be used to replay a
    pre-staged run; the value is echoed back so the presenter can read it out
    to the room as proof of a fresh, live generation.
    """
    status: str
    message: str
    seed: int
    event_count: int
    generated_at: str

# --- POST /logs/load -------------------------------------------------------

class RejectionReason(BaseModel):
    event_id: str
    reason: str

class LogLoadingResponse(BaseModel):
    load_id: str
    events_received: int
    events_stored: int
    events_rejected: int
    corpus_size: int
    rejection_reasons: Optional[list[RejectionReason]] = None

# --- GET /incidents -------------------------------------------------------

class IncidentListItem(BaseModel):
    incident_id: str
    attack_type: str
    severity: str
    detected_at: str
    source_ip: str
    target_user: str
    summary: str
    status: str


class IncidentListResponse(BaseModel):
    incidents: list[IncidentListItem]
    total_count: int
    limit: int
    offset: int
    detection_in_progress: bool = False


# --- GET /incidents/{incident_id}/trace -----------------------------------

class IocItem(BaseModel):
    event_id: str
    field: str
    value: str
    timestamp: str


class PlaybookCitation(BaseModel):
    section: str
    title: str
    page: int
    url: str
    # Cosine similarity of the retrieved chunk (None on the static-fallback
    # path). Surfaced so the Reasoning Dashboard can show retrieval provenance.
    score: Optional[float] = None
    # Source playbook stem, used to deep-link GET /api/playbooks/{name}.pdf#page=N
    pdf_name: Optional[str] = None
    # The retrieved chunk verbatim, so the UI can show (and highlight) the exact
    # playbook sentences the recommendation rests on.
    excerpt: Optional[str] = None


class ContextualMetadata(BaseModel):
    target_user_department: str
    target_user_seniority: str
    note: str


class TracingCitingResponse(BaseModel):
    incident_id: str
    detected_at: str
    attack_type: str
    triggering_iocs: list[IocItem]
    playbook_citation: PlaybookCitation
    recommended_action: str
    confidence: float
    plain_language_summary: str
    bias_check_passed: bool
    # LOG-SPEC §7 trace format: technical IoC fields cited, demographic fields
    # present-but-ignored. Defaults keep older cached payloads valid.
    ioc_fields_used: list[str] = []
    demographic_fields_ignored: list[str] = []
    contextual_metadata: ContextualMetadata


# --- GET /bias-proxy-list -------------------------------------------------

class BiasProxyListResponse(BaseModel):
    department: str
    seniority: str
    job_title: str
    location: str
    nationality: str
