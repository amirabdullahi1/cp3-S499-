from pydantic import BaseModel
from typing import Literal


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
    summary: str
    matched_events: list[dict]
    playbook_section: str | None = None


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


class ContextualMetadata(BaseModel):
    target_user_department: str
    target_user_seniority: str
    note: str


class TraceResponse(BaseModel):
    incident_id: str
    detected_at: str
    attack_type: str
    triggering_iocs: list[IocItem]
    playbook_citation: PlaybookCitation
    recommended_action: str
    confidence: float
    plain_language_summary: str
    bias_check_passed: bool
    contextual_metadata: ContextualMetadata


# --- GET /bias-proxy-list -------------------------------------------------

class BiasProxyListResponse(BaseModel):
    department: str
    seniority: str
    job_title: str
    location: str
    nationality: str


# --- POST /detectors ------------------------------------------------------

class UpdateThresholdResponse(BaseModel):
    status: str
    message: str