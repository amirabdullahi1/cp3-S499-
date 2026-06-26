from typing import Literal

from pydantic import BaseModel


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


class MatchedEvent(BaseModel):
    event_id: str
    timestamp: str
    source_ip: str
    user_id: str


class QueryResponse(BaseModel):
    summary: str
    matched_events: list[MatchedEvent]
    playbook_section: str | None = None


class PlaybookResponse(BaseModel):
    status: str
    message: str