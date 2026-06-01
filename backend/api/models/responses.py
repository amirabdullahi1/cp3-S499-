from pydantic import BaseModel
from typing import Literal, Optional


class MatchedLogEvent(BaseModel):
    """Log event matched by the Chat query"""
    event_id: str
    timestamp: str
    source_ip: str
    user_ip: Optional[str] = None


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


class ConfigResponse(BaseModel):
    """Toast notification for Config route requests"""
    status: Literal["success", "error"]
    message: str
    error_details: Optional[str] = None