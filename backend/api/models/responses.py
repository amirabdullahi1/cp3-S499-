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