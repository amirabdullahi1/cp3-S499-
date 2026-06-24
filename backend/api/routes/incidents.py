from typing import Literal

from fastapi import APIRouter, HTTPException, Query

from backend.api.models import IncidentListResponse, TraceResponse
from backend.orchestrator.engine import get_incident_trace, list_incidents

router = APIRouter()

AttackType = Literal[
    "brute_force_authentication",
    "data_exfiltration",
    "lateral_movement",
    "privilege_escalation",
]
Severity = Literal["low", "medium", "high", "critical"]


@router.get("/incidents", response_model=IncidentListResponse)
async def list_incidents_endpoint(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    attack_type: AttackType | None = None,
    severity: Severity | None = None,
) -> dict:
    """
    List detected security incidents.

    Runs the reasoning engine's detectors over the log corpus and returns a
    paginated, optionally filtered listing.
    """
    return list_incidents(
        limit=limit,
        offset=offset,
        attack_type=attack_type,
        severity=severity,
    )


@router.get("/incidents/{incident_id}/trace", response_model=TraceResponse)
async def get_trace(incident_id: str, include_context: bool = True) -> dict:
    """
    Return the full reasoning trace and playbook citation for an incident.
    """
    trace = get_incident_trace(incident_id, include_context=include_context)
    if trace is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return trace
