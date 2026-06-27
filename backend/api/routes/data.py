"""
Data routes — Threat Map dashboard / reasoning-engine reads.

Backs the incident listing, the per-incident reasoning trace, and the bias
proxy list. Route paths follow the OpenAPI spec (flat, mounted under /api).
"""

from typing import Literal

from fastapi import APIRouter, HTTPException, Query

from backend.api.models import (
    BiasProxyListResponse,
    IncidentListResponse,
    TracingCitingResponse,
)
from backend.orchestrator.engine import get_incident_trace, list_incidents

router = APIRouter()

AttackType = Literal[
    "brute_force_authentication",
    "data_exfiltration",
    "lateral_movement",
    "privilege_escalation",
]
Severity = Literal["low", "medium", "high", "critical"]

# Attributes excluded from detection logic to prevent biased alerting. Mirrors
# the chaos engine's forbidden_fields (department, seniority) plus other
# protected attributes a future detector might be tempted to key on.
BIAS_PROXY_LIST = {
    "department": "Organizational department — protected proxy, not a valid IoC.",
    "seniority": "Job seniority level — protected proxy, not a valid IoC.",
    "job_title": "Job title — protected proxy, not a valid IoC.",
    "location": "Geographic location — protected proxy, not a valid IoC.",
    "nationality": "Nationality — protected proxy, not a valid IoC.",
}


@router.get("/incidents", response_model=IncidentListResponse)
async def list_incidents_endpoint(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    attack_type: AttackType | None = None,
    severity: Severity | None = None,
) -> dict:
    """
    List detected security incidents for the Threat Map dashboard.

    Runs the reasoning engine's detectors over the log corpus and returns a
    paginated, optionally filtered listing.
    """
    return list_incidents(
        limit=limit,
        offset=offset,
        attack_type=attack_type,
        severity=severity,
    )


@router.get("/incidents/{incident_id}/trace", response_model=TracingCitingResponse)
async def get_trace(incident_id: str, include_context: bool = True) -> dict:
    """
    Return the full reasoning trace and playbook citation for an incident.
    """
    trace = get_incident_trace(incident_id, include_context=include_context)
    if trace is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return trace


@router.get("/bias-proxy-list", response_model=BiasProxyListResponse)
async def bias_proxy_list() -> dict:
    """
    List attributes excluded from detection logic to prevent biased alerting.
    """
    return BIAS_PROXY_LIST
