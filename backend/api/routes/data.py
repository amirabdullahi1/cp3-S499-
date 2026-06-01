from fastapi import APIRouter
from backend.api.models.responses import IncidentResponse

router = APIRouter()


@router.get("/incidents")
async def list_incidents() -> dict:
    """
    Return a list of all detected incidents.
    Provides incident metadata for the Threat Map dashboard visualization.
    
    Returns:
        List of incident objects with IDs, attack types, severity levels, and detection timestamps.
    
    Not implemented in Sprint 1 — returns empty list.
    """
    return {"incidents": []}


@router.get("/incidents/{incident_id}/trace")
async def get_trace(incident_id: str) -> dict:
    """
    Return the full reasoning trace for a given incident ID.
    
    Args:
        incident_id: The unique identifier of the incident
    
    Returns:
        Reasoning trace showing how the incident was detected and analyzed.
    
    Not implemented in Sprint 1 — returns stub.
    """
    return {"status": "not_implemented", "incident_id": incident_id}
