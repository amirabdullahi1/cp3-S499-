from fastapi import APIRouter
from backend.api.models import IncidentResponse

router = APIRouter()


@router.get("/incidents")
async def list_incidents() -> dict:
    """
    Return a list of all detected incidents.
    Not implemented in Sprint 1 — returns empty list.
    """
    return {"incidents": []}


@router.get("/incidents/{incident_id}/trace")
async def get_trace(incident_id: str) -> dict:
    """
    Return the full reasoning trace for a given incident ID.
    Not implemented in Sprint 1 — returns stub.
    """
    return {"status": "not_implemented", "incident_id": incident_id}
