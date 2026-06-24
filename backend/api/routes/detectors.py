from fastapi import APIRouter

from backend.api.models import UpdateThresholdRequest, UpdateThresholdResponse
from backend.orchestrator.engine import set_confidence_threshold

router = APIRouter()


@router.post("/detectors", response_model=UpdateThresholdResponse)
async def update_threshold(req: UpdateThresholdRequest) -> dict:
    """
    Update the global detector confidence threshold. Detections scoring below
    the threshold are suppressed from the incident listing and trace lookups.
    """
    set_confidence_threshold(req.confidence_threshold)
    return {
        "status": "ok",
        "message": f"Confidence threshold set to {req.confidence_threshold}",
    }
