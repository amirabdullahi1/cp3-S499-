from fastapi import APIRouter
from backend.api.models.requests import ChaosEngineConfig, DetectorConfig, PlaybookConfig
from backend.api.models.responses import ConfigResponse
from backend.orchestrator.engine import set_confidence_threshold

router = APIRouter()


@router.post("/chaos-engine")
async def configure_chaos_engine(config: ChaosEngineConfig) -> ConfigResponse:
    """
    Configure the Chaos Engine with logging parameters from the Admin Panel.
    
    The Admin Panel allows administrators to configure system settings and manage content.
    This endpoint modifies how the Chaos Engine generates test log events.
    
    Args:
        config: Configuration with optional seed (for reproducible logs) or 
                event_set_size (to modify total number of generated events)
    
    Returns:
        Toast notification with status and message for the admin
    
    Not implemented in Sprint 1 — returns success stub.
    """
    return ConfigResponse(
        status="success",
        message="Chaos Engine configuration submitted",
    )


@router.post("/detectors")
async def configure_detectors(config: DetectorConfig) -> ConfigResponse:
    """
    Update detector confidence threshold from the Admin Panel.
    
    Allows administrators to adjust the sensitivity of threat detectors by modifying
    the confidence threshold required for reporting an event as an attack. Changes
    the prominence of certain types of errors (e.g., false positives vs false negatives).
    
    Args:
        config: DetectorConfig with confidence_threshold (0.0-1.0 range)
    
    Returns:
        Toast notification with status and message for the admin
    """
    set_confidence_threshold(config.confidence_threshold)
    return ConfigResponse(
        status="success",
        message=f"Detector confidence threshold set to {config.confidence_threshold}",
    )


@router.post("/playbooks")
async def configure_playbooks(config: PlaybookConfig) -> ConfigResponse:
    """
    Add or update a security playbook in the dataset from the Admin Panel.
    
    Allows administrators to keep playbooks current with recently published security
    recommendations. This endpoint adds a new playbook or updates an existing one
    with a matching name.
    
    Args:
        config: PlaybookConfig with playbook name and content
    
    Returns:
        Toast notification with status and message for the admin
    
    Not implemented in Sprint 1 — returns success stub.
    """
    return ConfigResponse(
        status="success",
        message=f"Playbook '{config.name}' configured successfully",
    )

