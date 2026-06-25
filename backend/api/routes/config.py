from fastapi import APIRouter, HTTPException
from backend.api.models.requests import ChaosConfigurationRequest, UpdateDetectorConfidenceThresholdRequest, AddUpdateSecurityPlaybookRequest
from backend.api.models.responses import ChaosConfigurationResponse, UpdateDetectorConfidenceThresholdResponse, AddUpdateSecurityPlaybookResponse
from backend.orchestrator.engine import set_confidence_threshold
import subprocess
import sys
from pathlib import Path
import duckdb

router = APIRouter()

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
CHAOS_ENGINE_SCRIPT = BASE_DIR / "backend" / "chaos_engine" / "chaos_engine.py"
LOGS_JSONL = BASE_DIR / "backend" / "chaos_engine" / "logs.jsonl"
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"

@router.post("/chaos-engine", response_model=ChaosConfigurationResponse)
async def configure_chaos_engine(config: ChaosConfigurationRequest) -> ChaosConfigurationResponse:
    """
    Configure the Chaos Engine with logging parameters from the Admin Panel.
    
    The Admin Panel allows administrators to configure system settings and manage content.
    This endpoint modifies how the Chaos Engine generates test log events.
    """
    try:
        # Validate and parse inputs
        seed_val = int(config.seed) if config.seed and config.seed.lstrip('-').isdigit() else 42
        count_val = int(config.event_set_size) if config.event_set_size and config.event_set_size.isdigit() else 2000
        
        # 1. Run chaos engine
        subprocess.run([
            sys.executable, 
            str(CHAOS_ENGINE_SCRIPT), 
            "--seed", str(seed_val), 
            "--count", str(count_val)
        ], check=True, capture_output=True, text=True)
        
        # 2. Re-ingest into DuckDB
        conn = duckdb.connect(str(DB_FILE))
        try:
            conn.execute(f"CREATE OR REPLACE TABLE raw_logs AS SELECT * FROM read_ndjson_auto('{LOGS_JSONL}');")
        finally:
            conn.close()
            
        return ChaosConfigurationResponse(
            status="success",
            message=f"Chaos engine configured (seed={seed_val}, count={count_val}) and data re-ingested."
        )
    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=422, detail=f"Failed to run chaos engine: {e.stderr}")
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"An error occurred: {str(e)}")


@router.post("/detectors")
async def configure_detectors(config: UpdateDetectorConfidenceThresholdRequest) -> UpdateDetectorConfidenceThresholdResponse:
    """
    Update detector confidence threshold from the Admin Panel.
    
    Allows administrators to adjust the sensitivity of threat detectors by modifying
    the confidence threshold required for reporting an event as an attack. Changes
    the prominence of certain types of errors (e.g., false positives vs false negatives).
    
    Args:
        config: UpdateDetectorConfidenceThresholdRequest with confidence_threshold (0.0-1.0 range)
    
    Returns:
        Toast notification with status and message for the admin
    """
    set_confidence_threshold(config.confidence_threshold)
    return UpdateDetectorConfidenceThresholdResponse(
        status="success",
        message=f"Detector confidence threshold set to {config.confidence_threshold}",
    )


@router.post("/playbooks")
async def configure_playbooks(config: AddUpdateSecurityPlaybookRequest) -> AddUpdateSecurityPlaybookResponse:
    """
    Add or update a security playbook in the dataset from the Admin Panel.
    
    Allows administrators to keep playbooks current with recently published security
    recommendations. This endpoint adds a new playbook or updates an existing one
    with a matching name.
    
    Args:
        config: AddUpdateSecurityPlaybookRequest with playbook name and content
    
    Returns:
        Toast notification with status and message for the admin
    
    Not implemented in Sprint 1 — returns success stub.
    """
    return AddUpdateSecurityPlaybookResponse(
        status="success",
        message=f"Playbook '{config.name}' configured successfully",
    )

