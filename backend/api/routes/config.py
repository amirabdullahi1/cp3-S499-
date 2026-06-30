<<<<<<< Updated upstream
from fastapi import APIRouter
from backend.api.models.requests import ChaosEngineConfig, DetectorConfig, PlaybookConfig
from backend.api.models.responses import ConfigResponse

router = APIRouter()


@router.post("/chaos-engine")
async def configure_chaos_engine(config: ChaosEngineConfig) -> ConfigResponse:
=======
from fastapi import APIRouter, HTTPException, File, UploadFile, Form
from ..models.requests import ChaosConfigurationRequest, UpdateDetectorConfidenceThresholdRequest, AddUpdateSecurityPlaybookRequest
from ..models.responses import (
    ChaosConfigurationResponse,
    UpdateDetectorConfidenceThresholdResponse,
    AddUpdateSecurityPlaybookResponse,
    IncidentListResponse,
    TracingCitingResponse,
    QueryResponse,
    BiasProxyListResponse
)
from ...orchestrator.engine import set_confidence_threshold
from pydantic import BaseModel
from typing import Literal, Optional
import subprocess
import sys
from pathlib import Path
import duckdb
import json
import os
import shutil
import PyPDF2

router = APIRouter()

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
CHAOS_ENGINE_SCRIPT = BASE_DIR / "backend" / "chaos_engine" / "chaos_engine.py"
LOGS_JSONL = BASE_DIR / "backend" / "chaos_engine" / "logs.jsonl"
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"
PLAYBOOKS_DIR = BASE_DIR / "backend" / "playbooks"
PLAYBOOKS_EXTRACTED_DIR = BASE_DIR / "backend" / "playbooks_extracted"

# Ensure directories exist
PLAYBOOKS_DIR.mkdir(parents=True, exist_ok=True)
PLAYBOOKS_EXTRACTED_DIR.mkdir(parents=True, exist_ok=True)

# In-memory storage for system config (suitable for Sprint 1)
_system_config = {
    "llmEndpoint": "http://localhost:8000/api/mock-llm",
    "refreshInterval": 30,
    "enableNotifications": True,
}

# Pydantic models for system config
class SystemConfigRequest(BaseModel):
    llmEndpoint: str
    refreshInterval: int
    enableNotifications: bool

class SystemConfigResponse(BaseModel):
    llmEndpoint: str
    refreshInterval: int
    enableNotifications: bool

class LogUploadResponse(BaseModel):
    message: str
    status: Literal['success', 'error']

@router.post("/chaos-engine", response_model=ChaosConfigurationResponse)
async def configure_chaos_engine(config: ChaosConfigurationRequest) -> ChaosConfigurationResponse:
>>>>>>> Stashed changes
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
<<<<<<< Updated upstream
    return ConfigResponse(
        status="success",
        message="Chaos Engine configuration submitted",
    )
=======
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
>>>>>>> Stashed changes


@router.post("/detectors")
async def configure_detectors(config: DetectorConfig) -> ConfigResponse:
    """
    Update detector confidence threshold from the Admin Panel.

    Allows administrators to adjust the sensitivity of threat detectors by modifying
    the confidence threshold required for reporting an event as an attack. Changes
    the prominence of certain types of errors (e.g., false positives vs false negatives).

    Args:
<<<<<<< Updated upstream
        config: DetectorConfig with confidence_threshold (0.0-1.0 range)
    
=======
        config: UpdateDetectorConfidenceThresholdRequest with confidence_threshold (0.0-1.0 range)

>>>>>>> Stashed changes
    Returns:
        Toast notification with status and message for the admin
    
    Not implemented in Sprint 1 — returns success stub.
    """
    return ConfigResponse(
        status="success",
        message="Detector configuration updated",
    )


@router.post("/playbooks")
<<<<<<< Updated upstream
async def configure_playbooks(config: PlaybookConfig) -> ConfigResponse:
=======
async def configure_playbooks(
    file: UploadFile = File(...),
    name: Optional[str] = Form(None)
) -> AddUpdateSecurityPlaybookResponse:
>>>>>>> Stashed changes
    """
    Add or update a security playbook in the dataset from the Admin Panel.

    Allows administrators to keep playbooks current with recently published security
    recommendations. This endpoint adds a new playbook or updates an existing one
    with a matching name.

    Args:
<<<<<<< Updated upstream
        config: PlaybookConfig with playbook name and content
    
=======
        file: The uploaded playbook file (expected PDF format)
        name: Optional name for the playbook. If not provided, the filename (without extension) is used.

>>>>>>> Stashed changes
    Returns:
        Toast notification with status and message for the admin
    """
<<<<<<< Updated upstream
    return ConfigResponse(
        status="success",
        message=f"Playbook '{config.name}' configured successfully",
    )

=======
    try:
        # Ensure the playbooks directory exists
        PLAYBOOKS_DIR.mkdir(parents=True, exist_ok=True)

        # Determine the playbook name
        if name is None or name.strip() == "":
            # Use the filename without extension as the name
            original_filename = file.filename
            if original_filename:
                name = Path(original_filename).stem
            else:
                name = "uploaded_playbook"
        else:
            name = name.strip()

        # Sanitize the filename to prevent directory traversal
        safe_filename = f"{name}.pdf"
        # Further sanitize by removing any path components
        safe_filename = Path(safe_filename).name
        destination = PLAYBOOKS_DIR / safe_filename

        # Save the uploaded file
        with open(destination, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        # Extract text from the PDF and save it for RAG pipeline
        extracted_text = ""
        try:
            with open(destination, "rb") as pdf_file:
                pdf_reader = PyPDF2.PdfReader(pdf_file)
                for page_num in range(len(pdf_reader.pages)):
                    page = pdf_reader.pages[page_num]
                    extracted_text += page.extract_text() + "\n"
        except Exception as e:
            # Log the error but don't fail the upload
            print(f"Warning: Failed to extract text from PDF: {e}")

        # Save extracted text to a file
        if extracted_text:
            text_filename = f"{name}.txt"
            text_destination = PLAYBOOKS_EXTRACTED_DIR / text_filename
            with open(text_destination, "w", encoding="utf-8") as text_file:
                text_file.write(extracted_text)

        return AddUpdateSecurityPlaybookResponse(
            status="success",
            message=f"Playbook '{name}' saved successfully as {safe_filename}",
        )
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Failed to save playbook: {str(e)}")


@router.post("/logs/load", response_model=LogUploadResponse)
async def load_logs(file: UploadFile = File(...)) -> LogUploadResponse:
    """
    Upload and load log corpus from JSONL file.

    Accepts a JSONL file upload, validates it, and loads it into the log store.
    This replaces the current log corpus with the uploaded data.
    """
    try:
        # Validate file type
        if not file.filename.endswith('.jsonl'):
            return LogUploadResponse(
                message="Invalid file type. Please upload a JSONL file.",
                status="error"
            )

        # Read file content
        content = await file.read()

        # Save to logs.jsonl location
        # Ensure directory exists
        LOGS_JSONL.parent.mkdir(parents=True, exist_ok=True)

        # Write the uploaded file
        with open(LOGS_JSONL, "wb") as f:
            f.write(content)

        # Re-ingest into DuckDB
        conn = duckdb.connect(str(DB_FILE))
        try:
            conn.execute(f"CREATE OR REPLACE TABLE raw_logs AS SELECT * FROM read_ndjson_auto('{LOGS_JSONL}');")
        finally:
            conn.close()

        # Also regenerate the in-memory corpus to reflect new data
        # For Sprint 1, we'll just note that a reload is needed
        # In a full implementation, we'd regenerate the corpus from the new data

        return LogUploadResponse(
            message=f"Successfully loaded {file.filename} ({len(content)} bytes)",
            status="success"
        )
    except Exception as e:
        return LogUploadResponse(
            message=f"Failed to load logs: {str(e)}",
            status="error"
        )


@router.get("/system-config", response_model=SystemConfigResponse)
async def get_system_config() -> SystemConfigResponse:
    """
    Get current system configuration.

    Returns the current system configuration including LLM endpoint,
    refresh interval, and notification settings.
    """
    return SystemConfigResponse(**_system_config)


@router.put("/system-config", response_model=SystemConfigResponse)
async def update_system_config(config: SystemConfigRequest) -> SystemConfigResponse:
    """
    Update system configuration.

    Updates the system configuration with new values for LLM endpoint,
    refresh interval, and notification settings.
    """
    global _system_config
    _system_config.update({
        "llmEndpoint": config.llmEndpoint,
        "refreshInterval": config.refreshInterval,
        "enableNotifications": config.enableNotifications,
    })
    return SystemConfigResponse(**_system_config)


@router.post("/mock-llm")
async def mock_llm():
    """
    Mock LLM endpoint that returns a canned response for testing.
    """
    return {"text": "This is a mock LLM response. In a real deployment, this would be replaced with an actual LLM service."}
>>>>>>> Stashed changes
