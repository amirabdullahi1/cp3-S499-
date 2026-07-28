"""
Admin Panel routes — system configuration and content management.

Combines the working chaos-engine / detector controls with the
frontend-security-ux additions: PDF playbook upload (+ text extraction for the
chat query), JSONL log loading, and an in-memory system config that holds the
optional LLM endpoint.
"""

import os
import random
import shutil
import subprocess
import sys
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

import duckdb
from fastapi import APIRouter, BackgroundTasks, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from backend.log_store.loader import ndjson_columns_literal, replace_events
from pydantic import BaseModel
import random 

from backend.api.models.requests import (
    ChaosConfigurationRequest,
    UpdateDetectorConfidenceThresholdRequest,
)
from backend.api.models.responses import (
    AddUpdateSecurityPlaybookResponse,
    ChaosConfigurationResponse,
    ChaosEngineLiveTriggerResponse,
    UpdateDetectorConfidenceThresholdResponse,
)
from backend.orchestrator.engine import (
    _all_incidents,
    invalidate_detection_cache,
    set_confidence_threshold,
)

router = APIRouter()



BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
CHAOS_ENGINE_SCRIPT = BASE_DIR / "backend" / "chaos_engine" / "chaos_engine.py"
LOGS_JSONL = BASE_DIR / "backend" / "chaos_engine" / "logs.jsonl"
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"
PLAYBOOKS_DIR = BASE_DIR / "backend" / "playbooks"
PLAYBOOKS_EXTRACTED_DIR = BASE_DIR / "backend" / "playbooks_extracted"
PLAYBOOKS_DIR.mkdir(parents=True, exist_ok=True)
PLAYBOOKS_EXTRACTED_DIR.mkdir(parents=True, exist_ok=True)

# In-memory system config (Sprint 2). The LLM endpoint is read by the chat route
# to optionally generate a narrative summary. It seeds from ACIRO_LLM_ENDPOINT so
# launching with e.g. ACIRO_LLM_ENDPOINT=http://localhost:11434 turns Ollama on
# and survives a reload; the Admin panel can override it at runtime. Note this is
# process memory only -- a full restart resets to whatever the env var provides.
_DEFAULT_LLM_ENDPOINT = "https://api.example.com/v1"
_system_config: dict[str, object] = {
    "llmEndpoint": os.environ.get("ACIRO_LLM_ENDPOINT") or _DEFAULT_LLM_ENDPOINT,
    "refreshInterval": 30,
    "enableNotifications": True,
}


def get_llm_endpoint() -> str:
    return str(_system_config.get("llmEndpoint", ""))


def _sync_llm_endpoint() -> None:
    """Mirror the configured endpoint into the env var the orchestrator agent
    reads (``ACIRO_LLM_ENDPOINT``), so the Admin panel controls the agent's LLM
    without the orchestrator importing the API layer."""
    os.environ["ACIRO_LLM_ENDPOINT"] = get_llm_endpoint()


_sync_llm_endpoint()


class SystemConfig(BaseModel):
    llmEndpoint: str
    refreshInterval: int
    enableNotifications: bool


class LogUploadResponse(BaseModel):
    message: str
    status: Literal["success", "error"]


@router.post("/chaos-engine", response_model=ChaosConfigurationResponse)
async def configure_chaos_engine(
    config: ChaosConfigurationRequest,
    background_tasks: BackgroundTasks,
) -> ChaosConfigurationResponse:
    """Regenerate the synthetic corpus, re-ingest it, and start detection immediately.

    Detection is kicked off as a background task so the clock starts running
    the moment ingestion finishes — not when the Threat Dashboard is first opened.
    This is critical for meeting the spec §6 latency gate (first reasoning trace
    within 5 minutes of chaos trigger).
    """
    try:
        # Validate and parse inputs
        seed_val = int(config.seed) if config.seed and config.seed.lstrip('-').isdigit() else 42
        count_val = int(config.event_set_size) if config.event_set_size and config.event_set_size.isdigit() else 10000
        
        # 1. Run chaos engine -> produce logs.jsonl
        subprocess.run([
            sys.executable,
            str(CHAOS_ENGINE_SCRIPT),
            "--seed", str(seed_val),
            "--count", str(count_val)
        ], check=True, capture_output=True, text=True)

        # 2. Reads logs.jsonl and replaces the raw_logs table with this run's
        # corpus. A full replace (not insert_events' append) because every
        # chaos-engine run renumbers event_ids from ATK-00001/EVT-00001, so a
        # second reseed would otherwise collide on the event_id PRIMARY KEY
        # and be silently rejected, leaving the first-ever corpus in place.
        with open(LOGS_JSONL.as_posix(), "r") as f:
            events = [json.loads(line) for line in f if line.strip()]

        replace_events(events)   # replaces DuckDB raw_logs wholesale

        # Invalidate the stale cache, then immediately schedule detection as a
        # background task. FastAPI runs background tasks after the response is
        # sent, in a thread pool. This means the admin panel response returns
        # instantly while detection (including parallel RAG + future LLM calls)
        # runs in the background — maximising the time budget for spec §6.
        invalidate_detection_cache()
        background_tasks.add_task(_all_incidents)

        return ChaosConfigurationResponse(
            status="success",
            message=f"Chaos engine configured (seed={seed_val}, count={count_val}) "
                    "and data re-ingested. Detection running in background.",
        )
    except subprocess.CalledProcessError as e:
        raise HTTPException(
            status_code=422,
            detail=f"Failed to run chaos engine: {e.stderr}",
        )
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"An error occurred: {e}")


# Sprint 3 spec (3.2 Chaos Engine v2 — Scaled Generator): 10,000 logs per live run.
LIVE_TRIGGER_EVENT_COUNT = 10_000
GROUND_TRUTH_JSON = BASE_DIR / "backend" / "chaos_engine" / "ground_truth.json"


@router.post("/chaos-engine/live-trigger", response_model=ChaosEngineLiveTriggerResponse)
async def trigger_chaos_engine_v2() -> ChaosEngineLiveTriggerResponse:
    """Chaos Engine v2 — Live Trigger (Sprint 3 Incident Shootout).

    Takes no input: the seed is drawn server-side, at request time, from a
    non-deterministic source so this endpoint can never replay a pre-staged
    run. Generates 10,000 events, then replaces (not appends to) the
    ``raw_logs`` table so the corpus served to the rest of the system is
    exactly this run's output.
    """
    seed = random.SystemRandom().randint(0, 2**31 - 1)
    try:
        subprocess.run(
            [
                sys.executable,
                str(CHAOS_ENGINE_SCRIPT),
                "--seed", str(seed),
                "--count", str(LIVE_TRIGGER_EVENT_COUNT),
                "--output", str(LOGS_JSONL),
                "--ground-truth", str(GROUND_TRUTH_JSON),
            ],
            check=True, capture_output=True, text=True,
        )

        with open(LOGS_JSONL, "r") as f:
            event_count = sum(1 for line in f if line.strip())

        # Full replace (mirrors /logs/load) rather than insert_events()'s
        # append: event_ids are sequential per run (ATK-00001, EVT-00001, ...)
        # so re-ingesting a second live run would collide on the raw_logs
        # primary key instead of showing the fresh corpus.
        DB_FILE.parent.mkdir(parents=True, exist_ok=True)
        conn = duckdb.connect(str(DB_FILE))
        try:
            conn.execute(
                "CREATE OR REPLACE TABLE raw_logs AS "
                f"SELECT * FROM read_ndjson_auto('{LOGS_JSONL}', columns={ndjson_columns_literal()});"
            )
        finally:
            conn.close()

        invalidate_detection_cache()

        return ChaosEngineLiveTriggerResponse(
            status="success",
            message=(
                f"Chaos Engine v2 generated {event_count:,} events live "
                f"(seed={seed}) and replaced the log store."
            ),
            seed=seed,
            event_count=event_count,
            generated_at=datetime.now(timezone.utc).isoformat(),
        )
    except subprocess.CalledProcessError as e:
        raise HTTPException(
            status_code=422,
            detail=f"Failed to run chaos engine v2 (seed={seed}): {e.stderr}",
        )
    except Exception as e:  # noqa: BLE001
        raise HTTPException(
            status_code=422, detail=f"Live trigger failed (seed={seed}): {e}"
        )


@router.post("/detectors", response_model=UpdateDetectorConfidenceThresholdResponse)
async def configure_detectors(
    config: UpdateDetectorConfidenceThresholdRequest,
) -> UpdateDetectorConfidenceThresholdResponse:
    """Update the global detector confidence threshold."""
    set_confidence_threshold(config.confidence_threshold)
    return UpdateDetectorConfidenceThresholdResponse(
        status="success",
        message=f"Detector confidence threshold set to {config.confidence_threshold}",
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


@router.post("/playbooks", response_model=AddUpdateSecurityPlaybookResponse)
async def upload_playbook(
    file: UploadFile = File(...),
    name: Optional[str] = Form(None),
) -> AddUpdateSecurityPlaybookResponse:
    """Upload a PDF playbook, store it, and extract its text for chat citations."""
    try:
        stem = (name or "").strip() or Path(file.filename or "playbook").stem
        safe_name = Path(f"{stem}.pdf").name
        destination = PLAYBOOKS_DIR / safe_name
        with open(destination, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)

        extracted = ""
        try:
            from backend.rag.pdf_extract import extract_pdf_marked_text

            # Page-marked text ([[PAGE:n]] between pages) so chunk_playbook can
            # record the page number every citation needs.
            extracted = extract_pdf_marked_text(destination)
        except Exception as e:  # noqa: BLE001 - extraction is best-effort
            print(f"[playbooks] text extraction skipped: {e}")

        if extracted.strip():
            (PLAYBOOKS_EXTRACTED_DIR / f"{stem}.txt").write_text(
                extracted, encoding="utf-8"
            )

        # Index into the vector store so retrieval/citations work immediately.
        # Best-effort: uploading still succeeds if the embedding model is not
        # available in this environment, but the response says so.
        indexed = 0
        index_note = ""
        if extracted.strip():
            try:
                from backend.api.deps import get_policy_store

                indexed = get_policy_store().ingest_playbook(stem, extracted)
            except Exception as e:  # noqa: BLE001
                index_note = f" Vector indexing skipped: {e}"
                print(f"[playbooks] vector indexing skipped: {e}")

        return AddUpdateSecurityPlaybookResponse(
            status="success",
            message=(
                f"Playbook '{stem}' saved as {safe_name}."
                + (f" Indexed {indexed} chunk(s) into the vector store."
                   if indexed else index_note)
            ),
        )
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"Failed to save playbook: {e}")


@router.get("/playbooks/{filename}")
async def get_playbook_pdf(filename: str) -> FileResponse:
    """Serve a stored playbook PDF by filename (path traversal safe)."""
    safe = Path(filename).name
    path = PLAYBOOKS_DIR / safe
    if not path.exists() or path.suffix.lower() != ".pdf":
        raise HTTPException(status_code=404, detail="Playbook not found")
    return FileResponse(str(path), media_type="application/pdf")


@router.post("/logs/load", response_model=LogUploadResponse)
async def load_logs(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
) -> LogUploadResponse:
    """Upload a JSONL log corpus and re-ingest it into the log store."""
    if not (file.filename or "").endswith(".jsonl"):
        return LogUploadResponse(
            message="Invalid file type. Please upload a .jsonl file.", status="error"
        )
    try:
        content = await file.read()
        LOGS_JSONL.parent.mkdir(parents=True, exist_ok=True)
        with open(LOGS_JSONL, "wb") as f:
            f.write(content)
        conn = duckdb.connect(str(DB_FILE))
        try:
            conn.execute(
                "CREATE OR REPLACE TABLE raw_logs AS "
                f"SELECT * FROM read_ndjson_auto('{LOGS_JSONL}', columns={ndjson_columns_literal()});"
            )
        finally:
            conn.close()
        # Same eager-start pattern as /chaos-engine.
        invalidate_detection_cache()
        background_tasks.add_task(_all_incidents)
        return LogUploadResponse(
            message=f"Loaded {file.filename} ({len(content)} bytes). Detection running in background.",
            status="success",
        )
    except Exception as e:  # noqa: BLE001
        return LogUploadResponse(message=f"Failed to load logs: {e}", status="error")


@router.get("/system-config", response_model=SystemConfig)
async def get_system_config() -> SystemConfig:
    return SystemConfig(**_system_config)  # type: ignore[arg-type]


@router.put("/system-config", response_model=SystemConfig)
async def update_system_config(config: SystemConfig) -> SystemConfig:
    _system_config.update(config.model_dump())
    _sync_llm_endpoint()
    return SystemConfig(**_system_config)  # type: ignore[arg-type]
