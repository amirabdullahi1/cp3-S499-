from contextlib import asynccontextmanager
from fastapi import FastAPI
from backend.api.routes.chat import router as chat_router
from backend.api.routes.data import router as data_router
from backend.api.routes.config import router as config_router
from backend.log_store.init_db import initialize_log_store
from backend.api.models import HealthStateResponse


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize the log store on startup
    # This ensures the DB is ready before the API starts accepting requests
    initialize_log_store(force_regen=False)
    yield


app = FastAPI(
    title="ACIRO API",
    version="0.1.0",
    description="Autonomous Cybersecurity Incident Response Orchestrator",
    lifespan=lifespan,
)

# Routers are organized by frontend panel (chat / data / config) but mounted on
# a flat /api base so the public paths match the OpenAPI spec
# (e.g. /api/incidents, /api/query, /api/detectors) — the source of truth for
# route names.
app.include_router(chat_router, prefix="/api")
app.include_router(data_router, prefix="/api")
app.include_router(config_router, prefix="/api")


@app.get("/health", response_model=HealthStateResponse)
async def health() -> dict:
    return {"status": "ok"}
