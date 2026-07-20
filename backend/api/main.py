import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.models import HealthStateResponse
from backend.api.routes.chat import router as chat_router
from backend.api.routes.config import router as config_router
from backend.api.routes.data import router as data_router
from backend.chaos_engine.chaos_engine import generate_corpus
from backend.log_store.loader import insert_events

logger = logging.getLogger("aciro.api")

# Comma-separated list of allowed browser origins for CORS. Defaults to the
# Next.js dev server; override with CORS_ORIGINS in deployment.
_CORS_ORIGINS = [
    o.strip()
    for o in os.environ.get(
        "CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
    ).split(",")
    if o.strip()
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize the log store (DuckDB) so the incident and query endpoints have
    # data. POST /query keyword-searches DuckDB directly (no embedding model),
    # so the server binds in seconds.
    corpus, _attack_metadata, _trap_ids = generate_corpus(total_target=10000, seed=42)
    insert_events(corpus)
    yield


app = FastAPI(
    title="ACIRO API",
    version="0.1.0",
    description="Autonomous Cybersecurity Incident Response Orchestrator",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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
