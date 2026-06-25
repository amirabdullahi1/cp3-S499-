from fastapi import FastAPI
from backend.api.routes.chat import router as chat_router
from backend.api.routes.data import router as data_router
from backend.api.routes.config import router as config_router

app = FastAPI(
    title="ACIRO API",
    version="0.1.0",
    description="Autonomous Cybersecurity Incident Response Orchestrator",
)

# Routers are organized by frontend panel (chat / data / config) but mounted on
# a flat /api base so the public paths match the OpenAPI spec
# (e.g. /api/incidents, /api/query, /api/detectors) — the source of truth for
# route names.
app.include_router(chat_router, prefix="/api")
app.include_router(data_router, prefix="/api")
app.include_router(config_router, prefix="/api")


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}
