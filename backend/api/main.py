from fastapi import FastAPI
from backend.api.routes.query import router as query_router
from backend.api.routes.incidents import router as incidents_router
from backend.api.routes.detectors import router as detectors_router
from backend.api.routes.bias import router as bias_router

app = FastAPI(
    title="ACIRO API",
    version="0.1.0",
    description="Autonomous Cybersecurity Incident Response Orchestrator",
)

app.include_router(query_router, prefix="/api")
app.include_router(incidents_router, prefix="/api")
app.include_router(detectors_router, prefix="/api")
app.include_router(bias_router, prefix="/api")


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}