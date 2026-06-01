from fastapi import FastAPI
from backend.api.routes.chat import router as chat_router
from backend.api.routes.data import router as data_router
from backend.api.routes.config import router as config_router

app = FastAPI(
    title="ACIRO API",
    version="0.1.0",
    description="Autonomous Cybersecurity Incident Response Orchestrator",
)

app.include_router(chat_router, prefix="/api/chat")
app.include_router(data_router, prefix="/api/data")
app.include_router(config_router, prefix="/api/config")


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}