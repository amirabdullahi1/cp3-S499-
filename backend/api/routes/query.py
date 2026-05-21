from fastapi import APIRouter
from backend.api.models import QueryRequest

router = APIRouter()


@router.post("/query")
async def query(req: QueryRequest) -> dict:
    """
    Accept a natural language query over the log corpus.
    Returns a structured incident response with reasoning trace.
    Not implemented in Sprint 1 — returns stub.
    """
    return {"status": "not_implemented"}
