from fastapi import APIRouter, Depends

from backend.api.deps import get_policy_store
from backend.api.models import QueryRequest, QueryResponse
from backend.rag.store import PolicyStore

router = APIRouter()


@router.post("/query", response_model=QueryResponse)
async def query(
    req: QueryRequest,
    store: PolicyStore = Depends(get_policy_store),
) -> QueryResponse:
    """
    Natural-language query over the log corpus. Retrieves matching log-session
    chunks from the RAG policy store, flattens them into per-event rows, and
    attaches the most relevant playbook section.
    """
    return QueryResponse(**store.query_logs(req.text))
