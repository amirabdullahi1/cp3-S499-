from fastapi import APIRouter, Depends, HTTPException

from backend.api.deps import get_policy_store
from backend.api.models import PlaybookRequest, PlaybookResponse
from backend.rag.store import PolicyStore

router = APIRouter()


@router.post("/playbooks", response_model=PlaybookResponse)
async def add_or_update_playbook(
    req: PlaybookRequest,
    store: PolicyStore = Depends(get_policy_store),
) -> PlaybookResponse:
    """
    Add or update a security playbook: chunk the content, embed it, and upsert
    it into the RAG policy store so it can be cited by incident traces.
    """
    try:
        n_chunks = store.ingest_playbook(req.name, req.content)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return PlaybookResponse(
        status="ok",
        message=f"Indexed {n_chunks} chunk(s) for playbook '{req.name}'.",
    )
