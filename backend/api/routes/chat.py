from fastapi import APIRouter
from backend.api.models.requests import QueryRequest
from backend.api.models.responses import QueryResponse, MatchedLogEvent

router = APIRouter()


@router.post("/query")
async def query(req: QueryRequest) -> QueryResponse:
    """
    Accept a natural language query over the log corpus from the Chat Panel.
    
    Workflow:
    1. Receives plain English query from the SOC analyst
    2. Passes query to LLM Orchestrator for processing
    3. Receives filtered results from Tech Bias Filter (ensuring at least 1 IoC is present)
    4. Returns matched log lines with a plain-language summary
    
    Args:
        req: Query request containing the natural language text
    
    Returns:
        QueryResponse with:
        - summary: Plain-language response to the user's query
        - matched_events: List of matching log lines (event_id, timestamp, source_ip, user_ip)
        - playbook_section: Optional reference to relevant security playbook
    
    Not implemented in Sprint 1 — returns stub with empty matched events.
    """
    return QueryResponse(
        summary="Not implemented in Sprint 1",
        matched_events=[],
    )
