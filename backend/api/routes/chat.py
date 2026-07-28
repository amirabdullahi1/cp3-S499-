"""
Chat Panel route -- natural-language query over the log corpus (SRS 2.4 / 4.3).

Delegates to the tool-using agent (``backend.orchestrator.agent``): the query is
planned into tool calls (query_logs, find_pattern, correlate_sequence,
retrieve_playbook), executed over the DuckDB log store and playbook citations,
and synthesised into a plain-language answer with the matched log lines. The
agent is deterministic by default (works with no LLM configured) and routes the
narrative through the configured LLM endpoint when one is set.
"""

from fastapi import APIRouter

from backend.api.models.requests import QueryRequest
from backend.api.models.responses import MatchedLogEvent, QueryResponse
from backend.log_store.audit import record_agent_run
from backend.orchestrator.agent import run_agent

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
PLAYBOOKS_EXTRACTED_DIR = BASE_DIR / "backend" / "playbooks_extracted"

router = APIRouter()


@router.post("/query", response_model=QueryResponse)
async def query(req: QueryRequest) -> QueryResponse:
    """Answer a natural-language query over the log corpus.

    Returns a plain-language summary, the matched log lines (event_id, timestamp,
    source_ip, user_id), and the relevant playbook section when an attack pattern
    is implicated.
    """
    history = None
    if req.history:
        history = [{"role": m.role, "content": m.content} for m in req.history]
    result = run_agent(req.text, history=history)
    record_agent_run(
        query_text=req.text,
        summary=result.summary,
        playbook_section=result.playbook_section,
        tool_trace=result.tool_trace,
    )
    return QueryResponse(
        summary=result.summary,
        matched_events=[MatchedLogEvent(**e) for e in result.matched_events],
        playbook_section=result.playbook_section,
        playbook_page=result.playbook_page,
        playbook_pdf_name=result.playbook_pdf_name,
        tool_trace=result.tool_trace,
        total_elapsed_ms=result.total_elapsed_ms,
    )
