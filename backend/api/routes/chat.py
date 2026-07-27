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

router = APIRouter()


@router.post("/query", response_model=QueryResponse)
async def query(req: QueryRequest) -> QueryResponse:
    """Answer a natural-language query over the log corpus.

    Returns a plain-language summary, the matched log lines (event_id, timestamp,
    source_ip, user_id), and the relevant playbook section when an attack pattern
    is implicated.
    """
    # run_agent (not answer_query) so the full tool_trace -- the agent's ordered
    # tool calls, i.e. its line of reasoning -- is available to persist. The API
    # response contract is unchanged; the trace is recorded, not returned.
    result = run_agent(req.text)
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
    )
