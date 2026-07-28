"""ACIRO tool-using agent + query layer (SRS 2.4).

A deterministic-by-default LLM orchestrator: it plans an analyst's natural-
language query into calls against four tools (query_logs, find_pattern,
correlate_sequence, retrieve_playbook), executes them over the log corpus and
playbook store, and synthesises a plain-language answer citing the matched log
lines. A real LLM can be plugged in for planning/narrative, but the agent runs
end to end with none configured (so it works in CI).

Public surface:
- ``answer_query(text)``      -> {summary, matched_events, playbook_section}
- ``run_agent(text)``         -> full AgentResult (plan + tool trace + patterns)
- ``plan_query(text)``        -> the tool-call plan (Appendix B.1 contract)
- ``TOOL_DEFINITIONS``        -> Anthropic/OpenAI tool schemas for the toolset
"""

from .planner import plan_query
from .runner import AgentResult, answer_query, run_agent
from .tools import (
    TOOL_DEFINITIONS,
    DuckDBLogSource,
    InMemoryLogSource,
    correlate_sequence,
    find_pattern,
    query_logs,
    retrieve_playbook,
)

__all__ = [
    "answer_query",
    "run_agent",
    "plan_query",
    "AgentResult",
    "TOOL_DEFINITIONS",
    "InMemoryLogSource",
    "DuckDBLogSource",
    "query_logs",
    "find_pattern",
    "correlate_sequence",
    "retrieve_playbook",
]
