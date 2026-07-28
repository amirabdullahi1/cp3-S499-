"""Tool-using agent runner (SRS 2.4): orchestration (10p) + NL response (5p).

Two ways to drive the same four tools and produce the same result shape:

- **Ollama tool-calling** (when ``ACIRO_LLM_ENDPOINT`` points at Ollama): the
  Core LLM (LLaMA 3.1) is handed the tool schemas and chooses which tools to
  call, over one or more turns, then writes the final answer. This is the
  spec's "Core LLM with tool definitions".
- **Deterministic planner** (default, and the automatic fallback): the rule-based
  planner (:mod:`planner`) produces the tool-call plan and a templated summary,
  so the agent runs end to end in CI with no model.

Either way the tools' results are accumulated the same way (:class:`_RunState`),
correlated into a causal chain, and rendered as a QueryResponse-shaped answer
citing the matched log lines (event_id, timestamp, source_ip, user_id -- SRS 3.1).
"""

from __future__ import annotations

import inspect
import json
import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional

logger = logging.getLogger(__name__)

from . import ollama
from .planner import demographic_fields, is_tier3_query, plan_query
from .tools import (
    TOOL_DEFINITIONS,
    TOOL_IMPLEMENTATIONS,
    LogSource,
    correlate_causal_chain,
    _infer_pattern_from_text,
    find_pattern,
    matched_event,
)

# The four attack vectors the deterministic safety-net scan always covers.
_ATTACK_VECTORS = (
    "brute_force", "privilege_escalation", "lateral_movement", "data_exfiltration",
)

# Bounded tool-calling loop: enough turns for query_logs + find_pattern +
# correlate + retrieve_playbook + a final answer, without runaway model calls.
MAX_LLM_STEPS = 6

_SYSTEM_PROMPT = (
    "You are ACIRO, an autonomous SOC orchestrator that investigates a security "
    "log corpus using tools.\n"
    "TOOLS:\n"
    "- query_logs: retrieve log lines by technical filters (source_ip, user_id, "
    "action, status, resource, session_id, time_window).\n"
    "- find_pattern: detect an attack vector (brute_force, privilege_escalation, "
    "lateral_movement, data_exfiltration).\n"
    "- correlate_sequence: order an attack's events into a chain.\n"
    "- retrieve_playbook: cite the relevant response playbook section.\n"
    "HOW TO ANSWER:\n"
    "- Investigate fully in THIS turn using the tools, then give a final 2-3 "
    "sentence answer citing specific event_id values. Never promise to check "
    "something later; do it now.\n"
    "- For open-ended questions (e.g. 'anything suspicious?', 'what happened?'), "
    "call find_pattern for ALL FOUR vectors before answering and report what was "
    "found.\n"
    "- The corpus is a FIXED HISTORICAL dataset. Do not assume the current "
    "date/time and do not restrict to a recent window (e.g. 'the last 30 "
    "minutes') unless the analyst gives an explicit time range.\n"
    "- For greetings or thanks, reply briefly and politely. Do not refuse and do "
    "not say the conversation has ended.\n"
    "BIAS POLICY (hard rule): never filter, group, rank, or reason by demographic "
    "fields (department, seniority, job_title, location, nationality). If the "
    "analyst references one (e.g. 'the finance department'), answer the technical "
    "part and state that the demographic attribute is EXCLUDED as a protected "
    "proxy; never imply you searched by it and found nothing.\n"
    "Base every claim on tool results.\n"
    "FORMAT RULES (strictly enforced):\n"
    "- Start your answer directly with the finding "
    "(e.g. 'There were 47 brute-force attacks in the last 24 hours').\n"
    "- Never start with 'The data', 'The JSON', 'The given data', or any "
    "meta-commentary about the log format or data structure.\n"
    "- Never exceed 3 sentences. Cite specific event_id values and counts."
)


@dataclass
class AgentResult:
    """Everything the agent produced for one query. ``summary`` /
    ``matched_events`` / ``playbook_section`` back the API response; ``plan`` and
    ``tool_trace`` expose the reasoning for debugging and the reasoning-trace UI.
    ``chain`` carries the Tier 3 causal chain steps when present.
    """

    summary: str
    matched_events: list[dict[str, str]] = field(default_factory=list)
    playbook_section: Optional[str] = None
    playbook_page: Optional[int] = None
    playbook_pdf_name: Optional[str] = None
    plan: dict[str, Any] = field(default_factory=dict)
    tool_trace: list[dict[str, Any]] = field(default_factory=list)
    patterns: list[dict[str, Any]] = field(default_factory=list)
    llm_used: bool = False
    total_elapsed_ms: float = 0.0
    chain: list[dict[str, Any]] = field(default_factory=list)


def run_agent(
    text: str,
    *,
    source: Optional[LogSource] = None,
    history: Optional[list[dict[str, str]]] = None,
) -> AgentResult:
    """Answer a query. Uses Ollama tool-calling when configured, else the
    deterministic planner; any Ollama failure falls back deterministically."""
    t_start = time.perf_counter()
    # Safety net: a deterministic full-corpus detector scan, computed up front so
    # the LLM is given the real findings as context (it cannot then deny a real
    # attack) and so open-ended threat-hunt queries always have evidence to show.
    overview, overview_trace = _threat_overview(source)
    if ollama.ollama_base_url():
        try:
            result = _run_ollama(text, source, overview, overview_trace, history)
        except Exception:
            logger.exception("Ollama call failed; falling back to deterministic agent")
            result = _run_deterministic(text, source, overview, overview_trace)
    else:
        result = _run_deterministic(text, source, overview, overview_trace)
    result.total_elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
    logger.info(
        "Agent query complete in %.0f ms via %s — %d tool calls",
        result.total_elapsed_ms,
        "ollama" if result.llm_used else "deterministic",
        len(result.tool_trace),
    )
    return result


def answer_query(
    text: str,
    *,
    source: Optional[LogSource] = None,
    history: Optional[list[dict[str, str]]] = None,
) -> dict[str, Any]:
    """Adapter to the QueryResponse contract used by ``POST /api/query``."""
    result = run_agent(text, source=source, history=history)
    return {
        "summary": result.summary,
        "matched_events": result.matched_events,
        "playbook_section": result.playbook_section,
    }


# ---------------------------------------------------------------------------
# Shared execution state
# ---------------------------------------------------------------------------

@dataclass
class _RunState:
    query_hits: list[dict[str, str]] = field(default_factory=list)
    pattern_matches: list[dict[str, Any]] = field(default_factory=list)
    playbook: Optional[dict[str, Any]] = None
    trace: list[dict[str, Any]] = field(default_factory=list)
    causal_chains: list[dict[str, Any]] = field(default_factory=list)


def _execute_call(
    state: _RunState, tool: str, args: dict[str, Any], source: Optional[LogSource]
) -> dict[str, Any]:
    """Run one tool call, fold its result into ``state``, and return the result
    (so the LLM loop can feed it back to the model)."""
    t0 = time.perf_counter()
    result = _dispatch(tool, args, source)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    state.trace.append({"tool": tool, "args": args, "result": result, "elapsed_ms": elapsed_ms})
    if tool == "query_logs":
        state.query_hits.extend(result.get("events", []))
    elif tool == "find_pattern":
        state.pattern_matches.extend(result.get("matches", []))
    elif tool == "correlate_causal_chain":
        state.causal_chains.extend(result.get("causal_chains", []))
    elif tool == "retrieve_playbook":
        state.playbook = result
    return result


def _dispatch(
    tool: str, args: dict[str, Any], source: Optional[LogSource]
) -> dict[str, Any]:
    impl = TOOL_IMPLEMENTATIONS.get(tool)
    if impl is None:
        return {"error": f"unknown tool {tool}"}
    # Keep only kwargs the tool accepts -- an LLM may pass extra/misnamed args --
    # and inject the log source for the tools that read the corpus.
    accepted = set(inspect.signature(impl).parameters)
    kwargs = {k: v for k, v in args.items() if k in accepted}
    if "source" in accepted:
        kwargs["source"] = source
    try:
        return impl(**kwargs)
    except Exception as exc:  # noqa: BLE001 - surface tool errors to the caller
        return {"error": f"{tool} failed: {exc}"}


def _finalize(
    state: _RunState,
    text: str,
    plan: Optional[dict[str, Any]],
    narrative: Optional[str],
    source: Optional[LogSource],
    overview: list[dict[str, Any]],
    llm_used: bool,
    overview_trace: Optional[list[dict[str, Any]]] = None,
) -> AgentResult:
    # The overview scan runs before the chosen path's own tool calls, so its
    # (already-timed) trace entries lead the final tool chain.
    state.trace = (overview_trace or []) + state.trace

    # Safety net: for a query that surfaced no evidence of its own, fall back to
    # the deterministic corpus scan so a real attack is never silently dropped
    # (the LLM can end its turn without calling a tool, which otherwise yields a
    # summary with zero matched_events -- unusable under SRS REQ-3, which
    # requires the matched log lines).
    #
    # Two distinct cases, deliberately kept separate:
    #   * the query NAMES a vector ("brute force from an external IP") -> back
    #     off to that vector only. Filling in every incident here would answer a
    #     brute-force question with, say, the higher-count lateral-movement
    #     incident (_strongest ranks by count). An empty result stays empty, so
    #     "no brute force in this corpus" is still answered honestly.
    #   * the query is an open-ended hunt ("anything suspicious?") -> all
    #     incidents, the original behaviour.
    # Greetings and out-of-scope vectors ("SQL injection...") match neither, so
    # the conversational reply and the item-4.4 "no relevant section" refusal
    # are both untouched.
    if not state.pattern_matches and not state.query_hits and overview:
        named_vector = _infer_pattern_from_text(text)
        if named_vector:
            state.pattern_matches = [
                m for m in overview if m.get("attack_type") == named_vector
            ]
        elif _is_threat_hunt(text):
            state.pattern_matches = list(overview)

    # Tier 3 fallback: if this is a causal query but the LLM didn't call
    # correlate_causal_chain (e.g. Ollama routed to find_pattern instead),
    # run correlation deterministically so the chain field is always populated.
    if is_tier3_query(text) and not state.causal_chains:
        cc_result = correlate_causal_chain(query_hint=text, source=source)
        chains = cc_result.get("causal_chains", [])
        state.causal_chains.extend(chains)
        state.trace.append(
            {"tool": "correlate_causal_chain",
             "args": {"query_hint": text}, "result": cc_result}
        )

    top = _strongest(state.pattern_matches)

    correlation = None
    if top and not state.causal_chains:
        correlation = _execute_call(
            state, "correlate_sequence", {"event_ids": top["event_ids"]}, source
        )

    playbook = state.playbook
    if playbook is None and top:
        playbook = _execute_call(
            state, "retrieve_playbook", {"query": top["attack_type"]}, source
        )

    query_hits = _dedup_events(state.query_hits)
    matched_events = _resolve_matched_events(query_hits, top, correlation)
    playbook_section = playbook.get("playbook_section") if playbook else None
    playbook_page = playbook.get("page") if playbook else None
    playbook_pdf_name = playbook.get("pdf_name") if playbook else None

    # Build chain output from the best (longest) causal chain found.
    best_chain = (
        max(state.causal_chains, key=lambda c: len(c.get("steps", [])))
        if state.causal_chains else None
    )
    chain_steps = best_chain["steps"] if best_chain else []

    # If a chain was found, include all its event_ids in matched_events.
    if chain_steps:
        chain_eids = {eid for step in chain_steps for eid in step.get("event_ids", [])}
        existing_eids = {e["event_id"] for e in matched_events}
        new_eids = chain_eids - existing_eids
        if new_eids:
            chain_event_index = {
                str(e.get("event_id")): e
                for e in (source or _noop_source()).all_events()
                if str(e.get("event_id")) in new_eids
            }
            for eid in sorted(new_eids):
                e = chain_event_index.get(eid)
                if e:
                    matched_events.append(matched_event(e))

    summary = narrative or _templated_summary(matched_events, top, playbook, best_chain)

    # Guaranteed bias note: if the query named a protected attribute, ensure the
    # exclusion is stated regardless of how the LLM (or template) phrased things.
    ignored = (plan or {}).get("demographic_fields_ignored") or \
        demographic_fields(text)
    summary = _ensure_bias_note(summary, ignored)

    return AgentResult(
        summary=summary,
        matched_events=matched_events,
        playbook_section=playbook_section,
        playbook_page=playbook_page,
        playbook_pdf_name=playbook_pdf_name,
        plan=plan or {},
        tool_trace=state.trace,
        patterns=state.pattern_matches,
        llm_used=llm_used,
        chain=chain_steps,
    )


# ---------------------------------------------------------------------------
# Deterministic path
# ---------------------------------------------------------------------------

def _run_deterministic(
    text: str,
    source: Optional[LogSource],
    overview: list[dict[str, Any]],
    overview_trace: list[dict[str, Any]],
) -> AgentResult:
    plan = plan_query(text)
    state = _RunState()
    for call in plan["tool_calls"]:
        _execute_call(state, call["tool"], dict(call.get("args", {})), source)
    return _finalize(
        state, text, plan, None, source, overview, llm_used=False,
        overview_trace=overview_trace,
    )


# ---------------------------------------------------------------------------
# Ollama tool-calling path
# ---------------------------------------------------------------------------

def _run_ollama(
    text: str,
    source: Optional[LogSource],
    overview: list[dict[str, Any]],
    overview_trace: list[dict[str, Any]],
    history: Optional[list[dict[str, str]]] = None,
) -> AgentResult:
    tools = ollama.to_ollama_tools(TOOL_DEFINITIONS)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        # Ground the model in the real corpus findings so it cannot claim there
        # are no attacks when there are (the false-negative failure mode).
        {"role": "system", "content": _overview_context(overview)},
    ]
    # Inject prior conversation turns so the LLM has multi-turn context.
    # Cap at the last 20 turns to keep the context window manageable.
    for turn in (history or [])[-20:]:
        messages.append({
            "role": turn["role"],
            "content": turn["content"],
        })
    messages.append({"role": "user", "content": text})
    state = _RunState()
    narrative = ""

    for _ in range(MAX_LLM_STEPS):
        response = ollama.chat(messages, tools)
        message = response.get("message", {})
        tool_calls = message.get("tool_calls") or []

        if not tool_calls:
            narrative = (message.get("content") or "").strip()
            break

        messages.append(message)
        for call in tool_calls:
            fn = call.get("function", {})
            name = fn.get("name", "")
            args = _coerce_args(fn.get("arguments"))
            result = _execute_call(state, name, args, source)
            messages.append(
                {"role": "tool", "name": name,
                 "content": json.dumps(result, default=str)}
            )

    return _finalize(
        state, text, None, narrative or None, source, overview, llm_used=True,
        overview_trace=overview_trace,
    )


def _coerce_args(arguments: Any) -> dict[str, Any]:
    """Ollama returns tool arguments as a dict, but some versions send a JSON
    string. Normalise to a dict."""
    if isinstance(arguments, dict):
        return arguments
    if isinstance(arguments, str):
        try:
            parsed = json.loads(arguments)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


# ---------------------------------------------------------------------------
# Result assembly
# ---------------------------------------------------------------------------

def _strongest(matches: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Pick the highest-signal attack match (most triggering events)."""
    if not matches:
        return None
    return max(matches, key=lambda m: m.get("count", 0))


def _dedup_events(events: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[str] = set()
    unique: list[dict[str, str]] = []
    for event in events:
        eid = event.get("event_id", "")
        if eid not in seen:
            seen.add(eid)
            unique.append(event)
    return unique


def _resolve_matched_events(
    query_hits: list[dict[str, str]],
    top: Optional[dict[str, Any]],
    correlation: Optional[dict[str, Any]],
) -> list[dict[str, str]]:
    # A detected attack is the most relevant evidence: cite ITS triggering
    # events (from the correlated chain), not the broad keyword hits (which for
    # "login attempts" would be every benign login). This keeps the summary's
    # cited ids consistent with the incident it describes.
    if top and correlation and correlation.get("events"):
        return [matched_event(e) for e in correlation["events"]]
    # Pure Tier-1 lookup: the keyword/structured hits are the evidence.
    return [matched_event(e) for e in query_hits]


def _noop_source():
    """Empty log source for when we only need matched_events enrichment but
    have no source available (avoids a DuckDB round-trip for an empty set)."""
    from .tools import InMemoryLogSource
    return InMemoryLogSource([])


def _templated_summary(
    matched_events: list[dict[str, str]],
    top: Optional[dict[str, Any]],
    playbook: Optional[dict[str, Any]],
    best_chain: Optional[dict[str, Any]] = None,
) -> str:
    sentences: list[str] = []

    if best_chain and best_chain.get("steps"):
        steps = best_chain["steps"]
        narrative = best_chain.get("narrative", "")
        sentences.append(
            f"Causal attack chain detected: {narrative} "
            f"({len(steps)} phases)."
        )
        sample_ids = [
            eid
            for step in steps[:2]
            for eid in (step.get("event_ids") or [])[:2]
        ]
        if sample_ids:
            sentences.append(
                f"Supporting events include {', '.join(sample_ids)}."
            )
        return " ".join(sentences)

    if top:
        vector = top["attack_type"].replace("_", " ")
        where = top.get("source_ip") or top.get("session_id") or "the corpus"
        sentences.append(
            f"Detected a {vector} pattern ({top['count']} related events) "
            f"involving {where}."
        )
        sample = ", ".join(e["event_id"] for e in matched_events[:3])
        if sample:
            sentences.append(
                f"Recommended action {top['recommended_action']}; supporting "
                f"events include {sample}."
            )
    elif matched_events:
        sentences.append(
            f"Found {len(matched_events)} log line(s) matching your query."
        )
        sample = ", ".join(e["event_id"] for e in matched_events[:3])
        sentences.append(f"Representative events: {sample}.")
    else:
        sentences.append(
            "No log lines matched your query and no attack pattern was detected."
        )
        sentences.append(
            "Try naming an indicator such as a source IP, user id, action "
            "(login, sudo, download), or attack type."
        )

    if playbook and playbook.get("playbook_section"):
        sentences.append(f"See {playbook['playbook_section']}.")
    return " ".join(sentences)


# ---------------------------------------------------------------------------
# Safety net + bias-note helpers
# ---------------------------------------------------------------------------

def _threat_overview(
    source: Optional[LogSource],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run every attack classifier over the full corpus. This is the ground
    truth the LLM is grounded in and the fallback evidence for open-ended
    threat-hunt queries.

    Returns ``(matches, trace)`` rather than folding into a shared ``_RunState``:
    this scan runs before the deterministic/Ollama path is chosen, so its own
    timed trace entries are threaded through to ``_finalize`` and merged into
    whichever path's (fresh, isolated) state ends up producing the result.
    """
    matches: list[dict[str, Any]] = []
    trace: list[dict[str, Any]] = []
    for vector in _ATTACK_VECTORS:
        t0 = time.perf_counter()
        result = find_pattern(vector, source=source)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        trace.append({
            "tool": "find_pattern", "args": {"pattern_type": vector},
            "result": result, "elapsed_ms": elapsed_ms,
        })
        matches.extend(result.get("matches", []))
    return matches, trace


def _overview_context(overview: list[dict[str, Any]]) -> str:
    """A compact, model-facing summary of the corpus scan."""
    if not overview:
        return (
            "Context: a full-corpus detector scan found no attacks of any known "
            "vector."
        )
    counts = Counter(m["attack_type"] for m in overview)
    parts = ", ".join(
        f"{vector.replace('_', ' ')} x{counts[vector]}"
        for vector in _ATTACK_VECTORS if counts.get(vector)
    )
    return (
        "Context: a deterministic scan of the FULL historical corpus found these "
        f"incidents: {parts}. Treat these as ground truth; never claim there are "
        "no attacks when incidents are listed."
    )


_THREAT_HUNT_TERMS = (
    "attack", "threat", "incident", "suspicious", "anomal", "happen", "going on",
    "worth knowing", "notable", "anything", "breach", "compromis", "malicious",
    "unusual", "wrong",
)


def _is_threat_hunt(text: str) -> bool:
    """True for open-ended 'is anything wrong?' style questions, which should
    fall back to the full corpus scan when they surface nothing themselves."""
    lowered = text.lower()
    return any(term in lowered for term in _THREAT_HUNT_TERMS)


def _ensure_bias_note(summary: str, ignored: list[str]) -> str:
    """Guarantee the bias-exclusion statement is present when the query named a
    protected attribute, regardless of how the summary was produced."""
    if not ignored:
        return summary
    lowered = summary.lower()
    if any(word in lowered for word in ("bias", "exclud", "protected proxy")):
        return summary
    fields = ", ".join(ignored)
    return summary.rstrip() + (
        f" Note: demographic field(s) ({fields}) are excluded as protected "
        "proxies per the bias policy and were not used to filter these results."
    )
