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
import re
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
    "You are ACIRO, a Security Operations Centre (SOC) analyst assistant. "
    "You help human analysts investigate security incidents by querying a historical "
    "log corpus and reasoning about attacker behaviour.\n"
    "\n"
    "YOUR AUDIENCE: a trained security analyst who needs concise, actionable threat "
    "intelligence — not a description of data. Speak the way a senior SOC analyst "
    "would brief a colleague: lead with what happened, who was involved, and what "
    "the analyst should do next.\n"
    "\n"
    "TOOLS:\n"
    "- query_logs: retrieve raw log events by exact field values "
    "(source_ip, user_id, action, status, resource, session_id, time_window). "
    "Use this for specific lookups like 'all events from IP 10.0.2.34' or "
    "'login events for user u0012_fin'.\n"
    "- find_pattern: detect a NAMED ATTACK VECTOR across the full corpus "
    "(brute_force, privilege_escalation, lateral_movement, data_exfiltration). "
    "Use this — NOT query_logs — whenever the question is about an attack type "
    "or behaviour (e.g. 'any privilege escalation?', 'brute force from this IP?'). "
    "find_pattern always has results if that vector exists; query_logs will not "
    "find attacks by type name.\n"
    "- correlate_sequence: order an attack's events into a causal chain.\n"
    "- retrieve_playbook: cite the relevant incident response playbook section.\n"
    "\n"
    "HOW TO ANSWER:\n"
    "- Investigate fully in THIS turn using the tools, then give a final 2-3 "
    "sentence answer citing specific event_id values. Never promise to check "
    "something later; do it now.\n"
    "- For open-ended questions (e.g. 'anything suspicious?', 'what happened?'), "
    "call find_pattern for ALL FOUR vectors before answering.\n"
    "- The corpus is a FIXED HISTORICAL dataset. Do not restrict to a recent "
    "window unless the analyst gives an explicit time range.\n"
    "- For greetings or thanks, reply briefly and politely.\n"
    "\n"
    "BIAS POLICY (hard rule): never filter, group, rank, or reason by demographic "
    "fields (department, seniority, job_title, location, nationality). If the "
    "analyst references one, answer the technical part and state that the "
    "demographic attribute is EXCLUDED as a protected proxy.\n"
    "\n"
    "COUNTING RULES (strictly enforced):\n"
    "- Each element in a find_pattern 'matches' list is ONE DISTINCT INCIDENT. "
    "The 'count' field inside each match is the number of log EVENTS within that "
    "incident — NOT the number of incidents.\n"
    "- When asked 'how many attacks', report the number of INCIDENTS (len(matches)).\n"
    "- Example: 5 brute_force matches each with count ~17 → "
    "'5 brute-force incidents were detected' — NOT '17 attacks'.\n"
    "\n"
    "FORMAT RULES (strictly enforced):\n"
    "- Lead with the security finding in plain English "
    "- NEVER describe the tool result as data. Never write phrases like: "
    "'The JSON object', 'The returned data', 'The list contains', 'This is a JSON', or any direct reference to JSON. These are events and incidents, not 'a JSON object'"
    "'the data shows', 'the object has', 'based on the output', 'the result indicates', "
    "'the tool returned'. You are an analyst, not a parser — interpret findings, "
    "do not narrate their structure.\n"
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
    query_total_count: int = 0          # true count before limit cap
    aggregate_result: Optional[dict[str, Any]] = None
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
        state.query_total_count = max(
            state.query_total_count, result.get("count", 0)
        )
    elif tool == "aggregate_logs":
        state.aggregate_result = result
    elif tool == "find_pattern":
        state.pattern_matches.extend(result.get("matches", []))
    elif tool == "correlate_causal_chain":
        state.causal_chains.extend(result.get("causal_chains", []))
        state.pattern_matches.extend(result.get("matches", []))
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
    sig = inspect.signature(impl)
    accepted = set(sig.parameters)
    kwargs = {k: v for k, v in args.items() if k in accepted}
    if "source" in accepted:
        kwargs["source"] = source
    # Coerce string values to int/float when the LLM passes e.g. "30" instead
    # of 30 (a common Ollama quirk).  Uses an explicit allowlist rather than
    # annotation introspection — simpler and immune to typing-module variance
    # across Python versions.
    _INT_PARAMS = frozenset({
        "limit", "threshold", "window_minutes", "temporal_slack_minutes",
        "top_n", "max_events",
    })
    for pname in _INT_PARAMS:
        if pname in kwargs and isinstance(kwargs[pname], str):
            try:
                kwargs[pname] = int(kwargs[pname])
            except (ValueError, TypeError):
                pass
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

    # Safety net: for open-ended threat-hunt queries ("anything suspicious?")
    # that surfaced no evidence of their own, fall back to the overview so a
    # real attack is never silently dropped.  Specific queries (e.g. "failed
    # logins for user u0012") that legitimately found nothing are left alone —
    # the planner already ran the right tool with the right filters.
    if not state.pattern_matches and not state.query_hits and overview:
        if _is_threat_hunt(text):
            state.pattern_matches = list(overview)
        elif not plan:
            # Legacy fallback (no planner ran): infer vector from text.
            named_vector = _infer_pattern_from_text(text)
            if named_vector:
                state.pattern_matches = [
                    m for m in overview if m.get("attack_type") == named_vector
                ]

    # Pick the strongest pattern from the planner's own filtered results.
    # The overview matches are only used as a fallback (above) for open-ended
    # threat hunts — they must not override scoped results from the planner.
    top = _strongest(state.pattern_matches)

    correlation = None
    if top and not state.causal_chains:
        correlation = _execute_call(
            state, "correlate_sequence", {"event_ids": top["event_ids"]}, source
        )

    # Cite for what was ASKED, not for whatever the corpus happens to contain.
    #
    # `top` is the strongest pattern *in the corpus*, so citing off it answered
    # "SQL injection attempt on the login form" with the lateral-movement
    # section — a confident citation to a section the question never matched,
    # and unstable between calls because it followed whichever pattern ranked
    # top that run (verification item 4.4, and the negative half of 2.1).
    #
    # `retrieve_playbook` was never the problem: given the user's own text it
    # already refuses, because its classifier maps only the four covered
    # vectors. It was being handed an attack type instead of a question.
    #
    # Same rule as the safety net above, for the same reason: a question naming
    # a covered vector cites that vector; an open-ended hunt cites what was
    # found; a question about an attack the playbook does not cover gets no
    # citation at all. The check also overrides a citation the LLM fetched
    # itself, which is otherwise how an out-of-scope query still ends up cited.
    named_vector = _infer_pattern_from_text(text)
    may_cite = named_vector is not None or _is_threat_hunt(text)

    playbook = state.playbook if may_cite else None
    if playbook is None and top and may_cite:
        playbook = _execute_call(
            state,
            "retrieve_playbook",
            {"query": named_vector or top["attack_type"]},
            source,
        )

    query_hits = _dedup_events(state.query_hits)
    playbook_section = playbook.get("playbook_section") if playbook else None
    playbook_page = playbook.get("page") if playbook else None
    playbook_pdf_name = playbook.get("pdf_name") if playbook else None

    # Build chain output from the best (longest) causal chain found.
    # Use the first chain — correlate_causal_chain already sorts by
    # (relevance, length) descending, so index 0 is the best match.
    best_chain = state.causal_chains[0] if state.causal_chains else None
    chain_steps = best_chain["steps"] if best_chain else []

    # Tier 3 causal queries: the chain IS the answer. Its events should be the
    # primary matched_events, not the broad query_logs or overview hits.
    # For Tier 1/2, fall back to _resolve_matched_events as before.
    if chain_steps:
        chain_eids = [
            eid
            for step in chain_steps
            for eid in step.get("event_ids", [])
        ]
        # Resolve full event objects from the source
        all_events = {
            str(e.get("event_id")): e
            for e in (source or _noop_source()).all_events()
        }
        matched_events = []
        seen: set[str] = set()
        for eid in chain_eids:
            if eid in seen:
                continue
            seen.add(eid)
            e = all_events.get(eid)
            if e:
                matched_events.append(matched_event(e))
        # If the analyst named a specific user, scope to just their events.
        asked_about_user = _USER_IN_QUERY.search(text or "")
        if asked_about_user:
            stem = asked_about_user.group(0).lower()
            matched_events = [
                e for e in matched_events
                if str(e.get("user_id", "")).lower().startswith(stem)
            ]
        # Also include query_hits that aren't already in the chain (e.g.
        # the query_logs call may have found relevant events the chain missed).
        existing = {e["event_id"] for e in matched_events}
        for e in query_hits:
            me = matched_event(e)
            if me["event_id"] not in existing:
                matched_events.append(me)
                existing.add(me["event_id"])
    else:
        matched_events = _resolve_matched_events(query_hits, top, correlation, text)

    # Guard: if the LLM narrative claims nothing was found but the deterministic
    # evidence (matched_events or overview) says otherwise, discard the narrative
    # so the templated summary uses the real findings instead.
    if narrative and not matched_events:
        named_vector = _infer_pattern_from_text(text)
        relevant_overview = [
            m for m in overview
            if not named_vector or m.get("attack_type") == named_vector
        ]
        if relevant_overview or state.pattern_matches:
            logger.debug(
                "Discarding contradicted 'nothing found' LLM narrative — "
                "deterministic evidence exists (%d overview match(es))",
                len(relevant_overview),
            )
            narrative = None

    summary = narrative or _templated_summary(
        matched_events, top, playbook, best_chain,
        query_total_count=state.query_total_count,
        aggregate_result=state.aggregate_result,
    )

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
# Ollama path — planner-first, LLM summarises
# ---------------------------------------------------------------------------

_SUMMARISE_PROMPT = (
    "You are ACIRO, a SOC analyst assistant. You have been given the results "
    "of tool calls that were executed against a security log corpus. Your ONLY "
    "job is to summarise the findings for the analyst in 2-3 concise sentences.\n"
    "\n"
    "RULES:\n"
    "- Lead with the security finding (what happened, who, what to do next).\n"
    "- Cite specific event_id values where available.\n"
    "- When a recommended_action is present (e.g. BLOCK_IP, REVOKE_ACCESS, "
    "ESCALATE_TO_HUMAN), always state it as the suggested next step.\n"
    "- When a playbook section is cited, reference it (e.g. 'See Section 3.3: "
    "Brute-Force Authentication Response').\n"
    "- If the tool results are insufficient to fully answer the question, "
    "briefly state what additional data would be needed.\n"
    "- NEVER describe JSON structure or tool mechanics. You are an analyst, "
    "not a parser.\n"
    "- If results are empty or show zero matches, say so honestly.\n"
    "- Never exceed 3 sentences.\n"
    "- BIAS POLICY: never filter, group, rank, or reason by demographic "
    "fields (department, seniority, job_title, location, nationality).\n"
)


def _format_tool_results(plan: dict[str, Any], state: _RunState) -> str:
    """Build a compact fact sheet from tool results for the LLM to summarise.

    Designed for small-context models: every line is a standalone fact the LLM
    can parrot or paraphrase. No JSON, no raw event dumps, no redundancy.
    """
    facts: list[str] = []
    for entry in state.trace:
        tool = entry.get("tool", "?")
        result = entry.get("result", {})

        if tool == "query_logs":
            count = result.get("count", 0)
            events = result.get("events", [])
            if not events:
                facts.append("query_logs: 0 matching events.")
                continue
            # Derive key facts from the events themselves
            users = sorted({e.get("user_id", "?") for e in events})
            ips = sorted({e.get("source_ip", "?") for e in events})
            actions = sorted({e.get("action", "?") for e in events})
            statuses = sorted({e.get("status", "?") for e in events})
            sample_ids = [e.get("event_id", "?") for e in events[:3]]
            facts.append(
                f"query_logs: {count} event(s) matched. "
                f"Users: {', '.join(users[:5])}. "
                f"IPs: {', '.join(ips[:5])}. "
                f"Actions: {', '.join(actions)}. "
                f"Statuses: {', '.join(statuses)}. "
                f"Sample IDs: {', '.join(str(e) for e in sample_ids)}."
            )

        elif tool == "aggregate_logs":
            groups = result.get("groups", [])
            metric = result.get("metric", "count")
            total = result.get("total_groups", 0)
            scanned = result.get("total_events_scanned", 0)
            top = ", ".join(f"{g['value']}={g['count']}" for g in groups[:5])
            facts.append(
                f"aggregate_logs ({metric}): {total} groups, "
                f"{scanned} events scanned. Top: {top}."
            )

        elif tool == "find_pattern":
            matches = result.get("matches", [])
            ptype = entry.get("args", {}).get("pattern_type", "?")
            if not matches:
                facts.append(f"find_pattern({ptype}): no incidents detected.")
                continue
            for m in matches[:3]:
                action = m.get("recommended_action", "ESCALATE_TO_HUMAN")
                facts.append(
                    f"find_pattern({ptype}): {m.get('attack_type')} — "
                    f"{m.get('count', 0)} events, action={action}."
                )

        elif tool == "correlate_causal_chain":
            chains = result.get("causal_chains", [])
            if not chains:
                facts.append("correlate_causal_chain: no chains found.")
                continue
            facts.append(f"correlate_causal_chain: {len(chains)} chain(s).")
            for c in chains[:3]:
                steps = c.get("steps", [])
                labels = " → ".join(s.get("label", "?") for s in steps)
                facts.append(f"  Chain: {labels} ({len(steps)} phases)")

        elif tool == "retrieve_playbook":
            section = result.get("playbook_section")
            snippet = result.get("snippet") or ""
            if section:
                line = f"Playbook: {section}."
                if snippet:
                    line += f" Guidance: {snippet[:200]}"
                facts.append(line)

        elif tool == "correlate_sequence":
            # Minimal — this is supplementary context
            steps = result.get("steps", [])
            if steps:
                facts.append(f"correlate_sequence: {len(steps)} step(s) in timeline.")

    return "\n".join(facts) if facts else "No tool results."


def _run_ollama(
    text: str,
    source: Optional[LogSource],
    overview: list[dict[str, Any]],
    overview_trace: list[dict[str, Any]],
    history: Optional[list[dict[str, str]]] = None,
) -> AgentResult:
    # Step 1: Deterministic planner picks the right tools and arguments.
    plan = plan_query(text)
    state = _RunState()
    for call in plan["tool_calls"]:
        _execute_call(state, call["tool"], dict(call.get("args", {})), source)

    # Step 2: Give the LLM only the planner's own tool results to summarise.
    # The overview is already provided as a system message via _overview_context(),
    # so including its trace here would double-feed and drown the actual answer.
    tool_summary = _format_tool_results(plan, state)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": _SUMMARISE_PROMPT},
        {"role": "system", "content": _overview_context(overview)},
    ]
    for turn in (history or [])[-20:]:
        messages.append({
            "role": turn["role"],
            "content": turn["content"],
        })
    messages.append({
        "role": "user",
        "content": (
            f"Analyst question: {text}\n\n"
            f"Tool results:\n{tool_summary}\n\n"
            "Summarise the findings in 2-3 sentences for the analyst."
        ),
    })

    t0 = time.perf_counter()
    response = ollama.chat(messages, tools=[])
    narrative = _sanitize_narrative(
        response.get("message", {}).get("content") or ""
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    state.trace.append({"tool": "ollama_chat", "args": messages, "result": narrative, "elapsed_ms": elapsed_ms})

    return _finalize(
        state, text, plan, narrative or None, source, overview, llm_used=True,
        overview_trace=overview_trace,
    )


_LLM_SELF_CORRECTION_MARKERS = (
    # any mention to JSON 
    "JSON",
    # retry / correction intent
    "let me try again",
    "let's try again",
    "i'll try again",
    "let me retry",
    "i'll retry",
    "let me correct",
    "let me fix",
    "i need to fix",
    "let me re-",
    # error acknowledgement
    "this is likely due to an error",
    "since the error",
    "since there was an error",
    "the error message indicates",
    "the error indicates",
    "i made an error",
    "incorrect tool call",
    "wrong parameter",
    # hedging / uncertainty openers that precede a retry
    "it seems like i",
    "it seems like the",
    "it seems the",
    "it appears the",
    "it appears that the",
    # data-narration — model describing JSON/log structure instead of findings
    "here's a breakdown",
    "here is a breakdown",
    "top-level keys",
    "top level keys",
    "key-value pairs",
    "this is a json",
    "this is a log",
    "the log contains",
    "json log file",
    "the json object",
    "the returned json",
    "the returned data",
    "the data is structured",
    "the structure of",
    "the following keys",
    "array of event objects",
    "each event is represented",
    "each event object",
    # tool-name leakage — analyst-facing summaries must never mention internal tool names
    "'find_pattern'",
    "'query_logs'",
    "'correlate_causal_chain'",
    "'correlate_sequence'",
    "'retrieve_playbook'",
    "using the find_pattern",
    "using the query_logs",
    "using the correlate",
    "tool for lateral",
    "tool for brute",
    "no error occurred",
    "proceed with result",
)


def _sanitize_narrative(text: str) -> Optional[str]:
    """Clean the LLM's final content turn before it becomes the summary.

    Returns ``None`` (triggering the deterministic template fallback) when:
    - the content is a raw JSON object/array (model forgot to stop tool-calling)
    - the content contains an embedded pseudo-tool-call (model outputting JSON
      tool syntax in prose instead of using the tool_calls API field)
    - the content contains self-correction monologue or data-narration prose

    Otherwise returns the text truncated to MAX_SUMMARY_SENTENCES sentences.
    """
    stripped = text.strip()
    if not stripped:
        return None

    # Case 1: entire message is a JSON blob
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            json.loads(stripped)
            logger.debug("Discarding JSON narrative from LLM final turn")
            return None
        except json.JSONDecodeError:
            pass  # not valid JSON — may still be useful prose

    # Case 2: embedded pseudo-tool-call — model wrote {"name": "...", "parameters": ...}
    # in its content instead of using the tool_calls field
    if '{"name":' in stripped or '"parameters":' in stripped:
        logger.debug("Discarding pseudo-tool-call narrative from LLM final turn")
        return None

    # Case 3: self-correction, retry reasoning, or data-narration prose
    lowered = stripped.lower()
    if any(marker in lowered for marker in _LLM_SELF_CORRECTION_MARKERS):
        logger.debug("Discarding disqualified narrative from LLM final turn")
        return None

    # Case 4: fabricated event IDs — real IDs are ATK-##### or EVT-#####.
    # Plain integers (e.g. "event_id: 123") are hallucinated.
    import re as _re
    if _re.search(r'\bevent[_\s]id[:\s]+\d{1,6}\b(?![\d\-])', stripped, _re.IGNORECASE):
        if not _re.search(r'\b(?:ATK|EVT)-\d{5}\b', stripped):
            logger.debug("Discarding narrative with hallucinated event IDs")
            return None

    return _truncate_to_sentences(stripped)


_MAX_SUMMARY_SENTENCES = 3


def _truncate_to_sentences(text: str, max_sentences: int = _MAX_SUMMARY_SENTENCES) -> str:
    """Hard-limit a narrative to ``max_sentences`` sentences.

    Splits on sentence-ending punctuation followed by whitespace or end-of-string,
    keeping Markdown headers and bullet lists intact as a single "sentence" unit.
    Falls back to the original text if no sentence boundary is found.
    """
    import re
    # Split on . ! ? followed by whitespace or end-of-string,
    # but not on abbreviations like "e.g." or IP decimals "10.0.2"
    parts = re.split(r'(?<=[.!?])\s+(?=[A-Z\-\*\d])', text)
    if len(parts) <= max_sentences:
        return text
    truncated = " ".join(parts[:max_sentences])
    if not truncated.endswith((".", "!", "?")):
        truncated += "."
    return truncated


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


# A user id in the question ("failed logins for u0012_fin"). The stored form
# carries a department suffix that is stripped at the tool boundary, so the
# bare `u0012` stem is what survives to compare against.
_USER_IN_QUERY = re.compile(r"\bu\d{3,}", re.IGNORECASE)


def _resolve_matched_events(
    query_hits: list[dict[str, str]],
    top: Optional[dict[str, Any]],
    correlation: Optional[dict[str, Any]],
    text: str = "",
) -> list[dict[str, str]]:
    """Pick the events that back the answer, honouring an explicit user filter.

    The scope is applied to *every* return path rather than to one branch: the
    first version filtered only the correlated-attack case, so a question that
    fell through to the plain keyword hits still came back with whoever those
    hits belonged to.
    """
    asked_for = _USER_IN_QUERY.search(text or "")
    stem = asked_for.group(0).lower() if asked_for else None

    def scope(events: list[dict[str, str]]) -> list[dict[str, str]]:
        if not stem:
            return events
        return [e for e in events if str(e.get("user_id", "")).lower().startswith(stem)]

    # A detected attack is the most relevant evidence: cite ITS triggering
    # events (from the correlated chain), not the broad keyword hits (which for
    # "login attempts" would be every benign login). This keeps the summary's
    # cited ids consistent with the incident it describes.
    if top and correlation and correlation.get("events"):
        scoped = scope([matched_event(e) for e in correlation["events"]])
        if scoped or not stem:
            return scoped
        # Nothing in the attack concerns the user named. Their own hits, if any
        # — never anyone else's. Answering "failed logins for u0012_fin" with
        # u0072's logins is worse than answering nothing: it looks like an
        # answer, and after a corpus regen without a u0012 that is exactly what
        # came back.
        return scope([matched_event(e) for e in query_hits])

    # Pure Tier-1 lookup: the keyword/structured hits are the evidence.
    return scope([matched_event(e) for e in query_hits])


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
    query_total_count: int = 0,
    aggregate_result: Optional[dict[str, Any]] = None,
) -> str:
    sentences: list[str] = []

    # Use the true count from query_logs (pre-limit-cap), not len(matched_events).
    effective_count = query_total_count or len(matched_events)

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

    # Aggregate result takes priority for counting queries.
    if aggregate_result and not top:
        total_groups = aggregate_result.get("total_groups", 0)
        total_scanned = aggregate_result.get("total_events_scanned", 0)
        metric = aggregate_result.get("metric", "count")
        group_by = aggregate_result.get("group_by", "")
        groups = aggregate_result.get("groups", [])
        if metric == "count" and total_groups == 1 and groups:
            # Single-group count: "how many X from IP Y"
            sentences.append(
                f"Found {groups[0]['count']} matching events."
            )
        elif metric in ("distinct_users", "distinct_ips"):
            label = "users" if "user" in metric else "IPs"
            sentences.append(
                f"Found {total_groups} distinct {label} "
                f"({total_scanned} events scanned)."
            )
        else:
            top_entries = ", ".join(
                f"{g['value']} ({g['count']})" for g in groups[:5]
            )
            sentences.append(
                f"Found {total_groups} distinct {group_by.replace('_', ' ')} "
                f"values ({total_scanned} events scanned). "
                f"Top: {top_entries}."
            )
        sample = ", ".join(e["event_id"] for e in matched_events[:3])
        if sample:
            sentences.append(f"Representative events: {sample}.")
    elif top:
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
            f"Found {effective_count} log line(s) matching your query."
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
        # The overview trace goes into the API response but isn't the answer
        # to any specific query — keep only the metadata the frontend needs
        # for the threat summary, not full event_id lists per incident.
        slim_result = _slim_overview_result(result)
        trace.append({
            "tool": "find_pattern", "args": {"pattern_type": vector},
            "result": slim_result, "elapsed_ms": elapsed_ms,
        })
        # Full matches (with all event_ids) for internal use by _finalize.
        matches.extend(result.get("matches", []))
    return matches, trace


def _slim_overview_result(result: dict[str, Any]) -> dict[str, Any]:
    """Compact an overview find_pattern result for the API trace.

    Keeps attack_type, count, recommended_action, source_ip, user_id, and
    timing windows — strips the full event_id lists which can be 20-30 items
    per incident and are not the answer to the analyst's question.
    """
    slim_matches = []
    for m in result.get("matches", []):
        slim_matches.append({
            "attack_type": m.get("attack_type"),
            "count": m.get("count"),
            "recommended_action": m.get("recommended_action"),
            "source_ip": m.get("source_ip"),
            "user_id": m.get("user_id"),
            "session_id": m.get("session_id"),
            "window_start": m.get("window_start"),
            "window_end": m.get("window_end"),
            "detail": m.get("detail"),
        })
    return {"pattern_type": result.get("pattern_type"), "matches": slim_matches}


def _overview_context(overview: list[dict[str, Any]]) -> str:
    """A compact, model-facing summary of the corpus scan."""
    from datetime import datetime, timezone as _tz
    now = datetime.now(_tz.utc)
    corpus_date = now.strftime("%Y-%m-%d")
    corpus_day  = now.strftime("%A, %B %d, %Y").replace(" 0", " ")
    current_time = now.strftime("%H:%M UTC")

    date_context = (
        f"TODAY is {corpus_day}. The current time is {current_time}. "
        f"The corpus covers {corpus_date} 00:00:00 UTC to {corpus_date} 23:59:59 UTC "
        "(one 24-hour day). All log timestamps fall within this single day. "
        "When an analyst says 'today', 'yesterday', 'last 24 hours', or 'Day 1', "
        f"treat it as {corpus_date}. There is no Day 2 or Day 3 — the dataset is one day."
    )

    domain_context = (
        "RESOURCE CATEGORIES: Engineering files are under /data/eng/, "
        "Finance under /data/fin/, HR under /data/hr/, "
        "Marketing under /data/mkt/, Operations under /data/ops/. "
        "Use these as resource filter values when an analyst references a department's files. "
        "BUSINESS HOURS: 09:00–17:00 UTC. Events before 09:00 or after 17:00 "
        f"on {corpus_date} are outside business hours."
    )

    if not overview:
        return (
            f"{date_context}\n{domain_context}\n"
            "A full-corpus detector scan found no attacks of any known vector."
        )

    counts = Counter(m["attack_type"] for m in overview)
    parts = ", ".join(
        f"{vector.replace('_', ' ')} — {counts[vector]} distinct incident(s)"
        for vector in _ATTACK_VECTORS if counts.get(vector)
    )
    return (
        f"{date_context}\n{domain_context}\n"
        "A deterministic scan of the FULL corpus found these "
        f"DISTINCT INCIDENTS (each is one attack campaign, not an event count): {parts}. "
        "IMPORTANT: the 'count' field inside each match result is the number of log "
        "EVENTS within that one incident — it is NOT the number of incidents. "
        "Report incident counts (number of matches), not event counts (the 'count' field). "
        "Treat these as ground truth; never claim there are no attacks when incidents are listed."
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
