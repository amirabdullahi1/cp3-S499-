"""
Reasoning Trace Renderer

Converts attack detections into structured reasoning traces with:
- Triggering IoCs (specific event_ids)
- Playbook citations
- Plain-language summary
- Recommended action
- Confidence score
"""

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("aciro.reasoning")

from .bias_filter import PROTECTED_FIELDS
from .detectors.privilege_escalation import Detection


@dataclass
class ReasoningTrace:
    """Structured reasoning output for a detected attack."""
    incident_id: str
    attack_type: str
    triggering_event_ids: list[str]
    playbook_section: str
    recommended_action: str
    plain_language_summary: str
    confidence: float
    bias_check_passed: bool = True
    # LOG-SPEC §7 trace-format fields: the technical field(s) that made the
    # cited events IoCs, and the demographic fields that were present on the
    # original events but excluded from detection (§7a forbids them ever
    # appearing in ioc_fields_used).
    ioc_fields_used: list[str] = field(default_factory=list)
    demographic_fields_ignored: list[str] = field(default_factory=list)
    # RAG citation fields, populated when a PolicyStore is registered via
    # set_policy_store(). They stay None on the static-fallback path (CI runs
    # without an embedding model), which trace_response detects by
    # retrieval_score being None.
    playbook_page: int | None = None
    playbook_title: str | None = None
    playbook_source: str | None = None
    retrieval_score: float | None = None
    playbook_pdf_name: str | None = None
    # The retrieved chunk itself: the exact playbook sentences the citation
    # rests on, shown verbatim in the UI so a reader can verify the claim
    # without opening the PDF (and used to highlight in-page).
    playbook_excerpt: str | None = None
    retrieval_query: str | None = None


# The single technical field that makes each triggering event an Indicator of
# Compromise for its attack type. Mirrors engine.IOC_FIELD_BY_TYPE /
# pipeline.IOC_FIELD_BY_TYPE (this module is the lowest layer of the three, so
# it keeps its own copy to avoid an import cycle).
IOC_FIELD_BY_TYPE = {
    "brute_force_authentication": "status",
    "privilege_escalation": "action",
    "lateral_movement": "resource",
    "data_exfiltration": "source_ip",
}

# The 10-field log schema carries exactly these protected fields on every
# event, so they are what a trace reports as present-but-ignored when the
# original events are not available to inspect.
_SCHEMA_DEMOGRAPHIC_FIELDS = ["department", "seniority"]


def demographic_fields_ignored(
    event_ids: list[str], raw_index: dict[str, dict[str, Any]] | None
) -> list[str]:
    """Protected fields actually present on the cited (un-stripped) events.

    Falls back to the schema's demographic fields when the raw events are not
    available; every LOG-SPEC event carries department and seniority, and the
    bias barrier ignores them unconditionally.
    """
    if not raw_index:
        return list(_SCHEMA_DEMOGRAPHIC_FIELDS)
    present = {
        f
        for eid in event_ids
        for f in PROTECTED_FIELDS
        if raw_index.get(eid, {}).get(f) not in (None, "")
    }
    return sorted(present) if present else list(_SCHEMA_DEMOGRAPHIC_FIELDS)


# The orchestrator retrieves citations from the RAG policy store when one is
# registered (set_policy_store, called by the API layer at store creation).
# The registry below is the deterministic fallback for environments without an
# embedding model (unit tests, cold CI), and the source of the NL retrieval
# queries the orchestrator constructs per attack type.
_policy_store: Any | None = None


def set_policy_store(store: Any | None) -> None:
    """Register the PolicyStore the trace builder retrieves citations from.

    Typed Any to avoid an orchestrator->rag import cycle at module load; the
    object just needs get_playbook_citation(query) -> dict | None.
    """
    global _policy_store
    _policy_store = store


# NL queries the orchestrator constructs for playbook retrieval (SPEC item 2.1
# demands these be shown). Technical pattern only — never demographic fields.
RETRIEVAL_QUERIES = {
    "privilege_escalation": (
        "privilege escalation: repeated sudo commands by a user with no prior "
        "sudo history"
    ),
    "lateral_movement": (
        "lateral movement: ssh connections to many distinct internal hosts "
        "within a single session"
    ),
    "brute_force_authentication": (
        "brute force from external IP against single account, followed by a "
        "successful login"
    ),
    "data_exfiltration": (
        "data exfiltration: bulk file downloads from internal resources to an "
        "external destination"
    ),
}


def build_retrieval_query(attack_type: str) -> str:
    """The natural-language query the orchestrator constructs for playbook
    retrieval. Attack pattern only — deterministic, technical, never
    demographic."""
    return RETRIEVAL_QUERIES.get(attack_type, f"{attack_type} incident response")


PLAYBOOK_CITATIONS = {
    "privilege_escalation": {
        "section": "3.2",
        "title": "Privilege Escalation Response",
        "reference": "CISA IR Playbook - Detection & Analysis, Privilege Escalation [T1078]",
    },
    "lateral_movement": {
        "section": "3.1",
        "title": "Lateral Movement Response",
        "reference": "CISA IR Playbook - Detection & Analysis, Lateral Movement [T1210]",
    },
    "brute_force_authentication": {
        "section": "3.3",
        "title": "Brute-Force Authentication Response",
        "reference": "CISA IR Playbook - Detection & Analysis, Credential Access [T1110]",
    },
    "data_exfiltration": {
        "section": "3.4",
        "title": "Data Exfiltration Response",
        "reference": "CISA IR Playbook - Detection & Analysis, Exfiltration [T1041]",
    },
}

# Recommended actions per attack vector
RECOMMENDED_ACTIONS = {
    "privilege_escalation": "REVOKE_ACCESS",
    "lateral_movement": "ESCALATE_TO_HUMAN",
    "brute_force_authentication": "BLOCK_IP",
    "data_exfiltration": "BLOCK_IP",
}


def build_reasoning_trace(
    detection: Detection,
    attack_type: str,
    logs: list[dict[str, Any]],
    incident_id: str | None = None,
    raw_index: dict[str, dict[str, Any]] | None = None,
) -> ReasoningTrace:
    """
    Convert a detection into a complete reasoning trace.

    Args:
        detection: Detection object from a classifier
        attack_type: e.g. "privilege_escalation"
        logs: Full log corpus (to retrieve event details for summary)
        incident_id: Optional override for incident ID (auto-generated if None)
        raw_index: event_id -> ORIGINAL (un-stripped) event, used to report
            which demographic fields were present but ignored (LOG-SPEC §7)

    Returns:
        ReasoningTrace with IoCs, playbook citation, summary, action, confidence
    """
    if incident_id is None:
        if detection.source_ip:
            # An IP can attack across multiple windows, so the IP alone isn't
            # unique. The first triggering event id (globally unique) pins each
            # window to its own incident.
            seq = detection.triggering_event_ids[0] if detection.triggering_event_ids else "0000"
            incident_id = f"INC-{attack_type}-{detection.source_ip}-{seq}"
        else:
            # Session-centric vectors: the full session id is already unique.
            incident_id = f"INC-{attack_type}-{detection.session_id}"

    # Playbook citation: retrieved from the RAG policy store when one is
    # registered, deterministic fallback otherwise. Retrieval below the
    # similarity floor also falls back (never a fabricated citation).
    retrieval_query = build_retrieval_query(attack_type)
    citation = _retrieve_citation(retrieval_query)
    if citation is not None:
        section = citation["section"] or f"{attack_type} Response"
        playbook_section = (
            section if section.lower().startswith("section")
            else f"Section {section}"
        )
        playbook_page = citation["page"]
        playbook_title = citation["title"]
        playbook_source = citation.get("name") or citation.get("chunk_id")
        retrieval_score = citation["score"]
        playbook_pdf_name = citation.get("name")
        playbook_excerpt = citation.get("text")
    else:
        playbook = PLAYBOOK_CITATIONS.get(
            attack_type,
            {
                "section": "TBD",
                "title": f"{attack_type} Response",
                "reference": "Playbook TBD",
            },
        )
        playbook_section = f"Section {playbook['section']}: {playbook['title']}"
        playbook_page = None
        playbook_excerpt = None
        playbook_pdf_name = None
        playbook_title = playbook["title"]
        playbook_source = playbook["reference"]
        retrieval_score = None

    # Get recommended action
    action = RECOMMENDED_ACTIONS.get(attack_type, "ESCALATE_TO_HUMAN")

    # Build plain-language summary (LLM-first, deterministic fallback)
    summary = _build_summary(
        detection, attack_type, logs,
        playbook_section=playbook_section,
        recommended_action=action,
    )

    ioc_field = IOC_FIELD_BY_TYPE.get(attack_type)
    return ReasoningTrace(
        incident_id=incident_id,
        attack_type=attack_type,
        triggering_event_ids=detection.triggering_event_ids,
        playbook_section=playbook_section,
        recommended_action=action,
        plain_language_summary=summary,
        confidence=detection.confidence,
        bias_check_passed=True,  # provisional; the bias egress guard sets the
        # real value in engine._all_incidents and pipeline.run_pipeline.
        ioc_fields_used=[ioc_field] if ioc_field else [],
        demographic_fields_ignored=demographic_fields_ignored(
            detection.triggering_event_ids, raw_index
        ),
        playbook_page=playbook_page,
        playbook_title=playbook_title,
        playbook_source=playbook_source,
        retrieval_score=retrieval_score,
        retrieval_query=retrieval_query,
        playbook_pdf_name=playbook_pdf_name,
        playbook_excerpt=playbook_excerpt,
    )


def _retrieve_citation(query: str) -> dict[str, Any] | None:
    """Ask the registered policy store for a citation; None when no store is
    registered, the collection is empty, the score is below the floor, or the
    store errors (retrieval must never take down detection)."""
    if _policy_store is None:
        return None
    try:
        return _policy_store.get_playbook_citation(query)
    except Exception:  # noqa: BLE001
        # Detection must never crash on a retrieval failure, but a *silent*
        # swallow hid a total RAG outage (qdrant-client API change) — log it so
        # the fallback-to-static-citation path is visible in the server logs.
        logger.exception("playbook citation retrieval failed; using static fallback")
        return None


def _build_llm_prompt(
    detection: Detection,
    attack_type: str,
    logs: list[dict[str, Any]],
    playbook_section: str | None = None,
    recommended_action: str | None = None,
) -> str:
    """Build the prompt sent to Ollama for LLM-enhanced summary generation.

    The prompt gives the LLM structured detection context (attack type,
    triggering events, counts, IPs, sessions) and asks for a 2-3 sentence
    analyst-facing summary.  The playbook citation and recommended action are
    included so the LLM can reference them naturally in its narrative.
    """
    # Gather triggering events for context
    index = {e.get("event_id"): e for e in logs}
    cited = [index[eid] for eid in detection.triggering_event_ids if eid in index]

    # Build a compact event summary table (max 10 rows to keep prompt short)
    event_lines = []
    for e in cited[:10]:
        event_lines.append(
            f"  {e.get('event_id')}  {e.get('timestamp')}  "
            f"action={e.get('action')}  status={e.get('status', '-')}  "
            f"source_ip={e.get('source_ip', '-')}  resource={e.get('resource', '-')}"
        )
    if len(cited) > 10:
        event_lines.append(f"  ... and {len(cited) - 10} more events")
    events_block = "\n".join(event_lines) if event_lines else "  (no event details available)"

    # Attack-specific context
    extra = ""
    if attack_type == "brute_force_authentication":
        failures = sum(1 for e in cited if e.get("status") == "failure")
        successes = [e for e in cited if e.get("status") == "success"]
        extra = f"\nFailed attempts: {failures}"
        if successes:
            extra += f"\nSuccessful login after failures: {successes[0].get('event_id')} — credentials likely compromised"
    elif attack_type == "lateral_movement":
        hosts = sorted({e.get("resource", "") for e in cited})
        extra = f"\nDistinct internal hosts reached: {len(hosts)} ({', '.join(hosts[:8])})"
    elif attack_type == "data_exfiltration":
        resources = sorted({e.get("resource", "") for e in cited})
        extra = f"\nFiles downloaded: {len(resources)}"
        if resources:
            extra += f" (e.g. {', '.join(resources[:3])})"

    playbook_line = f"Playbook: {playbook_section}" if playbook_section else ""
    action_line = f"Recommended action: {recommended_action}" if recommended_action else ""

    return f"""You are a security analyst writing an incident summary for the ACIRO threat dashboard.

Detection details:
  Attack type: {attack_type}
  User: {detection.user_id}
  Session: {detection.session_id}
  Source IP: {detection.source_ip or 'unknown'}
  Triggering events: {len(detection.triggering_event_ids)} events
  Confidence: {detection.confidence}
  {playbook_line}
  {action_line}
{extra}

Triggering events:
{events_block}

Write a 2-3 sentence plain-language summary for a security analyst. Be specific: cite event counts, IPs, session IDs, and user IDs. State the recommended action ({recommended_action or 'ESCALATE_TO_HUMAN'}). Do NOT mention department, seniority, or any demographic information. Do NOT use markdown formatting. Keep it concise and factual."""


def _try_llm_summary(
    detection: Detection,
    attack_type: str,
    logs: list[dict[str, Any]],
    playbook_section: str | None = None,
    recommended_action: str | None = None,
) -> str | None:
    """Attempt to generate an incident summary via Ollama.

    Returns the LLM-generated text on success, or None on any failure
    (unavailable endpoint, timeout, empty response, etc.).  The caller
    falls back to the deterministic template when this returns None.
    """
    try:
        from backend.orchestrator.agent.ollama import OllamaUnavailable, generate
    except ImportError:
        return None

    prompt = _build_llm_prompt(
        detection, attack_type, logs,
        playbook_section=playbook_section,
        recommended_action=recommended_action,
    )
    try:
        result = generate(prompt, timeout=90.0)
        # Sanity check: must be non-empty and reasonably short
        if result and len(result) < 2000:
            return result
        logger.warning("LLM summary was empty or too long (%d chars); using template", len(result) if result else 0)
        return None
    except OllamaUnavailable:
        # Expected in CI / offline environments — not worth logging
        return None
    except Exception:
        logger.warning("LLM summary generation failed; falling back to template", exc_info=True)
        return None


def _build_summary(
    detection: Detection,
    attack_type: str,
    logs: list[dict[str, Any]],
    playbook_section: str | None = None,
    recommended_action: str | None = None,
) -> str:
    """Generate a 2-3 sentence plain-language summary of the attack.

    Tries the LLM first (Ollama /api/generate) for a richer, contextual
    narrative.  Falls back to the deterministic template if the LLM is
    unavailable, times out, or returns an unusable response.
    """
    # --- LLM-first path -------------------------------------------------------
    llm_summary = _try_llm_summary(
        detection, attack_type, logs,
        playbook_section=playbook_section,
        recommended_action=recommended_action,
    )
    if llm_summary:
        return llm_summary

    # --- Deterministic fallback ------------------------------------------------
    if attack_type == "privilege_escalation":
        return (
            f"Detected {len(detection.triggering_event_ids)} sudo_exec commands executed "
            f"by user {detection.user_id} in session {detection.session_id}. "
            f"This is the user's first use of sudo privileges, indicating a potential "
            f"privilege escalation attack."
        )
    elif attack_type == "lateral_movement":
        return (
            f"Detected multiple SSH connections from user {detection.user_id} to "
            f"distinct internal hosts within a single session, suggesting lateral movement "
            f"across the network."
        )
    elif attack_type == "brute_force_authentication":
        source = detection.source_ip or "an unknown source"
        # The cited events may include the concluding SUCCESSFUL login (the
        # credential-compromise marker); count only the failures, so the
        # summary's number matches what the cited events actually show.
        index = {e.get("event_id"): e for e in logs}
        cited = [index[eid] for eid in detection.triggering_event_ids if eid in index]
        failures = sum(1 for e in cited if e.get("status") == "failure")
        successes = [e for e in cited if e.get("status") == "success"]
        if not cited:
            failures = len(detection.triggering_event_ids)
        summary = (
            f"Detected {failures} failed login attempts "
            f"from {source} within a short time window, consistent with a "
            f"brute-force authentication attack."
        )
        if successes:
            summary += (
                f" The sequence concluded with a successful login "
                f"({successes[0].get('event_id')}), indicating the credentials "
                f"were compromised."
            )
        return summary + (
            " Access from this source should be blocked pending review."
        )
    elif attack_type == "data_exfiltration":
        return (
            f"Detected {len(detection.triggering_event_ids)} file downloads to an external "
            f"destination within a single session by user {detection.user_id}, "
            f"indicating potential data exfiltration."
        )
    else:
        return f"Detected {attack_type} attack with {len(detection.triggering_event_ids)} IoCs."
