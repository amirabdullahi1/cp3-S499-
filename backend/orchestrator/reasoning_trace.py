"""
Reasoning Trace Renderer

Converts attack detections into structured reasoning traces with:
- Triggering IoCs (specific event_ids)
- Playbook citations
- Plain-language summary
- Recommended action
- Confidence score
"""

from dataclasses import dataclass
from typing import Any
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
    # RAG citation fields, populated when a PolicyStore is registered via
    # set_policy_store(). They stay None on the static-fallback path (CI runs
    # without an embedding model), which trace_response detects by
    # retrieval_score being None.
    playbook_page: int | None = None
    playbook_title: str | None = None
    playbook_source: str | None = None
    retrieval_score: float | None = None
    retrieval_query: str | None = None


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
) -> ReasoningTrace:
    """
    Convert a detection into a complete reasoning trace.

    Args:
        detection: Detection object from a classifier
        attack_type: e.g. "privilege_escalation"
        logs: Full log corpus (to retrieve event details for summary)
        incident_id: Optional override for incident ID (auto-generated if None)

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
        playbook_title = playbook["title"]
        playbook_source = playbook["reference"]
        retrieval_score = None

    # Get recommended action
    action = RECOMMENDED_ACTIONS.get(attack_type, "ESCALATE_TO_HUMAN")

    # Build plain-language summary
    summary = _build_summary(detection, attack_type, logs)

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
        playbook_page=playbook_page,
        playbook_title=playbook_title,
        playbook_source=playbook_source,
        retrieval_score=retrieval_score,
        retrieval_query=retrieval_query,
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
        return None


def _build_summary(
    detection: Detection,
    attack_type: str,
    logs: list[dict[str, Any]],
) -> str:
    """Generate a 2-3 sentence plain-language summary of the attack."""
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
        return (
            f"Detected {len(detection.triggering_event_ids)} failed login attempts "
            f"from {source} within a short time window, consistent with a "
            f"brute-force authentication attack. Access from this source should be "
            f"blocked pending review."
        )
    elif attack_type == "data_exfiltration":
        return (
            f"Detected {len(detection.triggering_event_ids)} file downloads to an external "
            f"destination within a single session by user {detection.user_id}, "
            f"indicating potential data exfiltration."
        )
    else:
        return f"Detected {attack_type} attack with {len(detection.triggering_event_ids)} IoCs."
