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


# TODO: Remove mock playbook citations and recommended actions once RAG pipeline is in place to retrieve real data from playbooks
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

    # Get playbook citation
    playbook = PLAYBOOK_CITATIONS.get(
        attack_type,
        {
            "section": "TBD",
            "title": f"{attack_type} Response",
            "reference": "Playbook TBD",
        },
    )
    playbook_section = f"Section {playbook['section']}: {playbook['title']}"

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
    )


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
