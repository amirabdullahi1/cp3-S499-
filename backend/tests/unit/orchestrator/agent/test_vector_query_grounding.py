"""The safety net in _finalize must ground vector-named queries.

Regression: the LLM may end its turn without calling a tool. _finalize's
fallback only fired for open-ended hunts (_is_threat_hunt), whose keyword list
has no attack-vector names -- so "brute force from an external IP" produced a
summary with ZERO matched_events (unusable under SRS REQ-3) while the model
narrated counts it had no evidence for.
"""
from backend.orchestrator.agent.runner import _RunState, _finalize

OVERVIEW = [
    # _threat_overview emits the canonical _ATTACK_VECTORS names.
    {"attack_type": "brute_force", "count": 5,
     "event_ids": ["ATK-0001", "ATK-0002"]},
    {"attack_type": "lateral_movement", "count": 40,
     "event_ids": ["ATK-0100", "ATK-0101"]},
]


def _run(text: str):
    """_finalize with an empty state -- i.e. the LLM produced no evidence."""
    return _finalize(_RunState(), text, None, "some narrative", None, OVERVIEW,
                     llm_used=True)


def test_vector_named_query_is_grounded_in_that_vector() -> None:
    """A brute-force question must resolve to the brute-force incident, not the
    higher-count lateral-movement one (_strongest ranks by count). The cited
    playbook section is the observable signal for which vector was chosen
    (event resolution itself needs a live log source, covered end-to-end by
    the demo harness)."""
    result = _run("brute force from external IP against a single account")
    assert result.playbook_section, "expected the fallback to select an incident"
    assert "Brute" in result.playbook_section, result.playbook_section


def test_open_ended_hunt_still_falls_back_to_all_incidents() -> None:
    """"anything suspicious?" keeps the original behaviour: all incidents, so
    _strongest picks the highest-count one (lateral movement here)."""
    result = _run("anything suspicious?")
    assert result.playbook_section, "expected the hunt fallback to still fire"
    assert "Lateral" in result.playbook_section, result.playbook_section


def test_greeting_is_not_grounded() -> None:
    """Conversational turns must stay conversational -- no incident dump."""
    assert _run("hello").playbook_section is None


def test_out_of_scope_vector_is_not_grounded() -> None:
    """Item 4.4: an uncovered vector must not be answered with unrelated
    incidents, so the 'no relevant section' refusal survives."""
    assert _run("SQL injection attempt on the login form").playbook_section is None
