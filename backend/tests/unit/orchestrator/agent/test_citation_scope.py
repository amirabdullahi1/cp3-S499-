"""Regression tests for verification items 2.1 (negative), 4.4 and 4.5.

These three were all lost the same way: the agent answered using whatever the
*corpus* contained rather than what was *asked*. They are covered by the demo
harness too, but that runs against the deployed backend — these run in CI, so a
reintroduction is caught before it ships rather than at the next demo.
"""
from __future__ import annotations

import pytest

from backend.orchestrator.agent.runner import _finalize, _RunState, answer_query
from backend.orchestrator.agent.tools import InMemoryLogSource, find_pattern, retrieve_playbook

# Attacks the ACIRO playbook does not cover. Each shares vocabulary with a
# section that *is* covered ("login", "file share"), which is what made the
# nearest-section fallback look plausible.
OUT_OF_PLAYBOOK = [
    "SQL injection attempt on the login form",
    "phishing via SMS in the mobile app",
    "ransomware encrypting the file share",
    "how do I bake sourdough bread",
]

# The four covered vectors, and the section each must cite.
IN_PLAYBOOK = [
    ("brute force from external IP against a single account", "3.3"),
    ("lateral movement across multiple internal hosts", "3.1"),
    ("large data exfiltration to an external IP", "3.4"),
    ("privilege escalation via sudo", "3.2"),
]


def _brute_force_corpus() -> InMemoryLogSource:
    """A brute-force burst against u0012, plus unrelated benign activity by
    other users — the shape that let a user-scoped question answer with other
    users' events."""
    events = [
        {
            "event_id": f"ATK-{i:04d}",
            # Inside the detector's 5-minute window: spread over 14 minutes
            # these are 14 isolated failures, not a burst, and nothing is
            # detected — which would make every assertion below pass vacuously.
            "timestamp": f"2026-07-14T01:{i // 4:02d}:{(i % 4) * 15:02d}Z",
            "source_ip": "203.0.113.9",
            "user_id": "u0012_fin",
            "action": "login",
            "status": "failure",
            "resource": "/auth",
            "session_id": "s1",
            "department": "Finance",
        }
        for i in range(14)
    ]
    events.append(
        {
            "event_id": "ATK-0099",
            "timestamp": "2026-07-14T01:04:00Z",
            "source_ip": "203.0.113.9",
            "user_id": "u0012_fin",
            "action": "login",
            "status": "success",
            "resource": "/auth",
            "session_id": "s1",
            "department": "Finance",
        }
    )
    events += [
        {
            "event_id": f"BN-{i:04d}",
            "timestamp": f"2026-07-14T02:{i:02d}:00Z",
            "source_ip": "10.0.0.5",
            "user_id": f"u07{i}7_eng",
            "action": "login",
            "status": "success",
            "resource": "/auth",
            "session_id": f"s{i + 2}",
            "department": "Engineering",
        }
        for i in range(6)
    ]
    return InMemoryLogSource(events)


def _state_after_a_full_vector_sweep(source) -> _RunState:
    """The state the *LLM* path produces.

    This is the condition the bug needed, and why the deterministic planner
    never showed it: the system prompt tells the model to call `find_pattern`
    for all four vectors on an open-ended question, so `pattern_matches` is
    populated regardless of what was asked, and the citation was then taken
    from the strongest pattern in the corpus. The deterministic planner only
    populates it for a vector the question actually names, so it was immune —
    a test that exercises only that path proves nothing about this fix.
    """
    state = _RunState()
    for vector in ("brute_force", "privilege_escalation", "lateral_movement",
                   "data_exfiltration"):
        state.pattern_matches.extend(
            find_pattern(vector, source=source).get("matches", [])
        )
    return state


@pytest.mark.parametrize("query", OUT_OF_PLAYBOOK)
def test_4_4_out_of_playbook_query_cites_nothing(query):
    """Item 4.4: no fabricated citation.

    The corpus deliberately *does* contain a brute-force attack, because that
    is what produced the bug: the citation followed the strongest pattern found
    rather than the question, so asking about SQL injection returned the
    brute-force (or lateral-movement) section, and not even consistently.
    """
    source = _brute_force_corpus()
    state = _state_after_a_full_vector_sweep(source)
    assert state.pattern_matches, "the fixture detected nothing — the test would pass vacuously"

    result = _finalize(state, query, None, None, source, [], llm_used=True)
    assert result.playbook_section is None, (
        f"{query!r} was answered with {result.playbook_section!r} — "
        "a citation to a section the question never matched"
    )


@pytest.mark.parametrize("query", OUT_OF_PLAYBOOK)
def test_4_4_holds_through_the_public_entry_point(query):
    """The same guarantee via answer_query, so a future refactor of the
    deterministic path cannot reintroduce it there either."""
    result = answer_query(query, source=_brute_force_corpus())
    assert result.get("playbook_section") is None


@pytest.mark.parametrize("query,section", IN_PLAYBOOK)
def test_2_1_in_playbook_query_still_cites_its_own_section(query, section):
    """The other half of the fix: refusing must not become refusing everything.

    Each covered vector cites *its* section, not merely some section.
    """
    result = answer_query(query, source=_brute_force_corpus())
    cited = result.get("playbook_section")
    assert cited, f"{query!r} retrieved no section"
    assert section in cited, f"{query!r} cited {cited!r}, expected section {section}"


def test_open_ended_hunt_still_cites_what_was_found():
    """An open-ended question names no vector, so the corpus legitimately
    decides. This is the case the fix must leave alone."""
    result = answer_query("anything suspicious in the corpus?", source=_brute_force_corpus())
    assert result.get("playbook_section"), "an open-ended hunt lost its citation"


def test_4_5_answer_stays_scoped_to_the_user_asked_about():
    """Item 4.5: a question scoped to one user is answered about that user.

    A detected attack's events are normally the better evidence, but not when
    the analyst filtered — swapping their filter for the attack's full event
    set answered "failed logins for u0012_fin" with other users' logins.
    """
    result = answer_query(
        "Were there any failed logins for u0012_fin last night?",
        source=_brute_force_corpus(),
    )
    events = result.get("matched_events", [])
    assert events, "no events returned for a query that matches 15 of them"
    leaked = sorted(
        {
            str(e.get("user_id"))
            for e in events
            if not str(e.get("user_id", "")).lower().startswith("u0012")
        }
    )
    assert not leaked, f"answer about u0012 included other users: {leaked}"


def test_4_5_a_user_absent_from_the_corpus_gets_no_one_elses_events():
    """The regression that survived the first fix.

    Once the chaos engine regenerated the corpus without a u0012, the detected
    attack contained no events for the user named, and the fallback returned
    the analyst's unfiltered hits — i.e. another user's logins, presented as
    the answer. Nothing is the correct answer here.
    """
    result = answer_query(
        "Were there any failed logins for u9999_nobody last night?",
        source=_brute_force_corpus(),
    )
    events = result.get("matched_events", [])
    assert events == [], (
        "a question about a user with no events was answered with "
        f"{sorted({e.get('user_id') for e in events})}"
    )
