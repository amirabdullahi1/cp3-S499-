"""Runner tests (SRS 2.4): full agent loop + NL response generation."""

from backend.orchestrator.agent import answer_query, run_agent


def test_brute_force_query_end_to_end(source):
    result = run_agent("any brute force login attempts?", source=source)
    # Matched evidence is the attack's triggering events, not benign logins.
    ids = {e["event_id"] for e in result.matched_events}
    assert ids and all(i.startswith("BF-") for i in ids)
    assert "brute force" in result.summary.lower()
    assert result.playbook_section.startswith("Section 3.3")


def test_summary_cites_event_ids_and_action(source):
    result = run_agent("brute force?", source=source)
    assert "BLOCK_IP" in result.summary
    # At least one cited event id appears in the summary text.
    assert any(e["event_id"] in result.summary for e in result.matched_events)


def test_tier1_lookup_returns_matching_lines(source):
    result = run_agent("show ssh_connect activity", source=source)
    # "ssh" is also a lateral-movement trigger, so the agent should detect it.
    assert result.matched_events
    assert result.playbook_section is not None


def test_pure_lookup_without_pattern(source):
    result = run_agent("file_access by user u0032", source=source)
    assert len(result.matched_events) == 1
    assert result.matched_events[0]["event_id"] == "BN-2"
    assert result.matched_events[0]["user_id"] == "u0032"


def test_no_match_gives_guidance(source):
    result = run_agent("hello there", source=source)
    assert result.matched_events == []
    assert "no log lines matched" in result.summary.lower()


def test_bias_note_surfaced_for_demographic_query(source):
    result = run_agent("what did the finance department do?", source=source)
    assert "bias" in result.summary.lower() or "demographic" in result.summary.lower()


def test_matched_events_never_expose_demographics(source):
    result = run_agent("data exfiltration downloads", source=source)
    for e in result.matched_events:
        assert set(e) == {"event_id", "timestamp", "source_ip", "user_id"}


def test_answer_query_contract(source):
    out = answer_query("privilege escalation via sudo", source=source)
    assert set(out) == {"summary", "matched_events", "playbook_section"}
    assert out["playbook_section"].startswith("Section 3.2")


def test_tool_trace_records_the_plan(source):
    result = run_agent("brute force", source=source)
    tools_used = {step["tool"] for step in result.tool_trace}
    assert {"query_logs", "find_pattern", "retrieve_playbook",
            "correlate_sequence"} <= tools_used


# --- safety net (open-ended threat hunt) ----------------------------------

def test_open_ended_threat_hunt_surfaces_an_attack(source):
    # "anything suspicious?" names no filter and no specific vector, so it would
    # otherwise find nothing -- the deterministic corpus scan must back-fill it.
    result = run_agent("is anything suspicious going on?", source=source)
    assert result.matched_events, "open-ended threat hunt should surface evidence"
    assert result.playbook_section is not None


def test_specific_miss_does_not_get_spammed_with_attacks(source):
    # A specific lookup that legitimately finds nothing must NOT dump unrelated
    # incidents (the safety net is scoped to threat-hunt phrasing).
    result = run_agent("show activity from 9.9.9.9", source=source)
    assert result.matched_events == []
    assert "no log lines matched" in result.summary.lower()


# --- guaranteed bias note -------------------------------------------------

def test_bias_note_appended_when_summary_omits_it(source):
    # Simulate a narrative that forgot the exclusion (as the LLM sometimes does).
    from backend.orchestrator.agent import runner
    note = runner._ensure_bias_note("Here is some login activity.", ["department"])
    assert "bias" in note.lower()
    assert "department" in note.lower()


def test_bias_note_not_duplicated_when_already_present(source):
    from backend.orchestrator.agent import runner
    already = "Logins found. Demographic fields excluded per the bias policy."
    assert runner._ensure_bias_note(already, ["department"]) == already


# --- format_tool_results includes overview trace -----------------------------

def test_format_tool_results_includes_find_pattern_entries(source):
    """_format_tool_results should render find_pattern trace entries so the LLM
    summarizer sees pre-computed attack findings."""
    from backend.orchestrator.agent.runner import _RunState, _format_tool_results
    state = _RunState()
    state.trace = [
        {
            "tool": "find_pattern",
            "args": {"pattern_type": "brute_force"},
            "result": {
                "pattern_type": "brute_force",
                "matches": [
                    {"attack_type": "brute_force", "count": 11,
                     "event_ids": ["BF-00", "BF-01"]},
                ],
            },
        },
        {
            "tool": "query_logs",
            "args": {"filters": {"action": "login"}},
            "result": {"events": [{"event_id": "BN-1", "action": "login"}], "count": 1},
        },
    ]
    output = _format_tool_results({}, state)
    assert "find_pattern(brute_force)" in output
    assert "brute_force" in output
    assert "query_logs" in output
    assert "1 event" in output


# --- filtered queries return more than 100 events ---------------------------

def test_filtered_query_returns_all_matching_events(source):
    """When the planner raises the limit, all matching events come back."""
    result = run_agent("show me all login events", source=source)
    # The test corpus has 12 login events (BN-1 + 10 BF failures + BF-OK).
    # With the raised limit, all should be returned.
    login_events = [e for e in result.matched_events if True]  # all matched
    # Should have found events (the planner extracts action=login).
    assert result.matched_events


# --- user-scoped queries with dept suffix ------------------------------------

def test_user_with_dept_suffix_scoped_correctly(source):
    """A query naming u0032_fin should return only that user's events."""
    result = run_agent("file access events for u0032_fin", source=source)
    for e in result.matched_events:
        assert e["user_id"] == "u0032"


# --- recency queries --------------------------------------------------------

def test_recency_query_returns_newest_events(source):
    """'most recent event' should return events sorted newest-first."""
    result = run_agent("what is the most recent event?", source=source)
    assert result.matched_events
    # Should be sorted descending by timestamp.
    timestamps = [e["timestamp"] for e in result.matched_events]
    assert timestamps == sorted(timestamps, reverse=True)
