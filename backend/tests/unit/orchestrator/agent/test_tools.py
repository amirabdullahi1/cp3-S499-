"""Tool-layer tests (SRS 2.4): the four tools + their schemas + bias barrier."""

from backend.orchestrator.agent import (
    TOOL_DEFINITIONS,
    correlate_sequence,
    find_pattern,
    query_logs,
    retrieve_playbook,
)
from backend.orchestrator.agent.tools import aggregate_logs, matched_event, sanitize_user_id

# --- tool schemas ---------------------------------------------------------

def test_tool_definitions_cover_the_four_spec_tools():
    names = {t["name"] for t in TOOL_DEFINITIONS}
    assert names == {
        "query_logs", "aggregate_logs", "find_pattern", "correlate_sequence",
        "correlate_causal_chain", "retrieve_playbook"
    }
    for tool in TOOL_DEFINITIONS:
        assert tool["description"]
        assert tool["input_schema"]["type"] == "object"


def test_find_pattern_schema_enumerates_the_attack_vectors():
    fp = next(t for t in TOOL_DEFINITIONS if t["name"] == "find_pattern")
    enum = fp["input_schema"]["properties"]["pattern_type"]["enum"]
    assert set(enum) == {
        "brute_force", "privilege_escalation",
        "lateral_movement", "data_exfiltration",
    }


# --- query_logs (Tier 1) --------------------------------------------------

def test_query_logs_filters_by_technical_field(source):
    result = query_logs({"action": "ssh_connect"}, source=source)
    # 5 original LM-* + 5 compound CLM-* = 10
    assert result["count"] == 10
    assert all(
        e["event_id"].startswith("LM-") or e["event_id"].startswith("CLM-")
        for e in result["events"]
    )


def test_query_logs_deproxies_user_id(source):
    result = query_logs({"action": "file_access"}, source=source)
    assert result["events"][0]["user_id"] == "u0032"  # _fin suffix stripped


def test_query_logs_refuses_demographic_filter(source):
    result = query_logs({"department": "Engineering"}, source=source)
    assert result["demographic_fields_ignored"] == ["department"]
    # department is not a valid filter, so it matches nothing rather than
    # returning the whole corpus.
    assert result["count"] == 0


def test_query_logs_empty_filter_returns_nothing(source):
    assert query_logs({}, source=source)["count"] == 0


def test_query_logs_matched_events_never_expose_demographics(source):
    for e in query_logs({"action": "login"}, source=source)["events"]:
        assert "department" not in e
        assert "seniority" not in e


# --- aggregate_logs (Tier 1b) ---------------------------------------------

def test_aggregate_logs_result_shape(source):
    result = aggregate_logs("action", source=source)
    assert result["group_by"] == "action"
    assert result["metric"] == "count"
    assert isinstance(result["groups"], list)
    assert all("value" in g and "count" in g for g in result["groups"])
    # groups are sorted descending by count
    counts = [g["count"] for g in result["groups"]]
    assert counts == sorted(counts, reverse=True)


def test_aggregate_logs_groups_by_action(source):
    result = aggregate_logs("action", source=source)
    top = result["groups"][0]
    # login: BN-1 + 10 BF failures + BF-OK + 10 CBF failures + CBF-OK = 23 events
    assert top["value"] == "login"
    assert top["count"] == 23
    assert result["total_events_scanned"] == 46


def test_aggregate_logs_filters_before_grouping(source):
    # 10 BF failed logins from 203.0.113.9 + 10 CBF failed logins from 203.0.113.50.
    result = aggregate_logs(
        "source_ip", filters={"status": "failure", "action": "login"}, source=source
    )
    assert result["total_events_scanned"] == 20
    assert len(result["groups"]) == 2
    groups_by_ip = {g["value"]: g["count"] for g in result["groups"]}
    assert groups_by_ip["203.0.113.9"] == 10
    assert groups_by_ip["203.0.113.50"] == 10
    assert result["filters_applied"] == {"status": "failure", "action": "login"}


def test_aggregate_logs_metric_distinct_users(source):
    # 10.0.1.10 is used by BN-1 (u0044), BN-2 (u0032), PE-1/PE-2 (upe) → 3 distinct
    result = aggregate_logs("source_ip", metric="distinct_users", source=source)
    assert result["metric"] == "distinct_users"
    top = result["groups"][0]
    assert top["value"] == "10.0.1.10"
    assert top["count"] == 3


def test_aggregate_logs_metric_distinct_ips(source):
    # login events come from 10.0.1.10 (BN-1), 203.0.113.9 (BF-*),
    # and 203.0.113.50 (CBF-*) → 3 distinct IPs
    result = aggregate_logs("action", metric="distinct_ips", source=source)
    assert result["metric"] == "distinct_ips"
    login_group = next(g for g in result["groups"] if g["value"] == "login")
    assert login_group["count"] == 3


def test_aggregate_logs_limit_caps_results(source):
    result = aggregate_logs("action", limit=2, source=source)
    assert len(result["groups"]) == 2
    assert result["total_groups"] > 2  # more groups exist than were returned


def test_aggregate_logs_rejects_demographic_group_by(source):
    # department and seniority are not in FILTERABLE_FIELDS
    result = aggregate_logs("department", source=source)
    assert "error" in result
    assert result["groups"] == []


def test_aggregate_logs_rejects_unknown_group_by(source):
    result = aggregate_logs("banana", source=source)
    assert "error" in result
    assert result["groups"] == []


def test_aggregate_logs_strips_department_from_filters(source):
    # demographic keys in filters are silently dropped, not rejected
    result = aggregate_logs("action", filters={"department": "Engineering"}, source=source)
    assert "error" not in result
    assert result["filters_applied"] == {}  # demographic key was stripped


# --- find_pattern (Tier 2) ------------------------------------------------

def test_find_pattern_brute_force(source):
    matches = find_pattern("brute_force", source=source)["matches"]
    # Original BF + compound CBF = 2 incidents
    assert len(matches) == 2
    original = next(m for m in matches if m["source_ip"] == "203.0.113.9")
    assert original["recommended_action"] == "BLOCK_IP"
    assert original["count"] >= 10
    compound = next(m for m in matches if m["source_ip"] == "203.0.113.50")
    assert compound["count"] >= 10


def test_find_pattern_privilege_escalation(source):
    matches = find_pattern("privilege_escalation", source=source)["matches"]
    assert len(matches) == 1
    assert matches[0]["session_id"] == "sess_pe"
    assert matches[0]["recommended_action"] == "REVOKE_ACCESS"


def test_find_pattern_lateral_movement(source):
    matches = find_pattern("lateral_movement", source=source)["matches"]
    # Original LM (sess_lm) + compound CLM (sess_compound) = 2 incidents
    assert len(matches) == 2
    original = next(m for m in matches if m["session_id"] == "sess_lm")
    assert original["count"] == 5
    assert original["recommended_action"] == "ESCALATE_TO_HUMAN"
    compound = next(m for m in matches if m["session_id"] == "sess_compound")
    assert compound["count"] == 5


def test_find_pattern_data_exfiltration(source):
    matches = find_pattern("data_exfiltration", source=source)["matches"]
    assert len(matches) == 1
    assert matches[0]["source_ip"] == "198.51.100.7"
    assert matches[0]["count"] == 10


def test_find_pattern_accepts_synonyms(source):
    assert find_pattern("sudo", source=source)["pattern_type"] == "privilege_escalation"
    assert find_pattern("exfil", source=source)["pattern_type"] == "data_exfiltration"


def test_find_pattern_unknown_type(source):
    result = find_pattern("banana", source=source)
    assert result["matches"] == []
    assert "error" in result


# --- correlate_sequence (Tier 2) ------------------------------------------

def test_correlate_sequence_orders_and_links(source):
    ids = ["PE-2", "PE-1"]
    chain = correlate_sequence(ids, source=source)
    assert [e["event_id"] for e in chain["events"]] == ["PE-1", "PE-2"]
    assert chain["sessions"] == ["sess_pe"]
    assert "sudo_exec" in chain["narrative"]


def test_correlate_sequence_ignores_unknown_ids(source):
    chain = correlate_sequence(["nope"], source=source)
    assert chain["events"] == []


# --- retrieve_playbook ----------------------------------------------------

def test_retrieve_playbook_maps_intent_to_citation():
    pb = retrieve_playbook("brute force login failures")
    assert pb["attack_type"] == "brute_force"
    assert pb["playbook_section"].startswith("Section 3.3")


def test_retrieve_playbook_unknown_intent():
    pb = retrieve_playbook("something unrelated")
    assert pb["playbook_section"] is None


# --- helpers --------------------------------------------------------------

def test_sanitize_user_id():
    assert sanitize_user_id("u0044_eng") == "u0044"
    assert sanitize_user_id("u0044") == "u0044"


def test_matched_event_shape():
    e = matched_event({"event_id": "X", "timestamp": "t", "source_ip": "ip",
                       "user_id": "u9_eng", "department": "Eng"})
    assert e == {"event_id": "X", "timestamp": "t", "source_ip": "ip",
                 "user_id": "u9"}


# --- query_logs: relaxed unfiltered guard ------------------------------------

def test_query_logs_unfiltered_with_custom_limit_returns_events(source):
    """Unfiltered queries with an explicit limit should return events (not be
    blocked by the empty-filter guard)."""
    result = query_logs({}, source=source, limit=5)
    assert result["count"] > 0
    assert len(result["events"]) <= 5


def test_query_logs_unfiltered_default_limit_still_blocked(source):
    """The original guard: unfiltered + default limit + asc sort = empty."""
    result = query_logs({}, source=source)
    assert result["count"] == 0


def test_query_logs_unfiltered_desc_sort_returns_events(source):
    """Unfiltered with desc sort (recency) should return events."""
    result = query_logs({}, source=source, sort="desc", limit=3)
    assert result["count"] > 0
    assert len(result["events"]) <= 3
    # Events should be in descending timestamp order.
    timestamps = [e["timestamp"] for e in result["events"]]
    assert timestamps == sorted(timestamps, reverse=True)


def test_query_logs_respects_high_limit(source):
    """A limit higher than 100 should return all matching events."""
    result = query_logs({"action": "login"}, source=source, limit=500)
    assert result["count"] == len(result["events"])  # no truncation


# --- correlate_causal_chain: query_hint relevance ----------------------------

from backend.orchestrator.agent.tools import correlate_causal_chain


def test_correlate_causal_chain_returns_chains(source):
    result = correlate_causal_chain(source=source)
    chains = result["causal_chains"]
    assert len(chains) >= 1
    for chain in chains:
        assert len(chain["steps"]) >= 2


def test_correlate_causal_chain_hint_promotes_relevant_chain(source):
    """When query_hint names an attack type, chains involving that type should
    be ranked first."""
    result_bf = correlate_causal_chain(query_hint="brute force login", source=source)
    chains_bf = result_bf["causal_chains"]
    if chains_bf:
        first_labels = {s["label"] for s in chains_bf[0]["steps"]}
        assert "brute_force" in first_labels or "credential_compromise" in first_labels

    # Without a hint, the result should be the same chains (just potentially
    # in a different order). Verify the hint doesn't drop chains.
    result_no_hint = correlate_causal_chain(source=source)
    assert len(result_bf["causal_chains"]) == len(result_no_hint["causal_chains"])


def test_correlate_causal_chain_hint_with_ip(source):
    """query_hint mentioning an IP should promote chains involving that IP."""
    # The compound chain uses 203.0.113.50 — use that IP so the hint matches.
    result = correlate_causal_chain(
        query_hint="attacks from 203.0.113.50", source=source
    )
    chains = result["causal_chains"]
    assert chains
    first_ips = {s.get("source_ip") for s in chains[0]["steps"]}
    assert "203.0.113.50" in first_ips


# --- linked compound chain: BF → LM via shared session_id -------------------

def test_correlate_causal_chain_links_bf_and_lm(source):
    """The compound scenario (CBF-* + CLM-*) shares session_id and source_ip,
    so the causal chain linker should produce a chain connecting them."""
    result = correlate_causal_chain(source=source)
    chains = result["causal_chains"]
    # There should be at least one chain that contains both brute_force and
    # lateral_movement steps (from the compound scenario).
    all_label_sets = [
        {s["label"] for s in c["steps"]} for c in chains
    ]
    has_bf_lm_chain = any(
        "brute_force" in labels and "lateral_movement" in labels
        for labels in all_label_sets
    )
    assert has_bf_lm_chain, (
        f"Expected a chain linking brute_force → lateral_movement, "
        f"got label sets: {all_label_sets}"
    )


def test_compound_chain_shares_session_and_ip(source):
    """Verify the compound chain's BF and LM incidents share linking attributes."""
    bf_matches = find_pattern("brute_force", source=source)["matches"]
    lm_matches = find_pattern("lateral_movement", source=source)["matches"]
    compound_bf = next(m for m in bf_matches if m["source_ip"] == "203.0.113.50")
    compound_lm = next(m for m in lm_matches if m["session_id"] == "sess_compound")
    # They share source_ip — the attacker's external IP.
    assert compound_bf["source_ip"] == compound_lm["source_ip"] == "203.0.113.50"
    # The BF success establishes session_id that the LM uses.
    assert compound_bf["session_id"] == compound_lm["session_id"] == "sess_compound"


# --- privilege_escalation: window_start / window_end -------------------------

def test_find_pattern_privilege_escalation_has_timestamps(source):
    """PE incidents must have window_start and window_end for causal linking."""
    matches = find_pattern("privilege_escalation", source=source)["matches"]
    assert len(matches) >= 1
    for m in matches:
        assert m["window_start"] is not None, "PE match missing window_start"
        assert m["window_end"] is not None, "PE match missing window_end"
        assert m["window_start"] <= m["window_end"]


def test_find_pattern_privilege_escalation_has_source_ip(source):
    """PE incidents must have source_ip extracted for causal linking."""
    matches = find_pattern("privilege_escalation", source=source)["matches"]
    assert len(matches) >= 1
    for m in matches:
        assert m["source_ip"] is not None, "PE match missing source_ip"
        assert m["source_ip"] != ""
