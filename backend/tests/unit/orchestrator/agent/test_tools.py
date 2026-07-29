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
    assert result["count"] == 5
    assert all(e["event_id"].startswith("LM-") for e in result["events"])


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
    # login: BN-1 + 10 brute-force failures + BF-OK = 12 events
    assert top["value"] == "login"
    assert top["count"] == 12
    assert result["total_events_scanned"] == 30


def test_aggregate_logs_filters_before_grouping(source):
    # Only the 10 brute-force failed logins pass the filter; all share one IP.
    result = aggregate_logs(
        "source_ip", filters={"status": "failure", "action": "login"}, source=source
    )
    assert result["total_events_scanned"] == 10
    assert len(result["groups"]) == 1
    assert result["groups"][0] == {"value": "203.0.113.9", "count": 10}
    assert result["filters_applied"] == {"status": "failure", "action": "login"}


def test_aggregate_logs_metric_distinct_users(source):
    # 10.0.1.10 is used by BN-1 (u0044), BN-2 (u0032), PE-1/PE-2 (upe) → 3 distinct
    result = aggregate_logs("source_ip", metric="distinct_users", source=source)
    assert result["metric"] == "distinct_users"
    top = result["groups"][0]
    assert top["value"] == "10.0.1.10"
    assert top["count"] == 3


def test_aggregate_logs_metric_distinct_ips(source):
    # login events come from 10.0.1.10 (BN-1) and 203.0.113.9 (BF-*) → 2 distinct IPs
    result = aggregate_logs("action", metric="distinct_ips", source=source)
    assert result["metric"] == "distinct_ips"
    login_group = next(g for g in result["groups"] if g["value"] == "login")
    assert login_group["count"] == 2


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
    assert len(matches) == 1
    assert matches[0]["source_ip"] == "203.0.113.9"
    assert matches[0]["recommended_action"] == "BLOCK_IP"
    assert matches[0]["count"] >= 10


def test_find_pattern_privilege_escalation(source):
    matches = find_pattern("privilege_escalation", source=source)["matches"]
    assert len(matches) == 1
    assert matches[0]["session_id"] == "sess_pe"
    assert matches[0]["recommended_action"] == "REVOKE_ACCESS"


def test_find_pattern_lateral_movement(source):
    matches = find_pattern("lateral_movement", source=source)["matches"]
    assert len(matches) == 1
    assert matches[0]["count"] == 5
    assert matches[0]["recommended_action"] == "ESCALATE_TO_HUMAN"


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
