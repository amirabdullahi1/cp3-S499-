"""Tool-layer tests (SRS 2.4): the four tools + their schemas + bias barrier."""

from backend.orchestrator.agent import (
    TOOL_DEFINITIONS,
    correlate_sequence,
    find_pattern,
    query_logs,
    retrieve_playbook,
)
from backend.orchestrator.agent.tools import matched_event, sanitize_user_id

# --- tool schemas ---------------------------------------------------------

def test_tool_definitions_cover_the_four_spec_tools():
    names = {t["name"] for t in TOOL_DEFINITIONS}
    assert names == {
        "query_logs", "find_pattern", "correlate_sequence",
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
