"""Planner tests (SRS 2.4, Appendix B.1): query -> {tool_calls, reasoning}."""

from backend.orchestrator.agent import plan_query


def _tools(plan):
    return [c["tool"] for c in plan["tool_calls"]]


def test_plan_shape_matches_template_contract():
    plan = plan_query("show me failed logins from 203.0.113.9")
    assert set(plan) == {"tool_calls", "reasoning", "demographic_fields_ignored"}
    assert isinstance(plan["tool_calls"], list)
    assert plan["reasoning"]


def test_tier1_lookup_extracts_technical_filters():
    plan = plan_query("failed login attempts from 203.0.113.9 for user u0044")
    args = plan["tool_calls"][0]["args"]["filters"]
    assert args["source_ip"] == "203.0.113.9"
    assert args["user_id"] == "u0044"
    assert args["action"] == "login"
    assert args["status"] == "failure"


def test_tier2_pattern_query_plans_find_pattern_and_playbook():
    plan = plan_query("is there any brute force activity?")
    tools = _tools(plan)
    assert "find_pattern" in tools
    assert "retrieve_playbook" in tools
    fp = next(c for c in plan["tool_calls"] if c["tool"] == "find_pattern")
    assert fp["args"]["pattern_type"] == "brute_force"


def test_multiple_patterns_plan_multiple_classifiers():
    plan = plan_query("check for sudo escalation and data exfiltration downloads")
    patterns = {
        c["args"]["pattern_type"]
        for c in plan["tool_calls"] if c["tool"] == "find_pattern"
    }
    assert "privilege_escalation" in patterns
    assert "data_exfiltration" in patterns


def test_demographic_terms_are_recorded_not_planned():
    plan = plan_query("login activity in the finance department")
    assert "department" in plan["demographic_fields_ignored"]
    # No filter should carry a demographic field.
    for call in plan["tool_calls"]:
        assert "department" not in call["args"].get("filters", {})


def test_always_plans_query_logs_first():
    assert plan_query("anything at all")["tool_calls"][0]["tool"] == "query_logs"


# --- user_id regex: department-suffixed IDs -----------------------------------

def test_user_id_with_department_suffix_extracted():
    """The planner must extract 'u0117_eng' as a user_id filter, not just 'u0117'."""
    plan = plan_query("show me activity for user u0117_eng")
    filters = plan["tool_calls"][0]["args"]["filters"]
    assert filters["user_id"] == "u0117_eng"


def test_user_id_bare_stem_still_extracted():
    plan = plan_query("what did u0044 do?")
    filters = plan["tool_calls"][0]["args"]["filters"]
    assert filters["user_id"] == "u0044"


# --- limit elevation for filtered queries ------------------------------------

def test_filtered_query_raises_limit():
    """Filtered queries should request more than the default 100 events."""
    plan = plan_query("show me all login events from 10.0.1.5")
    ql = plan["tool_calls"][0]
    assert ql["tool"] == "query_logs"
    assert ql["args"].get("limit", 100) > 100


def test_recency_query_uses_small_limit_and_desc_sort():
    """Recency queries without filters should use a small limit and desc sort."""
    plan = plan_query("what is the most recent event?")
    ql = plan["tool_calls"][0]
    assert ql["args"]["sort"] == "desc"
    assert ql["args"]["limit"] == 5


def test_recency_query_with_filters_gets_desc_sort_and_raised_limit():
    plan = plan_query("most recent login for u0044_eng")
    ql = plan["tool_calls"][0]
    assert ql["args"]["sort"] == "desc"
    # Filtered recency: gets the raised limit from the filter path
    assert ql["args"].get("limit", 100) >= 100
