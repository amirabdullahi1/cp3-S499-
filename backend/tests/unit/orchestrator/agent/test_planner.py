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
