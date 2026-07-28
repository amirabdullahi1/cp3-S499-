"""Unit tests for Tier 3 causal correlation (SRS 4.3 / verification item 4.3).

Tests cover:
- correlate_causal_chain() produces correct step structure
- BF incidents are split into brute_force + credential_compromise steps
- Post-compromise sensitive access is discovered in the compromised session
- Fallback 2-step chain when no downstream activity exists
- Empty chain returned for benign-only corpus
- is_tier3_query() trigger logic (AND gate, not OR)
- plan_query() routes Tier 3 queries to correlate_causal_chain
- plan_query() does NOT route single-clause Tier 2 queries to Tier 3
- link_to_next is set on all non-final steps
- run_agent() returns chain field with >= 2 steps on compound corpus
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.orchestrator.agent.planner import is_tier3_query, plan_query
from backend.orchestrator.agent.tools import InMemoryLogSource, correlate_causal_chain
from backend.orchestrator.agent.runner import run_agent

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_T0 = datetime(2026, 7, 14, 9, 0, 0, tzinfo=timezone.utc)
_EXT_IP = "192.0.2.10"
_INT_IP = "10.0.1.42"
_SESSION_BF = "sess_bf000001"
_USER = "u0042_fin"


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _bf_failures(n: int = 12) -> list[dict]:
    return [
        {
            "event_id": f"ATK-{i:05d}",
            "timestamp": _ts(_T0 + timedelta(seconds=i * 15)),
            "source_ip": _EXT_IP,
            "user_id": _USER,
            "department": "Finance",
            "seniority": "mid",
            "action": "login",
            "resource": "/auth/login",
            "status": "failure",
            "session_id": "-",
        }
        for i in range(1, n + 1)
    ]


def _bf_success() -> dict:
    return {
        "event_id": "ATK-00013",
        "timestamp": _ts(_T0 + timedelta(seconds=12 * 15 + 10)),
        "source_ip": _EXT_IP,
        "user_id": _USER,
        "department": "Finance",
        "seniority": "mid",
        "action": "login",
        "resource": "/auth/login",
        "status": "success",
        "session_id": _SESSION_BF,
    }


def _post_compromise_events() -> list[dict]:
    base = _T0 + timedelta(seconds=12 * 15 + 10)
    return [
        {
            "event_id": "ATK-00014",
            "timestamp": _ts(base + timedelta(minutes=2)),
            "source_ip": _EXT_IP,
            "user_id": _USER,
            "department": "Finance",
            "seniority": "mid",
            "action": "file_download",
            "resource": "/data/fin/q3_report.xlsx",
            "status": "success",
            "session_id": _SESSION_BF,
        },
        {
            "event_id": "ATK-00015",
            "timestamp": _ts(base + timedelta(minutes=5)),
            "source_ip": _EXT_IP,
            "user_id": _USER,
            "department": "Finance",
            "seniority": "mid",
            "action": "sudo_exec",
            "resource": "/usr/sbin/useradd",
            "status": "success",
            "session_id": _SESSION_BF,
        },
    ]


def _benign_events(n: int = 50) -> list[dict]:
    return [
        {
            "event_id": f"EVT-{i:05d}",
            "timestamp": _ts(_T0 + timedelta(minutes=i)),
            "source_ip": _INT_IP,
            "user_id": f"u{i:04d}_eng",
            "department": "Engineering",
            "seniority": "mid",
            "action": "file_access",
            "resource": "/data/eng/source.zip",
            "status": "success",
            "session_id": f"sess_{i:08x}",
        }
        for i in range(1, n + 1)
    ]


# ---------------------------------------------------------------------------
# is_tier3_query tests
# ---------------------------------------------------------------------------

class TestIsTier3Query:
    def test_demo_query_detected(self):
        q = "Did the successful login follow a brute-force, and did that user then access sensitive files?"
        assert is_tier3_query(q) is True

    def test_causal_and_sequence_both_required(self):
        # Has causal connective but no sequence marker → NOT Tier 3
        assert is_tier3_query("Did the brute force follow the lateral movement?") is False

    def test_single_clause_tier2_not_routed(self):
        assert is_tier3_query("Did the brute force succeed?") is False
        assert is_tier3_query("Were there any privilege escalation events?") is False
        assert is_tier3_query("Show me failed logins from 192.0.2.10") is False

    def test_subsequent_marker(self):
        assert is_tier3_query("Did the lateral movement lead to privilege escalation subsequently?") is True

    def test_and_did_that_user_marker(self):
        assert is_tier3_query("Did the login follow a credential stuffing attack, and did that user access sensitive files?") is True


# ---------------------------------------------------------------------------
# plan_query Tier 3 routing tests
# ---------------------------------------------------------------------------

class TestPlanQueryTier3:
    def test_tier3_query_uses_correlate(self):
        plan = plan_query(
            "Did the successful login follow a brute-force, and did that user then access sensitive files?"
        )
        tools = [c["tool"] for c in plan["tool_calls"]]
        assert "correlate_causal_chain" in tools

    def test_tier3_query_skips_find_pattern(self):
        plan = plan_query(
            "Did the successful login follow a brute-force, and did that user then access sensitive files?"
        )
        tools = [c["tool"] for c in plan["tool_calls"]]
        assert "find_pattern" not in tools

    def test_non_tier3_query_uses_find_pattern(self):
        plan = plan_query("Were there any brute force attacks?")
        tools = [c["tool"] for c in plan["tool_calls"]]
        assert "find_pattern" in tools
        assert "correlate_causal_chain" not in tools


# ---------------------------------------------------------------------------
# correlate_causal_chain tool tests
# ---------------------------------------------------------------------------

class TestCorrelateCausalChain:
    def _source(self, events: list[dict]) -> InMemoryLogSource:
        return InMemoryLogSource(events)

    def test_full_3step_chain(self):
        events = _bf_failures() + [_bf_success()] + _post_compromise_events() + _benign_events(20)
        result = correlate_causal_chain(source=self._source(events))
        chains = result.get("causal_chains", [])
        assert chains, "Expected at least one causal chain"
        best = max(chains, key=lambda c: len(c["steps"]))
        labels = [s["label"] for s in best["steps"]]
        assert "brute_force" in labels
        assert "credential_compromise" in labels
        assert "sensitive_access" in labels
        assert len(best["steps"]) >= 3

    def test_2step_chain_bf_only(self):
        events = _bf_failures() + [_bf_success()] + _benign_events(20)
        result = correlate_causal_chain(source=self._source(events))
        chains = result.get("causal_chains", [])
        assert chains, "Expected at least one causal chain (BF fallback)"
        best = max(chains, key=lambda c: len(c["steps"]))
        labels = [s["label"] for s in best["steps"]]
        assert "brute_force" in labels
        assert "credential_compromise" in labels
        assert len(best["steps"]) >= 2

    def test_no_chain_returns_empty(self):
        events = _benign_events(50)
        result = correlate_causal_chain(source=self._source(events))
        chains = result.get("causal_chains", [])
        assert chains == [], f"Expected empty chain for benign corpus, got {chains}"

    def test_each_step_has_required_fields(self):
        events = _bf_failures() + [_bf_success()] + _post_compromise_events() + _benign_events(20)
        result = correlate_causal_chain(source=self._source(events))
        chains = result.get("causal_chains", [])
        assert chains
        for step in chains[0]["steps"]:
            assert "label" in step, "step missing label"
            assert "event_ids" in step, "step missing event_ids"
            assert isinstance(step["event_ids"], list), "event_ids must be a list"
            assert len(step["event_ids"]) > 0, "event_ids must be non-empty"
            assert "action_summary" in step, "step missing action_summary"

    def test_link_to_next_set_on_non_final_steps(self):
        events = _bf_failures() + [_bf_success()] + _post_compromise_events() + _benign_events(20)
        result = correlate_causal_chain(source=self._source(events))
        chains = result.get("causal_chains", [])
        assert chains
        steps = chains[0]["steps"]
        assert len(steps) >= 2
        for step in steps[:-1]:
            assert step.get("link_to_next") is not None, (
                f"Non-final step '{step['label']}' missing link_to_next"
            )
        assert steps[-1].get("link_to_next") is None

    def test_event_ids_are_nonempty_strings(self):
        events = _bf_failures() + [_bf_success()] + _benign_events(20)
        result = correlate_causal_chain(source=self._source(events))
        chains = result.get("causal_chains", [])
        assert chains
        for step in chains[0]["steps"]:
            for eid in step["event_ids"]:
                assert isinstance(eid, str) and eid, f"Invalid event_id: {eid!r}"


# ---------------------------------------------------------------------------
# run_agent integration test
# ---------------------------------------------------------------------------

class TestRunAgentChainField:
    def test_chain_field_present_and_populated(self):
        events = _bf_failures() + [_bf_success()] + _post_compromise_events() + _benign_events(50)
        source = InMemoryLogSource(events)
        result = run_agent(
            "Did the successful login follow a brute-force, and did that user then access sensitive files?",
            source=source,
        )
        assert hasattr(result, "chain"), "AgentResult missing chain field"
        assert isinstance(result.chain, list), "chain must be a list"
        assert len(result.chain) >= 2, f"Expected >= 2 chain steps, got {len(result.chain)}"
        for step in result.chain:
            assert isinstance(step, dict)
            assert step.get("event_ids"), f"Step {step.get('label')} has empty event_ids"
