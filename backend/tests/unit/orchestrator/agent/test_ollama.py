"""Ollama tool-calling path tests. No real model: the client is mocked so we
verify the loop drives real tool execution and uses the model's narrative, and
that any failure falls back to the deterministic agent."""

import pytest

from backend.orchestrator.agent import TOOL_DEFINITIONS, run_agent
from backend.orchestrator.agent import ollama


# --- config / conversion --------------------------------------------------

def test_base_url_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ACIRO_LLM_ENDPOINT", raising=False)
    assert ollama.ollama_base_url() is None


def test_base_url_placeholder_is_disabled(monkeypatch):
    monkeypatch.setenv("ACIRO_LLM_ENDPOINT", "https://api.example.com/v1")
    assert ollama.ollama_base_url() is None


def test_base_url_normalises_suffixes(monkeypatch):
    monkeypatch.setenv("ACIRO_LLM_ENDPOINT", "http://localhost:11434/api/chat")
    assert ollama.ollama_base_url() == "http://localhost:11434"


def test_default_model(monkeypatch):
    monkeypatch.delenv("ACIRO_OLLAMA_MODEL", raising=False)
    assert ollama.ollama_model() == "llama3.1"


def test_to_ollama_tools_shape():
    tools = ollama.to_ollama_tools(TOOL_DEFINITIONS)
    assert {t["function"]["name"] for t in tools} == {
        "aggregate_logs", "query_logs", "find_pattern", "correlate_sequence",
        "correlate_causal_chain", "retrieve_playbook"
    }
    for tool in tools:
        assert tool["type"] == "function"
        assert tool["function"]["parameters"]["type"] == "object"


# --- tool-calling loop ----------------------------------------------------

class _FakeChat:
    """Scripts a sequence of /api/chat responses."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def __call__(self, messages, tools=None, **kwargs):
        self.calls.append(messages)
        return self._responses.pop(0)


def _tool_call(name, args):
    return {"message": {"role": "assistant",
                        "tool_calls": [{"function": {"name": name, "arguments": args}}]}}


def _final(content):
    return {"message": {"role": "assistant", "content": content}}


def test_ollama_drives_tool_calls_and_uses_narrative(monkeypatch, source):
    monkeypatch.setenv("ACIRO_LLM_ENDPOINT", "http://localhost:11434")
    fake = _FakeChat([
        _tool_call("find_pattern", {"pattern_type": "brute_force"}),
        _final("Ollama says: brute force detected, see BF-00."),
    ])
    monkeypatch.setattr(ollama, "chat", fake)

    result = run_agent("investigate suspicious logins", source=source)

    assert result.llm_used is True
    assert result.summary == "Ollama says: brute force detected, see BF-00."
    # The model's find_pattern call really executed against the corpus.
    assert result.matched_events
    assert all(e["event_id"].startswith("BF-") for e in result.matched_events)
    assert result.playbook_section.startswith("Section 3.3")
    assert len(fake.calls) == 2  # tool turn + final turn


def test_ollama_string_arguments_are_parsed(monkeypatch, source):
    monkeypatch.setenv("ACIRO_LLM_ENDPOINT", "http://localhost:11434")
    fake = _FakeChat([
        _tool_call("find_pattern", '{"pattern_type": "data_exfiltration"}'),
        _final("Exfiltration detected."),
    ])
    monkeypatch.setattr(ollama, "chat", fake)

    result = run_agent("any data theft?", source=source)
    assert result.summary == "Exfiltration detected."
    assert result.matched_events and result.matched_events[0]["event_id"].startswith("EX-")


def test_ollama_failure_falls_back_to_deterministic(monkeypatch, source):
    monkeypatch.setenv("ACIRO_LLM_ENDPOINT", "http://localhost:11434")

    def boom(*args, **kwargs):
        raise ConnectionError("ollama down")

    monkeypatch.setattr(ollama, "chat", boom)

    result = run_agent("any brute force attacks?", source=source)
    # Fell back: deterministic planner still detects and answers.
    assert result.llm_used is False
    assert "brute force" in result.summary.lower()
    assert result.matched_events


def test_deterministic_when_endpoint_unset(monkeypatch, source):
    monkeypatch.delenv("ACIRO_LLM_ENDPOINT", raising=False)
    result = run_agent("brute force?", source=source)
    assert result.llm_used is False


def test_ollama_gets_corpus_overview_as_context(monkeypatch, source):
    # The model must be grounded in the real findings so it cannot deny attacks.
    monkeypatch.setenv("ACIRO_LLM_ENDPOINT", "http://localhost:11434")
    fake = _FakeChat([_final("Nothing to report.")])
    monkeypatch.setattr(ollama, "chat", fake)

    run_agent("anything happen?", source=source)
    system_msgs = " ".join(
        m["content"] for m in fake.calls[0] if m["role"] == "system"
    )
    assert "ground truth" in system_msgs
    assert "brute force" in system_msgs  # the seeded corpus has one


def test_ollama_bias_note_enforced_even_if_model_omits_it(monkeypatch, source):
    monkeypatch.setenv("ACIRO_LLM_ENDPOINT", "http://localhost:11434")
    # Model answers a demographic query without mentioning the exclusion.
    fake = _FakeChat([_final("There was some login activity.")])
    monkeypatch.setattr(ollama, "chat", fake)

    result = run_agent("logins in the finance department?", source=source)
    assert "bias" in result.summary.lower()
