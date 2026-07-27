"""RAG citation wiring in build_reasoning_trace (SPEC items 2.1 / 2.5 / 4.1).

With a policy store registered, traces cite the retrieved playbook section
(with page and similarity score). Without one, or when retrieval rejects or
errors, the deterministic fallback keeps detection working unchanged.
"""

import pytest

from backend.orchestrator import reasoning_trace
from backend.orchestrator.detectors.privilege_escalation import Detection
from backend.orchestrator.reasoning_trace import (
    RETRIEVAL_QUERIES,
    build_reasoning_trace,
    build_retrieval_query,
)


@pytest.fixture(autouse=True)
def _reset_store():
    yield
    reasoning_trace.set_policy_store(None)


def make_detection() -> Detection:
    return Detection(
        user_id="u0012",
        session_id="sess_bf01",
        triggering_event_ids=["ATK-00001", "ATK-00002"],
        confidence=0.95,
        source_ip="203.0.113.7",
    )


class FakeStore:
    def __init__(self, citation):
        self.citation = citation
        self.queries: list[str] = []

    def get_playbook_citation(self, query):
        self.queries.append(query)
        return self.citation


class ExplodingStore:
    def get_playbook_citation(self, query):
        raise RuntimeError("vector store down")


def test_trace_uses_retrieved_citation():
    store = FakeStore(
        {
            "section": "Section 3.3 Brute-Force Authentication Response",
            "title": "Section 3.3 Brute-Force Authentication Response",
            "page": 12,
            "url": None,
            "score": 0.83,
            "chunk_id": "playbook:Federal Playbook:4",
            "name": "Federal Playbook",
            "text": "Block the source IP...",
        }
    )
    reasoning_trace.set_policy_store(store)
    rt = build_reasoning_trace(make_detection(), "brute_force_authentication", [])
    assert rt.playbook_section == "Section 3.3 Brute-Force Authentication Response"
    assert rt.playbook_page == 12
    assert rt.retrieval_score == 0.83
    assert rt.playbook_source == "Federal Playbook"
    # The NL query the orchestrator constructed is recorded on the trace and
    # was what the store actually received.
    assert rt.retrieval_query == build_retrieval_query("brute_force_authentication")
    assert store.queries == [rt.retrieval_query]


def test_trace_falls_back_without_store():
    reasoning_trace.set_policy_store(None)
    rt = build_reasoning_trace(make_detection(), "brute_force_authentication", [])
    assert rt.playbook_section == "Section 3.3: Brute-Force Authentication Response"
    assert rt.playbook_page is None
    assert rt.retrieval_score is None


def test_trace_falls_back_when_retrieval_rejected():
    # get_playbook_citation returns None below the similarity floor: the trace
    # must fall back rather than cite a fabricated section.
    reasoning_trace.set_policy_store(FakeStore(None))
    rt = build_reasoning_trace(make_detection(), "data_exfiltration", [])
    assert rt.playbook_section == "Section 3.4: Data Exfiltration Response"
    assert rt.retrieval_score is None


def test_trace_survives_store_errors():
    reasoning_trace.set_policy_store(ExplodingStore())
    rt = build_reasoning_trace(make_detection(), "lateral_movement", [])
    assert rt.playbook_section == "Section 3.1: Lateral Movement Response"
    assert rt.retrieval_score is None


def test_retrieval_queries_cover_all_attack_types_and_stay_technical():
    protected = {"department", "seniority", "job_title", "location", "nationality"}
    assert set(RETRIEVAL_QUERIES) == {
        "privilege_escalation",
        "lateral_movement",
        "brute_force_authentication",
        "data_exfiltration",
    }
    for query in RETRIEVAL_QUERIES.values():
        assert not protected & set(query.lower().split())
