"""
Retrieval Quality Test — Sprint 2, AI Orchestration
====================================================
this is here to test the current spec gap: test_rag_endpoints.py
covers MMR geometry and response shape, but nothing asserts that a real
query actually retrieves the *correct* playbook section. This module
does that: >=3 distinct, named queries, each with a documented expected
section, run through PolicyStore.retrieve_mmr against PLAYBOOK_COLLECTION,
asserting the expected section is present in the top-k results.

Uses a deterministic bag-of-words embedder instead of the real
sentence-transformers model so this test is fast, has zero network/model
dependency, and is not flaky in CI. Cosine similarity over word-overlap
vectors is enough to prove the retrieval *pipeline* (chunking -> embed ->
upsert -> search -> MMR rerank) routes a query to its matching section;
it is not meant to validate embedding-model quality.

If you'd rather run this against the real SentenceTransformerEmbedder,
swap FakeEmbedder for embedding_pipeline.SentenceTransformerEmbedder()
in the fixture below — everything else stays the same.
"""

from __future__ import annotations

import hashlib
import re

import pytest

from backend.orchestrator.rag_policy_store import (
    PLAYBOOK_COLLECTION,
    InMemoryBackend,
    PolicyStore,
)

# ---------------------------------------------------------------------------
# Deterministic fake embedder
# ---------------------------------------------------------------------------


class FakeEmbedder:
    """Order-independent bag-of-words embedder.

    Each word hashes to a bucket in a fixed-size vector; cosine similarity
    between two texts approximates their word overlap. Deterministic and
    dependency-free, which is what a retrieval *routing* test needs.
    """

    DIM = 128

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def _vec(self, text: str) -> list[float]:
        vec = [0.0] * self.DIM
        for word in re.findall(r"[a-z0-9]+", text.lower()):
            idx = int(hashlib.md5(word.encode()).hexdigest(), 16) % self.DIM
            vec[idx] += 1.0
        return vec


# ---------------------------------------------------------------------------
# Fixture corpus: 3 playbook sections with non-overlapping vocabularies
# ---------------------------------------------------------------------------

PLAYBOOK_CONTENT = """
# Brute Force Response

When repeated failed login attempts are observed from a single source_ip
against one or more user accounts, lock the account after the configured
threshold, block the source_ip at the perimeter firewall, and notify the
on-call SOC analyst. Review authentication logs for password spraying
patterns across multiple usernames.

# Privilege Escalation Response

When a user_id is observed invoking a role or permission change that
grants elevated access beyond their assigned group, revoke the granted
role immediately, snapshot the affected resource's ACL, and escalate to
the identity and access management team for a privileged-access review.

# Data Exfiltration Response

When a session shows abnormally large outbound transfer volume to an
external destination, or repeated download actions against sensitive
resources outside business hours, isolate the source host from the
network, preserve the session's packet capture, and notify the data loss
prevention team.
"""

# Spec requirement: >=3 distinct queries with documented expected sections.
RETRIEVAL_CASES = [
    pytest.param(
        "repeated failed login attempts from the same ip address",
        "Brute Force Response",
        id="brute_force_query",
    ),
    pytest.param(
        "user granted an elevated role outside their normal permission group",
        "Privilege Escalation Response",
        id="privilege_escalation_query",
    ),
    pytest.param(
        "large outbound data transfer to an external destination after hours",
        "Data Exfiltration Response",
        id="data_exfiltration_query",
    ),
]


@pytest.fixture
def playbook_store() -> PolicyStore:
    store = PolicyStore(embedder=FakeEmbedder(), backend=InMemoryBackend())
    store.ingest_playbook("incident-response-playbook", PLAYBOOK_CONTENT)
    return store


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("query, expected_section", RETRIEVAL_CASES)
def test_expected_section_in_top_k(
    playbook_store: PolicyStore, query: str, expected_section: str
) -> None:
    """The playbook chunk for the expected section must appear in top-k
    for a query that clearly targets that incident type."""
    top_k = 2
    results = playbook_store.retrieve_mmr(
        query,
        top_k=top_k,
        collection=PLAYBOOK_COLLECTION,
        lambda_mult=1.0,  # pure relevance: isolates retrieval quality from MMR diversity
    )

    assert results, f"no results returned for query: {query!r}"
    sections = [hit["payload"]["section"] for hit in results]
    assert expected_section in sections, (
        f"query {query!r} expected {expected_section!r} in top-{top_k}, "
        f"got {sections!r}"
    )


def test_expected_sections_are_distinct() -> None:
    """Sanity check on the fixture itself: the 3 documented expected
    sections must actually be 3 distinct sections, or this test suite
    isn't testing discrimination at all."""
    expected = {case.values[1] for case in RETRIEVAL_CASES}
    assert len(expected) == 3, f"expected 3 distinct sections, got {expected!r}"


def test_unrelated_query_does_not_retrieve_wrong_section_at_rank_one(
    playbook_store: PolicyStore,
) -> None:
    """A query strongly worded toward one incident type should not have an
    unrelated section beat it for the top rank."""
    results = playbook_store.retrieve_mmr(
        "password spraying attack many failed logins single ip",
        top_k=1,
        collection=PLAYBOOK_COLLECTION,
        lambda_mult=1.0,
    )
    assert results[0]["payload"]["section"] == "Brute Force Response"
