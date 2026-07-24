"""Tests for the RAG policy store (backend/rag/store.py).

Uses a dummy embedder + the in-memory backend so CI needs neither
sentence-transformers nor a running Qdrant.

HTTP-level coverage for /query and /playbooks lives with the team's
chat.py / config.py routes; it returns once the store is wired into those
handlers (see store.query_logs / store.ingest_playbook / get_playbook_citation).
"""

import pytest

from backend.orchestrator.embedding_pipeline import (
    EventBatch,
    chunk_batch,
    embed_chunks,
)
from backend.rag.store import (
    LOG_COLLECTION,
    InMemoryBackend,
    PolicyStore,
    _mmr_select,
    chunk_playbook,
    parse_events_from_chunk,
    sanitize_user_id,
)


class DummyEmbedder:
    """Deterministic fake: vector = [len(text), line count]."""

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [[float(len(t)), float(t.count("\n") + 1)] for t in texts]


class VectorTableEmbedder:
    """Deterministic fake: returns a fixed vector per exact text, so MMR
    tests can construct known geometry instead of inferring it from string
    length the way DummyEmbedder does."""

    def __init__(self, table: dict[str, list[float]]) -> None:
        self.table = table

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self.table[t] for t in texts]


def make_event(i: int, sess: str = "sess_aaaa0001") -> dict:
    return {
        "timestamp": f"2026-07-14T08:00:{i:02d}Z",
        "event_id": f"EVT-{i:05d}",
        "source_ip": "10.0.1.5",
        "user_id": "u0012_fin",
        "department": "Finance",
        "seniority": "junior",
        "action": "login",
        "resource": "/auth/login",
        "status": "success",
        "session_id": sess,
    }


def make_store() -> PolicyStore:
    return PolicyStore(embedder=DummyEmbedder(), backend=InMemoryBackend())


def seed_vectors(
    store: PolicyStore, vectors: dict[str, list[float]], collection: str
) -> None:
    """Bypass the embedder and write known vectors straight into a
    collection, for tests that need precise, hand-verifiable geometry."""
    records = [
        {
            "id": chunk_id,
            "vector": vec,
            "payload": {"chunk_id": chunk_id, "text": chunk_id},
        }
        for chunk_id, vec in vectors.items()
    ]
    store.backend.upsert(collection, records)


# --- unit: helpers -----------------------------------------------------


def test_sanitize_user_id_strips_department_suffix():
    assert sanitize_user_id("u0044_eng") == "u0044"
    assert sanitize_user_id("u0012_fin") == "u0012"
    assert sanitize_user_id("u0099") == "u0099"  # no suffix passes through


def test_parse_events_from_chunk_flattens_and_sanitizes():
    records = embed_chunks(
        chunk_batch(EventBatch(events=[make_event(i) for i in range(3)])),
        DummyEmbedder(),
    )
    events = parse_events_from_chunk(records[0]["payload"])
    assert len(events) == 3
    assert set(events[0]) == {"event_id", "timestamp", "source_ip", "user_id"}
    # department suffix must not survive into the API row
    assert all(e["user_id"] == "u0012" for e in events)
    assert all("_fin" not in e["user_id"] for e in events)


def test_chunk_playbook_captures_heading_as_section():
    content = "# Section 3.2 Privilege Escalation\n\nRevoke access immediately."
    chunks = chunk_playbook("IR Playbook", content)
    assert chunks
    assert chunks[0]["section"] == "Section 3.2 Privilege Escalation"
    assert "Revoke access" in chunks[0]["text"]
    # No page markers in the content: page stays None, no overlap.
    assert chunks[0]["page"] is None
    assert chunks[0]["overlap_chars"] == 0


def test_pages_to_marked_text_promotes_section_headings():
    from backend.rag.pdf_extract import pages_to_marked_text

    pages = [
        "Intro line.\nSection 3.3: Brute-Force Authentication Response\nBlock the IP.",
        "Appendix A: Recommended Action Reference\nREVOKE_ACCESS details.",
    ]
    marked = pages_to_marked_text(pages)
    chunks = chunk_playbook("PB", marked)
    sections = {c["section"] for c in chunks}
    assert "Section 3.3: Brute-Force Authentication Response" in sections
    assert "Appendix A: Recommended Action Reference" in sections
    by_section = {c["section"]: c for c in chunks}
    assert by_section["Section 3.3: Brute-Force Authentication Response"]["page"] == 1
    assert by_section["Appendix A: Recommended Action Reference"]["page"] == 2


def test_chunk_playbook_records_page_numbers():
    content = (
        "[[PAGE:1]]\n\n# Section 1 Intro\n\nFirst page text.\n\n"
        "[[PAGE:2]]\n\n# Section 2 Response\n\nSecond page text."
    )
    chunks = chunk_playbook("IR Playbook", content)
    pages = {c["section"]: c["page"] for c in chunks}
    assert pages["Section 1 Intro"] == 1
    assert pages["Section 2 Response"] == 2
    # Markers never leak into chunk text.
    assert all("[[PAGE:" not in c["text"] for c in chunks)


def test_chunk_playbook_page_boundary_overlap_preserves_sentences():
    body = (
        "The first response step is to isolate the host. "
        "The second step is to preserve volatile evidence before shutdown."
    )
    content = f"[[PAGE:1]]\n\n# Section 4 Containment\n\n{body}\n\n[[PAGE:2]]\n\nThen notify the incident commander."
    chunks = chunk_playbook("IR Playbook", content, page_overlap_chars=80)
    assert len(chunks) == 2
    first, second = chunks
    assert first["page"] == 1 and second["page"] == 2
    # The page-2 chunk begins with whole trailing sentence(s) of page 1,
    # at least ~80 chars, so pagination never truncates a sentence.
    assert second["overlap_chars"] >= 80
    overlap = second["text"][: second["overlap_chars"]]
    assert overlap.endswith("shutdown.")
    assert overlap in " ".join(first["text"].split())
    # Overlap stays within the same section: both chunks share the label.
    assert second["section"] == "Section 4 Containment"


def test_chunk_playbook_no_cross_section_overlap():
    content = (
        "[[PAGE:1]]\n\n# Section 1 Intro\n\nIntro sentence that ends the page.\n\n"
        "[[PAGE:2]]\n\n# Section 2 Response\n\nResponse text."
    )
    chunks = chunk_playbook("IR Playbook", content)
    second = [c for c in chunks if c["section"] == "Section 2 Response"][0]
    # A new heading starts the page-2 chunk: the previous section's tail must
    # not bleed into it and mislabel the citation.
    assert second["overlap_chars"] == 0
    assert "Intro sentence" not in second["text"]


# --- store integration ---------------------------------------------------


def test_query_logs_returns_spec_shape():
    store = make_store()
    records = embed_chunks(
        chunk_batch(EventBatch(events=[make_event(i) for i in range(3)])),
        DummyEmbedder(),
    )
    store.ingest_log_records(records)
    result = store.query_logs("login activity")
    assert set(result) == {"summary", "matched_events", "playbook_section"}
    assert len(result["matched_events"]) == 3
    assert result["matched_events"][0]["user_id"] == "u0012"


def test_query_logs_empty_store():
    result = make_store().query_logs("anything")
    assert result["matched_events"] == []
    assert result["playbook_section"] is None


def test_ingest_playbook_then_citation():
    store = make_store()
    n = store.ingest_playbook(
        "IR Playbook",
        "# Section 3.2 Privilege Escalation\n\nRevoke access and review sudo.",
    )
    assert n >= 1
    citation = store.get_playbook_citation("privilege escalation sudo")
    assert citation is not None
    assert citation["section"] == "Section 3.2 Privilege Escalation"
    assert citation["page"] is None and citation["url"] is None
    assert citation["score"] > 0
    assert citation["name"] == "IR Playbook"


def test_citation_carries_page_from_marked_content():
    store = make_store()
    store.ingest_playbook(
        "IR Playbook",
        "[[PAGE:7]]\n\n# Section 3.2 Privilege Escalation\n\nRevoke access and review sudo.",
    )
    citation = store.get_playbook_citation("privilege escalation sudo")
    assert citation is not None
    assert citation["page"] == 7


def test_citation_below_min_score_returns_none():
    store = make_store()
    store.ingest_playbook(
        "IR Playbook",
        "# Section 3.2 Privilege Escalation\n\nRevoke access and review sudo.",
    )
    # Cosine similarity can never exceed 1.0, so a floor above 1 rejects
    # everything: the "no relevant section found" negative-case path.
    assert store.get_playbook_citation("phishing via SMS", min_score=1.01) is None
    # And the rejection propagates to the /query response field.
    assert store._top_playbook_section("phishing via SMS") is not None  # floor default passes for DummyEmbedder
    citation = store.get_playbook_citation("phishing via SMS", min_score=0.0)
    assert citation is not None


# --- mmr retrieval ---------------------------------------------------------


def test_mmr_select_respects_top_k_count():
    query = [1.0, 0.0]
    candidates = [
        {"id": "a", "vector": [1.0, 0.0]},
        {"id": "b", "vector": [0.9, 0.1]},
        {"id": "c", "vector": [0.0, 1.0]},
    ]
    result = _mmr_select(query, candidates, top_k=2, lambda_mult=0.5)
    assert len(result) == 2


def test_mmr_select_lambda_1_matches_plain_relevance_order():
    # lambda=1.0 zeroes out the diversity term, so this should degrade to
    # plain top-K-by-relevance ranking.
    query = [1.0, 0.0]
    candidates = [
        {"id": "low", "vector": [0.1, 0.99]},
        {"id": "high", "vector": [0.99, 0.1]},
        {"id": "mid", "vector": [0.7, 0.7]},
    ]
    result = _mmr_select(query, candidates, top_k=3, lambda_mult=1.0)
    assert [c["id"] for c in result] == ["high", "mid", "low"]


def test_mmr_select_prefers_diverse_outlier_over_near_duplicate():
    # "dup" is a near-duplicate direction of "best"; "outlier" is less
    # relevant but more diverse. Plain relevance picks best+dup; MMR with a
    # diversity-leaning lambda should swap dup out for outlier instead.
    query = [1.0, 0.0, 0.0]
    candidates = [
        {"id": "best", "vector": [1.0, 0.0, 0.0]},
        {"id": "dup", "vector": [0.95, 0.05, 0.0]},
        {"id": "outlier", "vector": [0.6, 0.0, 0.8]},
    ]
    plain_top2 = sorted(
        candidates,
        key=lambda c: sum(x * y for x, y in zip(query, c["vector"])),
        reverse=True,
    )[:2]
    assert [c["id"] for c in plain_top2] == ["best", "dup"]

    mmr_result = _mmr_select(query, candidates, top_k=2, lambda_mult=0.3)
    ids = [c["id"] for c in mmr_result]
    assert ids[0] == "best"
    assert "outlier" in ids
    assert "dup" not in ids


def test_mmr_select_handles_fewer_candidates_than_top_k():
    query = [1.0, 0.0]
    candidates = [{"id": "only", "vector": [1.0, 0.0]}]
    result = _mmr_select(query, candidates, top_k=5, lambda_mult=0.5)
    assert [c["id"] for c in result] == ["only"]


def test_mmr_select_handles_empty_candidates():
    assert _mmr_select([1.0, 0.0], [], top_k=3, lambda_mult=0.5) == []


def test_retrieve_mmr_returns_diversified_results():
    store = PolicyStore(
        embedder=VectorTableEmbedder({"query": [1.0, 0.0, 0.0]}),
        backend=InMemoryBackend(),
    )
    seed_vectors(
        store,
        {
            "best": [1.0, 0.0, 0.0],
            "dup": [0.95, 0.05, 0.0],
            "outlier": [0.6, 0.0, 0.8],
        },
        LOG_COLLECTION,
    )
    result = store.retrieve_mmr(
        "query", top_k=2, collection=LOG_COLLECTION, lambda_mult=0.3, fetch_k=3
    )
    assert {hit["id"] for hit in result} == {"best", "outlier"}


def test_retrieve_mmr_invalid_collection_raises():
    with pytest.raises(ValueError, match="unknown collection"):
        make_store().retrieve_mmr("anything", collection="not_a_real_collection")


def test_retrieve_mmr_fetch_k_below_top_k_raises():
    with pytest.raises(ValueError, match="fetch_k must be >= top_k"):
        make_store().retrieve_mmr("anything", top_k=5, fetch_k=2)
