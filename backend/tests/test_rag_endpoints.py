"""Tests for the RAG policy store and its HTTP endpoints.

Uses a dummy embedder + the in-memory backend so CI needs neither
sentence-transformers nor a running Qdrant.
"""

from fastapi.testclient import TestClient

from backend.api.deps import get_policy_store
from backend.api.main import app
from backend.orchestrator.embedding_pipeline import (
    EventBatch,
    chunk_batch,
    embed_chunks,
)
from backend.rag.store import (
    InMemoryBackend,
    PolicyStore,
    chunk_playbook,
    parse_events_from_chunk,
    sanitize_user_id,
)


class DummyEmbedder:
    """Deterministic fake: vector = [len(text), line count]."""

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [[float(len(t)), float(t.count("\n") + 1)] for t in texts]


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


def client_with(store: PolicyStore) -> TestClient:
    app.dependency_overrides[get_policy_store] = lambda: store
    return TestClient(app)


# --- unit: helpers ---------------------------------------------------------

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


# --- store integration -----------------------------------------------------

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


# --- HTTP endpoints --------------------------------------------------------

def test_post_playbooks_endpoint():
    store = make_store()
    client = client_with(store)
    try:
        resp = client.post(
            "/api/playbooks",
            json={"name": "IR Playbook", "content": "# Intro\n\nDo the thing."},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert "IR Playbook" in body["message"]
    finally:
        app.dependency_overrides.clear()


def test_post_query_endpoint():
    store = make_store()
    store.ingest_log_records(
        embed_chunks(
            chunk_batch(EventBatch(events=[make_event(i) for i in range(2)])),
            DummyEmbedder(),
        )
    )
    client = client_with(store)
    try:
        resp = client.post("/api/query", json={"text": "show logins"})
        assert resp.status_code == 200
        body = resp.json()
        assert set(body) == {"summary", "matched_events", "playbook_section"}
        assert body["matched_events"][0]["user_id"] == "u0012"
        # response conforms to the typed MatchedEvent schema
        assert set(body["matched_events"][0]) == {
            "event_id", "timestamp", "source_ip", "user_id",
        }
    finally:
        app.dependency_overrides.clear()


def test_post_query_missing_text_is_422():
    client = client_with(make_store())
    try:
        resp = client.post("/api/query", json={})
        assert resp.status_code == 422
        assert "detail" in resp.json()
    finally:
        app.dependency_overrides.clear()
