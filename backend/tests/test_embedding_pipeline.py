"""Tests for the orchestrator embedding pipeline.

Uses a dummy embedder so CI never needs to download sentence-transformers.
"""

import json

import pytest

from backend.orchestrator.embedding_pipeline import (
    BIAS_PROTECTED_FIELDS,
    EventBatch,
    chunk_batch,
    embed_chunks,
    load_batches,
    render_event,
    run,
)


class DummyEmbedder:
    """Deterministic fake: vector = [len(text), line count]."""

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [[float(len(t)), float(t.count("\n") + 1)] for t in texts]


def make_event(i: int, sess: str = "sess_aaaa0001", action: str = "login",
               status: str = "success", source_ip: str = "10.0.1.5") -> dict:
    return {
        "timestamp": f"2026-07-14T08:00:{i:02d}Z",
        "event_id": f"EVT-{i:05d}",
        "source_ip": source_ip,
        "user_id": "u0012_fin",
        "department": "Finance",
        "seniority": "junior",
        "action": action,
        "resource": "/auth/login",
        "status": status,
        "session_id": sess,
    }


def test_render_event_excludes_bias_protected_fields():
    text = render_event(make_event(1))
    assert "Finance" not in text
    assert "junior" not in text
    assert "u0012_fin" in text
    assert "10.0.1.5" in text


def test_chunks_group_by_session():
    events = [make_event(i, sess="sess_aaaa0001") for i in range(3)]
    events += [make_event(i + 10, sess="sess_bbbb0002") for i in range(2)]
    chunks = chunk_batch(EventBatch(events=events))
    assert len(chunks) == 2
    sizes = sorted(len(c.events) for c in chunks)
    assert sizes == [2, 3]


def test_sessionless_events_group_by_source_ip():
    events = [make_event(i, sess="-", status="failure", source_ip="185.44.12.3")
              for i in range(4)]
    events += [make_event(i + 10, sess="-", status="failure",
                          source_ip="203.0.113.9") for i in range(4)]
    chunks = chunk_batch(EventBatch(events=events))
    assert len(chunks) == 2
    for c in chunks:
        assert len(c.metadata["source_ips"]) == 1


def test_long_sessions_split_into_overlapping_windows():
    events = [make_event(i) for i in range(30)]
    chunks = chunk_batch(EventBatch(events=events), max_events=10, overlap=2)
    assert all(len(c.events) <= 10 for c in chunks)
    # Adjacent windows share `overlap` events.
    first_ids = [e["event_id"] for e in chunks[0].events]
    second_ids = [e["event_id"] for e in chunks[1].events]
    assert first_ids[-2:] == second_ids[:2]
    # Every event lands in at least one chunk.
    covered = {e["event_id"] for c in chunks for e in c.events}
    assert covered == {e["event_id"] for e in events}


def test_overlap_must_be_smaller_than_max_events():
    with pytest.raises(ValueError):
        chunk_batch(EventBatch(events=[make_event(1)]), max_events=4, overlap=4)


def test_metadata_keeps_bias_fields_out_of_text():
    chunks = chunk_batch(EventBatch(events=[make_event(1)]))
    meta = chunks[0].metadata
    for f in BIAS_PROTECTED_FIELDS:
        assert f in meta["bias_protected"]
    assert meta["bias_protected"]["department"] == ["Finance"]
    assert meta["time_start"] <= meta["time_end"]


def test_embed_chunks_returns_qdrant_records():
    chunks = chunk_batch(EventBatch(events=[make_event(i) for i in range(3)]))
    records = embed_chunks(chunks, DummyEmbedder())
    assert len(records) == 1
    rec = records[0]
    assert set(rec) == {"id", "vector", "payload"}
    assert rec["vector"] == [float(len(chunks[0].text)), 3.0]
    assert rec["payload"]["event_ids"] == [f"EVT-{i:05d}" for i in range(3)]


def test_record_ids_are_deterministic():
    chunks = chunk_batch(EventBatch(events=[make_event(1)]))
    a = embed_chunks(chunks, DummyEmbedder())[0]["id"]
    b = embed_chunks(chunks, DummyEmbedder())[0]["id"]
    assert a == b


def test_load_jsonl_and_corpus_instance(tmp_path):
    # Chaos Engine style: logs.jsonl
    logs = tmp_path / "logs.jsonl"
    logs.write_text(
        "\n".join(json.dumps(make_event(i)) for i in range(2)), encoding="utf-8"
    )
    (batch,) = load_batches(logs)
    assert len(batch.events) == 2
    assert batch.instance_id is None

    # build_corpus.py style: instance file in a corpus dir
    corpus = tmp_path / "corpus" / "brute_force"
    corpus.mkdir(parents=True)
    instance = {
        "instance_id": "BF-001",
        "label": "brute_force",
        "events": [make_event(5)],
    }
    (corpus / "BF-001.json").write_text(json.dumps(instance), encoding="utf-8")
    (tmp_path / "corpus" / "corpus_index.json").write_text("[]", encoding="utf-8")

    (batch,) = load_batches(tmp_path / "corpus")
    assert batch.instance_id == "BF-001"
    assert batch.label == "brute_force"


def test_run_end_to_end(tmp_path):
    logs = tmp_path / "logs.jsonl"
    logs.write_text(
        "\n".join(json.dumps(make_event(i)) for i in range(5)), encoding="utf-8"
    )
    records = run(logs, embedder=DummyEmbedder())
    assert len(records) == 1
    assert records[0]["payload"]["session_id"] == "sess_aaaa0001"
