"""
ACIRO RAG Policy Store — Sprint 2, AI Orchestration
===================================================
The retrieval/ingest layer that sits behind the AI-orchestration HTTP
endpoints. It owns two vector collections:

  - LOG_COLLECTION       log-session chunks (built by embedding_pipeline.py),
                         searched by  POST /query
  - PLAYBOOK_COLLECTION  security-playbook chunks (ingested by POST /playbooks),
                         cited by GET /incidents/{id}/trace

Backend selection is by environment:
  - QDRANT_URL set  -> a real Qdrant server (qdrant-client, lazily imported)
  - otherwise       -> an in-process cosine store, so the endpoints work in
                       dev/CI with no external service.

Bias note: user_id values carry a `_{dept}` suffix (e.g. u0044_eng) that is a
department proxy. sanitize_user_id() strips it before any value crosses the API
boundary, per the Bias Proxy List (FR-BF-02).
"""

from __future__ import annotations

import math
import os
import re
import uuid
from typing import Any, Protocol

LOG_COLLECTION = "aciro_logs"
PLAYBOOK_COLLECTION = "aciro_playbooks"

# Cosine-similarity floor below which a playbook retrieval is rejected as "no
# relevant section found" instead of citing the nearest (wrong) chunk. Override
# with ACIRO_RAG_MIN_SCORE; tune against the negative-case demo (a query for an
# attack the playbook does not cover must score below this). 0.45 was set from
# measured MiniLM score distributions over the ACIRO playbook: on-scope attack
# queries score 0.63-0.70, while the worst off-scope query ("SQL injection
# attempt on the login form", which shares login vocabulary with section 3.3)
# scores 0.40 — the original 0.30 floor let it through.
_DEFAULT_MIN_SCORE = 0.45


def _min_score_default() -> float:
    try:
        return float(os.environ.get("ACIRO_RAG_MIN_SCORE", _DEFAULT_MIN_SCORE))
    except ValueError:
        return _DEFAULT_MIN_SCORE

# Stable namespace so the same chunk always maps to the same point id.
_ID_NAMESPACE = uuid.UUID("c1f0a7d4-2b6e-4e7a-9c3d-8f5a1b2c3d4e")

# Column order produced by embedding_pipeline.render_event(). Kept in sync so a
# stored log chunk's text can be flattened back into individual events.
_EVENT_COLUMNS = [
    "timestamp",
    "event_id",
    "source_ip",
    "user_id",
    "action",
    "resource",
    "status",
]


class Embedder(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]: ...


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def sanitize_user_id(user_id: str) -> str:
    """Strip the `_{dept}` suffix so department never leaks via the API.

    'u0044_eng' -> 'u0044'. Values without a suffix pass through unchanged.
    """
    return user_id.split("_", 1)[0] if "_" in user_id else user_id


def parse_events_from_chunk(payload: dict[str, Any]) -> list[dict[str, str]]:
    """Flatten a log chunk's rendered text into per-event rows shaped for
    QueryResponse.matched_events: {event_id, timestamp, source_ip, user_id}."""
    events: list[dict[str, str]] = []
    for line in payload.get("text", "").splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < len(_EVENT_COLUMNS):
            continue
        row = dict(zip(_EVENT_COLUMNS, parts))
        events.append(
            {
                "event_id": row["event_id"],
                "timestamp": row["timestamp"],
                "source_ip": row["source_ip"],
                "user_id": sanitize_user_id(row["user_id"]),
            }
        )
    return events


def _heading(paragraph: str) -> str | None:
    """Return a markdown heading's text (sans #/escapes), else None."""
    first = paragraph.lstrip().splitlines()[0] if paragraph.strip() else ""
    if first.startswith("#"):
        return first.lstrip("#").replace("\\", "").strip()
    return None


# Page marker emitted by backend/rag/pdf_extract.py between the text of
# consecutive PDF pages, always on a paragraph of its own.
_PAGE_MARKER_RE = re.compile(r"^\[\[PAGE:(\d+)\]\]$")

_SENTENCE_END_RE = re.compile(r"(?<=[.!?])\s+")


def _overlap_tail(text: str, target: int = 80) -> str:
    """Whole trailing sentence(s) of *text* totalling at least *target* chars,
    carried into the chunk that starts on the next page so pagination never
    truncates a sentence mid-thought."""
    flat = " ".join(text.split())
    if not flat:
        return ""
    sentences = _SENTENCE_END_RE.split(flat)
    tail: list[str] = []
    length = 0
    for sent in reversed(sentences):
        tail.insert(0, sent)
        length += len(sent) + (1 if length else 0)
        if length >= target:
            break
    joined = " ".join(tail)
    if len(joined) > 4 * target:
        # Badly extracted text can lack sentence punctuation entirely; fall
        # back to the last ~target chars snapped to a word boundary.
        joined = joined[-(4 * target):]
        cut = joined.find(" ")
        joined = joined[cut + 1:] if cut != -1 else joined
    return joined


def chunk_playbook(
    name: str,
    content: str,
    max_chars: int = 800,
    page_overlap_chars: int = 80,
) -> list[dict[str, Any]]:
    """Split free-text playbook content into embeddable chunks.

    A markdown heading starts a new chunk, so a chunk never spans two sections
    and is always labeled with the heading that governs its text (this is what a
    citation points at). Within one section, paragraphs are greedily packed up to
    max_chars, so a long section may split into several chunks that share its
    section/title.

    ``[[PAGE:n]]`` markers (see pdf_extract.py) set the ``page`` recorded on
    subsequent chunks. A page boundary closes the open chunk, and the chunk that
    starts on the new page begins with the previous chunk's trailing sentences
    (>= page_overlap_chars) recorded in ``overlap_chars``. Content without
    markers chunks exactly as before, with page=None.
    """
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", content) if p.strip()]
    chunks: list[dict[str, Any]] = []
    current: list[str] = []
    cur_len = 0
    section: str | None = None
    idx = 0
    page: int | None = None
    chunk_page: int | None = None
    chunk_overlap = 0
    pending_overlap = ""

    def flush() -> None:
        nonlocal current, cur_len, idx, chunk_overlap
        if not current:
            return
        chunks.append(
            {
                "chunk_id": f"playbook:{name}:{idx}",
                "text": "\n\n".join(current),
                "name": name,
                "section": section or name,
                "title": section or name,
                "page": chunk_page,
                "overlap_chars": chunk_overlap,
            }
        )
        idx += 1
        current = []
        cur_len = 0
        chunk_overlap = 0

    for para in paragraphs:
        marker = _PAGE_MARKER_RE.match(para)
        if marker:
            if current:
                prev_text = "\n\n".join(current)
                flush()
                pending_overlap = _overlap_tail(prev_text, page_overlap_chars)
            page = int(marker.group(1))
            continue
        heading = _heading(para)
        if heading:
            # New section: close the previous chunk before switching the label,
            # so the heading paragraph begins a fresh chunk under its own section.
            # Cross-page overlap is dropped here — it belongs to the previous
            # section and would mislabel the citation.
            flush()
            pending_overlap = ""
            section = heading
        elif current and cur_len + len(para) > max_chars:
            # Same-section overflow: split into another chunk with the same label.
            flush()
        if not current:
            chunk_page = page
            if pending_overlap:
                current.append(pending_overlap)
                cur_len += len(pending_overlap)
                chunk_overlap = len(pending_overlap)
            pending_overlap = ""
        current.append(para)
        cur_len += len(para)
    flush()
    return chunks


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def _mmr_select(
    query_vector: list[float],
    candidates: list[dict[str, Any]],
    top_k: int,
    lambda_mult: float,
) -> list[dict[str, Any]]:
    """Greedily select top_k candidates maximizing
        lambda * sim(query, doc) - (1 - lambda) * max_sim(doc, selected)
    Candidates are hits from backend.search(..., with_vectors=True); each must
    carry a "vector". lambda_mult near 1 favors relevance, near 0 favors diversity.
    """
    pool = list(candidates)
    selected: list[dict[str, Any]] = []
    while pool and len(selected) < top_k:
        best_idx, best_scored = None, float("-inf")
        for i, cand in enumerate(pool):
            relevance = _cosine(query_vector, cand["vector"])
            redundancy = (
                max(_cosine(cand["vector"], s["vector"]) for s in selected)
                if selected
                else 0.0
            )
            mmr_score = lambda_mult * relevance - (1 - lambda_mult) * redundancy
            if mmr_score > best_scored:
                best_idx, best_scored = i, mmr_score
        selected.append(pool.pop(best_idx))
    return selected


# ---------------------------------------------------------------------------
# Vector backends
# ---------------------------------------------------------------------------


class VectorBackend(Protocol):
    def upsert(self, collection: str, records: list[dict[str, Any]]) -> None: ...
    def search(
        self,
        collection: str,
        vector: list[float],
        top_k: int,
        with_vectors: bool = False,
    ) -> list[dict[str, Any]]: ...


class InMemoryBackend:
    """Pure-Python cosine store. Default backend — no external service.

    Adequate for the corpus sizes in this project; swap in Qdrant for scale by
    setting QDRANT_URL.
    """

    def __init__(self) -> None:
        self._data: dict[str, dict[str, tuple[list[float], dict[str, Any]]]] = {}

    def upsert(self, collection: str, records: list[dict[str, Any]]) -> None:
        store = self._data.setdefault(collection, {})
        for r in records:
            store[r["id"]] = (r["vector"], r["payload"])

    def search(
        self,
        collection: str,
        vector: list[float],
        top_k: int,
        with_vectors: bool = False,
    ) -> list[dict[str, Any]]:
        store = self._data.get(collection, {})
        hits = [
            {
                "id": _id,
                "score": _cosine(vector, vec),
                "payload": payload,
                **({"vector": vec} if with_vectors else {}),
            }
            for _id, (vec, payload) in store.items()
        ]
        hits.sort(key=lambda h: h["score"], reverse=True)
        return hits[:top_k]


class QdrantBackend:
    """Qdrant-backed store. qdrant-client is imported lazily so the module
    (and the API) load fine when the extra isn't installed."""

    def __init__(self, url: str) -> None:
        from qdrant_client import QdrantClient

        self._client = QdrantClient(url=url)
        self._ready: set[str] = set()

    def _ensure(self, collection: str, dim: int) -> None:
        from qdrant_client.models import Distance, VectorParams

        if collection in self._ready:
            return
        existing = {c.name for c in self._client.get_collections().collections}
        if collection not in existing:
            self._client.create_collection(
                collection,
                vectors_config=VectorParams(size=dim, distance=Distance.COSINE),
            )
        self._ready.add(collection)

    def upsert(self, collection: str, records: list[dict[str, Any]]) -> None:
        from qdrant_client.models import PointStruct

        if not records:
            return
        self._ensure(collection, len(records[0]["vector"]))
        points = [
            PointStruct(id=r["id"], vector=r["vector"], payload=r["payload"])
            for r in records
        ]
        self._client.upsert(collection, points)

    def search(
        self,
        collection: str,
        vector: list[float],
        top_k: int,
        with_vectors: bool = False,
    ) -> list[dict[str, Any]]:
        # qdrant-client >= 1.14 removed the old .search(); query_points() is the
        # current API. (Also actually request vectors when with_vectors is set —
        # the old call never passed with_vectors, so MMR got None vectors.)
        response = self._client.query_points(
            collection,
            query=vector,
            limit=top_k,
            with_payload=True,
            with_vectors=with_vectors,
        )
        return [
            {
                "id": str(h.id),
                "score": h.score,
                "payload": h.payload or {},
                **({"vector": h.vector} if with_vectors else {}),
            }
            for h in response.points
        ]


def make_backend() -> VectorBackend:
    url = os.environ.get("QDRANT_URL")
    return QdrantBackend(url) if url else InMemoryBackend()


# ---------------------------------------------------------------------------
# Policy store
# ---------------------------------------------------------------------------


class PolicyStore:
    """Owns embedding + the two collections and exposes the operations the
    HTTP routes and the reasoning engine call."""

    def __init__(
        self, embedder: Embedder, backend: VectorBackend | None = None
    ) -> None:
        self.embedder = embedder
        self.backend = backend if backend is not None else make_backend()

    # -- ingest ----------------------------------------------------------
    def ingest_log_records(self, records: list[dict[str, Any]]) -> int:
        """Load embedding_pipeline.run() output into the log collection."""
        self.backend.upsert(LOG_COLLECTION, records)
        return len(records)

    def ingest_playbook(self, name: str, content: str) -> int:
        """Chunk -> embed -> upsert a playbook. Backs POST /playbooks."""
        chunks = chunk_playbook(name, content)
        if not chunks:
            raise ValueError("playbook content produced no chunks")
        vectors = self.embedder.embed([c["text"] for c in chunks])
        records = [
            {
                "id": str(uuid.uuid5(_ID_NAMESPACE, c["chunk_id"])),
                "vector": vec,
                "payload": c,
            }
            for c, vec in zip(chunks, vectors)
        ]
        self.backend.upsert(PLAYBOOK_COLLECTION, records)
        return len(records)

    def retrieve_mmr(
        self,
        text: str,
        top_k: int = 5,
        collection: str = LOG_COLLECTION,
        lambda_mult: float = 0.5,
        fetch_k: int = 20,
    ) -> list[dict[str, Any]]:
        """MMR retrieval: diversifies results against the over-fetched candidate
        pool instead of just returning the top_k nearest neighbors.

        fetch_k controls the candidate pool size pulled from the backend before
        MMR reranks it down to top_k — must be >= top_k, and larger gives MMR
        more room to trade off relevance for diversity at the cost of an extra
        embed/search pass.
        lambda_mult: 1.0 = pure relevance (same ordering as plain top-K),
        0.0 = pure diversity. 0.5 is a balanced default.
        """
        if collection not in (LOG_COLLECTION, PLAYBOOK_COLLECTION):
            raise ValueError(f"unknown collection: {collection!r}")
        if fetch_k < top_k:
            raise ValueError("fetch_k must be >= top_k")

        query_vector = self.embedder.embed([text])[0]
        candidates = self.backend.search(
            collection, query_vector, fetch_k, with_vectors=True
        )
        return _mmr_select(query_vector, candidates, top_k, lambda_mult)

    # -- retrieve --------------------------------------------------------
    def _search(
        self, collection: str, query_text: str, top_k: int
    ) -> list[dict[str, Any]]:
        vector = self.embedder.embed([query_text])[0]
        return self.backend.search(collection, vector, top_k)

    def _mmr_select(
        query_vector: list[float],
        candidates: list[dict[str, Any]],
        top_k: int,
        lambda_mult: float,
    ) -> list[dict[str, Any]]:
        """Greedily select top_k candidates maximizing:
        lambda * sim(query, doc) - (1 - lambda) * max_sim(doc, selected)
        candidates: hits from backend.search() each with a vector, (with_vectors) must be set to
        True, lambda mult close to 1 favors the relevence close to 0 favors diversity
        """
        pool = list(candidates)
        selected: list[dict[str, Any]] = []

        while pool and len(selected) < top_k:
            best_idx, best_scored = None, float("-inf")
            for i, cand in enumerate(pool):
                relevance = _cosine(query_vector, cand["vector"])
                if selected:
                    redundancy = max(
                        _cosine(cand["vector"], s["vector"]) for s in selected
                    )
                else:
                    redundancy = 0.0
                mmr_score = lambda_mult * relevance - (1 - lambda_mult) * redundancy
                if mmr_score > best_scored:
                    best_idx, best_scored = i, mmr_score
            selected.append(pool.pop(best_idx))
        return selected

    def query_logs(
        self, text: str, top_k: int = 5, max_events: int = 20
    ) -> dict[str, Any]:
        """Backs POST /query. Returns a dict shaped like QueryResponse."""
        hits = self._search(LOG_COLLECTION, text, top_k)
        matched: list[dict[str, str]] = []
        sessions: set[str] = set()
        for hit in hits:
            payload = hit["payload"]
            sessions.add(payload.get("session_id", ""))
            for event in parse_events_from_chunk(payload):
                matched.append(event)
                if len(matched) >= max_events:
                    break
            if len(matched) >= max_events:
                break

        summary = (
            f"Matched {len(matched)} event(s) across {len(sessions)} session(s)."
            if matched
            else "No matching events found in the log corpus."
        )
        return {
            "summary": summary,
            "matched_events": matched,
            "playbook_section": self._top_playbook_section(text),
        }

    def _top_playbook_section(self, text: str) -> str | None:
        citation = self.get_playbook_citation(text)
        if citation is None:
            return None
        section = citation["section"]
        title = citation["title"]
        if section and title and section != title:
            return f"{section}: {title}"
        return section or title or None

    def get_playbook_citation(
        self, query: str, min_score: float | None = None
    ) -> dict[str, Any] | None:
        """Citation lookup for the reasoning engine / GET /incidents/{id}/trace.

        Returns {section, title, page, url, score, chunk_id, text}, or None when
        the playbook collection is empty OR the best hit scores below min_score
        (default: ACIRO_RAG_MIN_SCORE or 0.30) — the "no relevant section found"
        path, so an uncovered attack vector is never given a fabricated citation.
        """
        floor = _min_score_default() if min_score is None else min_score
        hits = self._search(PLAYBOOK_COLLECTION, query, top_k=1)
        if not hits or hits[0]["score"] < floor:
            return None
        hit = hits[0]
        payload = hit["payload"]
        return {
            "section": payload.get("section"),
            "title": payload.get("title"),
            "page": payload.get("page"),
            "url": None,
            "score": hit["score"],
            "chunk_id": payload.get("chunk_id"),
            "name": payload.get("name"),
            "text": payload.get("text"),
        }
