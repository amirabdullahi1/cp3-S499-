"""
ACIRO Qdrant Vector Store — Chunk Ingestion & Retrieval

Receives pre-embedded log session chunks from the AI Orchestration team
and stores them in a Qdrant collection running via Docker.

This script owns:
  - Collection setup
  - Upserting chunks + embeddings into Qdrant
  - Query interface the AI Orchestrator calls at runtime

Chunks are built by grouping log events by session_id, not by playbook
section. Each point represents one session's worth of activity, with an
embedding computed over the raw log text for that session.

Actual point format from AI Orchestration (one Qdrant point):
  {
    "id":     "7d42fb18-c049-58fc-8efc-ad74861ea3d5",     # UUID string
    "vector": [0.0682, ...],                                # 1024-dim bge-m3
    "payload": {
      "chunk_id":       "logs:sess:sess_5aea6352:0",
      "text":           "2026-07-14T00:04:47Z | EVT-00001 | ...",
      "session_id":     "sess_5aea6352",
      "source_ips":     ["10.0.1.214", "10.0.1.97", ...],
      "user_ids":       ["u0044_eng"],
      "actions":        {"login": 1, "file_access": 2, "logout": 1},
      "time_start":     "2026-07-14T00:04:47Z",
      "time_end":       "2026-07-14T00:09:37Z",
      "event_ids":      ["EVT-00001", "EVT-00002", ...],
      "bias_protected": {"department": ["Engineering"], "seniority": ["mid"]}
    }
  }

Usage:
    # Ingest chunks from AI Orchestration output file (JSON list of points)
    python vector_store.py --ingest chunks.json

    # Print collection info
    python vector_store.py --info

    # Ad-hoc query using a pre-computed embedding from a JSON file
    python vector_store.py --query-embedding query_vec.json

Dependencies:
    pip install qdrant-client

Docker setup (run once before using this script):
    docker pull qdrant/qdrant
    docker run -p 6333:6333 -v $(pwd)/qdrant_storage:/qdrant/storage qdrant/qdrant
"""

import json
import argparse
import uuid

from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    VectorParams,
    PointStruct,
    Filter,
    FieldCondition,
    MatchValue,
)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

QDRANT_HOST       = "localhost"
QDRANT_PORT       = 6333
COLLECTION_NAME   = "aciro_log_sessions"
VECTOR_SIZE       = 1024   # bge-m3 output dimension — confirmed from sample chunk
DISTANCE_METRIC   = Distance.COSINE

# Fields required inside payload for every point. These come straight from
# the AI Orchestration chunk format — not the playbook format used earlier.
REQUIRED_PAYLOAD_FIELDS = [
    "chunk_id", "text", "session_id", "source_ips", "user_ids",
    "actions", "time_start", "time_end", "event_ids", "bias_protected",
]

# Fields that must never be used as a primary filter/trigger when querying
# for detection purposes. Present in payload for transparency only.
BIAS_PROTECTED_KEYS = ["department", "seniority"]


# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------

def get_client(host: str = QDRANT_HOST, port: int = QDRANT_PORT) -> QdrantClient:
    """
    Connect to the local Qdrant Docker instance.
    Make sure the container is running before calling this:
        docker run -p 6333:6333 qdrant/qdrant
    """
    client = QdrantClient(host=host, port=port)
    print(f"Connected to Qdrant at {host}:{port}")
    return client


# ---------------------------------------------------------------------------
# Collection setup
# ---------------------------------------------------------------------------

def setup_collection(client: QdrantClient, recreate: bool = False) -> None:
    """
    Create the Qdrant collection if it doesn't exist.
    Set recreate=True to wipe and rebuild (useful during development).
    """
    existing = [c.name for c in client.get_collections().collections]

    if COLLECTION_NAME in existing:
        if recreate:
            client.delete_collection(COLLECTION_NAME)
            print(f"Deleted existing collection: {COLLECTION_NAME}")
        else:
            print(f"Collection '{COLLECTION_NAME}' already exists — skipping creation.")
            return

    client.create_collection(
        collection_name=COLLECTION_NAME,
        vectors_config=VectorParams(
            size=VECTOR_SIZE,
            distance=DISTANCE_METRIC,
        ),
    )
    print(f"Collection '{COLLECTION_NAME}' created (size={VECTOR_SIZE}, metric=cosine).")


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

def load_points(path: str) -> list[dict]:
    """
    Load a JSON file of Qdrant points from AI Orchestration.
    Accepts either a JSON array of points, or a single point object
    (useful for testing against one example chunk like message.txt).
    """
    with open(path) as f:
        data = json.load(f)

    if isinstance(data, dict):
        data = [data]

    print(f"Loaded {len(data)} point(s) from: {path}")
    return data


def validate_point(point: dict, idx: int) -> list[str]:
    """
    Check a single Qdrant point has the correct top-level shape and
    payload fields before upserting.
    """
    errors = []

    # Top-level shape: id, vector, payload
    for field in ("id", "vector", "payload"):
        if field not in point:
            errors.append(f"Point {idx} missing top-level field: {field}")

    if "id" in point:
        try:
            uuid.UUID(str(point["id"]))
        except ValueError:
            errors.append(f"Point {idx} id is not a valid UUID: {point['id']}")

    if "vector" in point:
        if len(point["vector"]) != VECTOR_SIZE:
            errors.append(
                f"Point {idx} vector dim {len(point['vector'])} != expected {VECTOR_SIZE}"
            )

    if "payload" in point:
        payload = point["payload"]
        for field in REQUIRED_PAYLOAD_FIELDS:
            if field not in payload:
                errors.append(
                    f"Point {idx} ({payload.get('chunk_id', '?')}) payload missing field: {field}"
                )

        # bias_protected must contain both protected keys for transparency,
        # even though they are never used as detection triggers
        if "bias_protected" in payload:
            for key in BIAS_PROTECTED_KEYS:
                if key not in payload["bias_protected"]:
                    errors.append(
                        f"Point {idx} bias_protected missing key: {key}"
                    )

    return errors


def upsert_points(client: QdrantClient, points: list[dict]) -> None:
    """
    Upsert all points into Qdrant.
    Validates every point before upserting — rejects the whole batch if
    any point fails validation, so partial/corrupt data never lands in
    the store.
    """
    all_errors = []
    for i, point in enumerate(points):
        all_errors.extend(validate_point(point, i))

    if all_errors:
        print(f"\nValidation errors ({len(all_errors)}):")
        for e in all_errors:
            print(f"  {e}")
        raise ValueError(f"{len(all_errors)} validation errors — aborting upsert.")

    structs = [
        PointStruct(
            id=point["id"],
            vector=point["vector"],
            payload=point["payload"],
        )
        for point in points
    ]

    client.upsert(collection_name=COLLECTION_NAME, points=structs)
    print(f"Upserted {len(structs)} points into '{COLLECTION_NAME}'.")


# ---------------------------------------------------------------------------
# Query interface — called by AI Orchestrator at runtime
# ---------------------------------------------------------------------------

def query(
    client: QdrantClient,
    query_embedding: list[float],
    n_results: int = 5,
    session_id_filter: str | None = None,
    user_id_filter: str | None = None,
) -> list[dict]:
    """
    Query the Qdrant collection with a pre-computed embedding vector.

    Args:
        client:             Qdrant client instance
        query_embedding:    Embedding vector from the AI Orchestrator
                            (must be 1024-dim bge-m3, same model used at ingest)
        n_results:          Number of results to return (default 5)
        session_id_filter:  Optional — restrict search to one session_id
        user_id_filter:     Optional — restrict search to sessions containing
                            a given user_id

    Returns:
        List of dicts with chunk_id, session_id, text, time range,
        event_ids, and similarity score. Never includes bias_protected
        fields in a way that implies they were used for the match —
        they are passed through only for audit/transparency.
    """
    conditions = []
    if session_id_filter:
        conditions.append(FieldCondition(
            key="session_id", match=MatchValue(value=session_id_filter)
        ))
    if user_id_filter:
        conditions.append(FieldCondition(
            key="user_ids", match=MatchValue(value=user_id_filter)
        ))

    query_filter = Filter(must=conditions) if conditions else None

    results = client.search(
        collection_name=COLLECTION_NAME,
        query_vector=query_embedding,
        limit=n_results,
        query_filter=query_filter,
        with_payload=True,
    )

    return [
        {
            "chunk_id":       r.payload["chunk_id"],
            "session_id":     r.payload["session_id"],
            "text":           r.payload["text"],
            "source_ips":     r.payload["source_ips"],
            "user_ids":       r.payload["user_ids"],
            "actions":        r.payload["actions"],
            "time_start":     r.payload["time_start"],
            "time_end":       r.payload["time_end"],
            "event_ids":      r.payload["event_ids"],
            "bias_protected": r.payload["bias_protected"],  # audit only, never a filter trigger
            "score":          round(r.score, 4),
        }
        for r in results
    ]


# ---------------------------------------------------------------------------
# Collection info — useful for debugging
# ---------------------------------------------------------------------------

def print_collection_info(client: QdrantClient) -> None:
    info = client.get_collection(COLLECTION_NAME)
    print(f"\nCollection: {COLLECTION_NAME}")
    print(f"  Points count    : {info.points_count}")
    print(f"  Vector size     : {info.config.params.vectors.size}")
    print(f"  Distance metric : {info.config.params.vectors.distance}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="ACIRO Qdrant Vector Store — Log Session Chunks")
    parser.add_argument("--ingest",          type=str,  default=None,        help="Path to JSON file of points from AI Orchestration")
    parser.add_argument("--recreate",        action="store_true",            help="Wipe and recreate the collection before ingesting")
    parser.add_argument("--info",            action="store_true",            help="Print collection info")
    parser.add_argument("--query-embedding", type=str,  default=None,        help="Path to JSON file containing a single embedding vector to query with")
    parser.add_argument("--n-results",       type=int,  default=5,           help="Number of results to return for --query-embedding")
    parser.add_argument("--host",            type=str,  default=QDRANT_HOST, help="Qdrant host (default: localhost)")
    parser.add_argument("--port",            type=int,  default=QDRANT_PORT, help="Qdrant port (default: 6333)")
    args = parser.parse_args()

    client = get_client(args.host, args.port)

    if args.ingest:
        setup_collection(client, recreate=args.recreate)
        points = load_points(args.ingest)
        upsert_points(client, points)

    if args.info:
        print_collection_info(client)

    if args.query_embedding:
        with open(args.query_embedding) as f:
            qvec = json.load(f)
        if isinstance(qvec, dict) and "vector" in qvec:
            qvec = qvec["vector"]
        results = query(client, qvec, n_results=args.n_results)
        print(f"\nTop {len(results)} results:")
        for r in results:
            print(f"\n  chunk_id : {r['chunk_id']}")
            print(f"  session  : {r['session_id']}")
            print(f"  score    : {r['score']}")
            print(f"  time     : {r['time_start']} → {r['time_end']}")
            print(f"  text     : {r['text'][:150]}...")

    if not any([args.ingest, args.info, args.query_embedding]):
        parser.print_help()


if __name__ == "__main__":
    main()