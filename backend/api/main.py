import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.models import HealthStateResponse
from backend.api.routes.chat import router as chat_router
from backend.api.routes.config import router as config_router
from backend.api.routes.data import router as data_router
from backend.chaos_engine.chaos_engine import generate_corpus
from backend.log_store.loader import replace_events

logger = logging.getLogger("aciro.api")

# Comma-separated list of allowed browser origins for CORS. Defaults to the
# Next.js dev server; override with CORS_ORIGINS in deployment.
_CORS_ORIGINS = [
    o.strip()
    for o in os.environ.get("CORS_ORIGINS", "*").split(",")
    if o.strip()
]


def _ingest_playbooks_on_startup() -> None:
    """Onboard the bundled security playbook into the RAG store at boot.

    Makes reasoning traces cite retrieved sections (real page + similarity
    score) out of the box after a redeploy — no manual ``POST /api/playbooks``.
    With ``QDRANT_URL`` set this populates the persistent Qdrant collection;
    otherwise it fills the in-memory store for this process. Best-effort: any
    failure (embedder unavailable, missing PDF) is logged and must never block
    the API from serving the rest of the endpoints.
    """
    from pathlib import Path

    try:
        from backend.api.deps import get_policy_store
        from backend.rag.pdf_extract import extract_pdf_marked_text

        playbook_dir = Path(__file__).resolve().parents[1] / "playbooks"
        primary = playbook_dir / "ACIRO Security Playbook.pdf"
        pdfs = [primary] if primary.exists() else sorted(playbook_dir.glob("*.pdf"))
        if not pdfs:
            logger.warning("Playbook auto-ingest: no PDF found in %s", playbook_dir)
            return
        store = get_policy_store()
        pdf = pdfs[0]
        text = extract_pdf_marked_text(str(pdf))
        if not text.strip():
            logger.warning("Playbook auto-ingest: %s extracted no text", pdf.name)
            return
        chunks = store.ingest_playbook(pdf.stem, text)
        logger.info("Playbook auto-ingest: %s -> %d chunks", pdf.name, chunks)
    except Exception as exc:  # noqa: BLE001 - startup must survive RAG failures
        logger.warning("Playbook auto-ingest skipped: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize the log store (DuckDB) so the incident and query endpoints have
    # data. POST /query keyword-searches DuckDB directly (no embedding model),
    # so the server binds in seconds. replace_events() (not insert_events)
    # so a restart against a leftover aciro.db from a prior run doesn't
    # silently no-op on event_id PRIMARY KEY collisions -- every boot starts
    # from this exact seed=42/10000 corpus, deterministically.
    corpus, _attack_metadata, _trap_ids, _compound = generate_corpus(total_target=10000, seed=42)
    replace_events(corpus)
    # Onboard the playbook into the vector store so RAG is live on boot. Gated
    # by ACIRO_SKIP_PLAYBOOK_INGEST=1 for fast test/dev starts that don't need
    # retrieval (the embedder load + ingest adds a few seconds to startup).
    if os.environ.get("ACIRO_SKIP_PLAYBOOK_INGEST", "").lower() not in {"1", "true", "yes"}:
        _ingest_playbooks_on_startup()
    yield


app = FastAPI(
    title="ACIRO API",
    version="0.1.0",
    description="Autonomous Cybersecurity Incident Response Orchestrator",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers are organized by frontend panel (chat / data / config) but mounted on
# a flat /api base so the public paths match the OpenAPI spec
# (e.g. /api/incidents, /api/query, /api/detectors) — the source of truth for
# route names.
app.include_router(chat_router, prefix="/api")
app.include_router(data_router, prefix="/api")
app.include_router(config_router, prefix="/api")


@app.get("/health", response_model=HealthStateResponse)
async def health() -> dict:
    return {"status": "ok"}
