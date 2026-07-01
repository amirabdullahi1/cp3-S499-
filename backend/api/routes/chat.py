"""
Chat Panel route — natural-language query over the log corpus.

Approach (carried over from the frontend-security-ux work, de-conflicted and
fixed): keyword-match the query against the DuckDB log store, surface the most
relevant security playbook text, and — if an LLM endpoint is configured in the
system config — pass the evidence through it for a plain-language summary.
No embedding model is required, so the API boots instantly.
"""

import re
from pathlib import Path

import duckdb
from fastapi import APIRouter

from backend.api.models.requests import QueryRequest
from backend.api.models.responses import MatchedLogEvent, QueryResponse

router = APIRouter()

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"
PLAYBOOKS_EXTRACTED_DIR = BASE_DIR / "backend" / "playbooks_extracted"

# Query intent -> keywords. A keyword matches the query if it appears in the
# query text; when it does, every keyword in that group becomes a SQL filter
# term against the action/resource columns. Keywords are chosen to overlap the
# actual `action` enum values (login, sudo_exec, ssh_connect, file_download, …)
# so a natural-language phrase resolves to real log rows.
SECURITY_KEYWORDS: dict[str, list[str]] = {
    "login": ["login", "logon", "auth", "signin"],
    "brute force": ["brute", "failed login", "login"],
    "data exfiltration": ["exfil", "download", "upload", "file_download", "file"],
    "lateral movement": ["lateral", "ssh", "ssh_connect", "pivot"],
    "privilege escalation": ["privilege", "escalation", "sudo", "role_change"],
}

_STOP_WORDS = {
    "the", "a", "an", "and", "or", "but", "in", "on", "at", "to", "for", "of",
    "with", "by", "what", "were", "are", "was", "some", "suspicious", "show",
    "me", "any", "from", "that", "this",
}


def _sanitize_user_id(user_id: str) -> str:
    """Strip the ``_{dept}`` suffix so department never leaks via the API.

    'u0044_eng' -> 'u0044'. Bias Proxy List enforcement at the API boundary.
    """
    return user_id.split("_", 1)[0] if "_" in user_id else user_id


def _search_terms(query_lower: str) -> list[str]:
    """Resolve a query to SQL filter terms: the keywords of every intent group
    it hits (these overlap real action values), else its salient words."""
    matched: list[str] = []
    for kws in SECURITY_KEYWORDS.values():
        if any(kw in query_lower for kw in kws):
            matched.extend(kws)
    if matched:
        return list(dict.fromkeys(matched))  # dedup, preserve order
    words = [w for w in re.findall(r"\b\w{3,}\b", query_lower) if w not in _STOP_WORDS]
    return words[:3]


def _build_where(terms: list[str]) -> str:
    if not terms:
        return "1=0"
    conds = [
        f"(LOWER(action) LIKE '%{t}%' OR LOWER(resource) LIKE '%{t}%')"
        for t in terms
    ]
    return " OR ".join(conds)


def _playbook_section(query_lower: str) -> str | None:
    """Return a snippet from the most recently uploaded playbook that matches
    the query's intent, if any playbook text is available."""
    if not PLAYBOOKS_EXTRACTED_DIR.exists():
        return None
    files = list(PLAYBOOKS_EXTRACTED_DIR.glob("*.txt"))
    if not files:
        return None
    latest = max(files, key=lambda f: f.stat().st_mtime)
    try:
        text = latest.read_text(encoding="utf-8")
    except OSError:
        return None

    # Keywords for whichever category the query hit.
    kws: list[str] = []
    for cat, words in SECURITY_KEYWORDS.items():
        if any(w in query_lower for w in words):
            kws = words
            break
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if kws:
        matching = [ln for ln in lines if any(k in ln.lower() for k in kws)]
        if matching:
            return f"From playbook '{latest.stem}':\n" + "\n".join(matching[:3])
    return f"From playbook '{latest.stem}':\n" + "\n".join(lines[:3]) if lines else None


def _maybe_llm_summary(
    query: str, events: list[MatchedLogEvent], playbook: str | None
) -> str | None:
    """If an LLM endpoint is configured (and not the placeholder), ask it for a
    narrative summary. Best-effort: any failure returns None so the caller falls
    back to the templated summary."""
    try:
        from backend.api.routes.config import get_llm_endpoint

        endpoint = get_llm_endpoint()
        if not endpoint or "example.com" in endpoint or "mock-llm" in endpoint:
            return None

        import requests  # local import: optional dependency path

        events_text = (
            "\n".join(
                f"- {e.event_id} at {e.timestamp} from {e.source_ip} by {e.user_id}"
                for e in events
            )
            or "No matching events."
        )
        prompt = (
            "You are a SOC analyst assistant. Answer the user's question using the "
            "matched log events and playbook text. Be concise.\n\n"
            f"Question: {query}\n\nMatched events:\n{events_text}\n\n"
            f"Playbook:\n{playbook or 'none'}\n"
        )

        if "11434" in endpoint:  # Ollama
            resp = requests.post(
                endpoint,
                json={"model": "phi", "prompt": prompt, "stream": False},
                timeout=30,
            )
            if resp.ok:
                return resp.json().get("response") or None
        else:
            resp = requests.post(
                endpoint, json={"prompt": prompt, "max_tokens": 200}, timeout=30
            )
            if resp.ok:
                data = resp.json()
                return data.get("text") or data.get("generated_text") or None
    except Exception:  # noqa: BLE001 - LLM is an optional enhancement
        return None
    return None


@router.post("/query", response_model=QueryResponse)
async def query(req: QueryRequest) -> QueryResponse:
    """
    Accept a natural-language query over the log corpus from the Chat Panel.

    Keyword-searches the DuckDB log store, cites the most relevant playbook
    section, and (optionally) routes the evidence through a configured LLM for a
    plain-language summary. Returns matched log lines with that summary.
    """
    query_lower = req.text.lower()
    terms = _search_terms(query_lower)
    where = _build_where(terms)

    matched: list[MatchedLogEvent] = []
    top_action = None
    conn = duckdb.connect(str(DB_FILE), read_only=True)
    try:
        rows = conn.execute(
            f"SELECT event_id, timestamp, source_ip, user_id, action "
            f"FROM raw_logs WHERE ({where}) LIMIT 25"
        ).fetchall()
    finally:
        conn.close()

    action_counts: dict[str, int] = {}
    for r in rows:
        matched.append(
            MatchedLogEvent(
                event_id=str(r[0]),
                timestamp=str(r[1]),
                source_ip=str(r[2]),
                user_id=_sanitize_user_id(str(r[3])),
            )
        )
        action_counts[r[4]] = action_counts.get(r[4], 0) + 1
    if action_counts:
        top_action = max(action_counts, key=lambda k: action_counts[k])

    if matched:
        summary = (
            f"Found {len(matched)} event(s) matching your query"
            + (f", most commonly '{top_action}'." if top_action else ".")
        )
    else:
        summary = (
            "No events matched your query. Try different keywords "
            "(e.g. brute force, sudo, exfiltration, ssh)."
        )

    playbook = _playbook_section(query_lower) if matched else None
    llm = _maybe_llm_summary(req.text, matched, playbook) if matched else None

    return QueryResponse(
        summary=llm or summary,
        matched_events=matched,
        playbook_section=playbook,
    )
