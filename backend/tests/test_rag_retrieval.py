"""
RAG retrieval correctness — Final System Checklist

Asserts that backend.rag.store.PolicyStore.get_playbook_citation():
  - returns the correct playbook section for each of the four attack
    vectors, at a similarity score at or above the configured floor
  - returns None for topics the playbook does not cover, rather than
    citing the nearest (wrong) section

The score floor is store.py's _DEFAULT_MIN_SCORE (0.45), overridable via
ACIRO_RAG_MIN_SCORE. Its docstring records the tuning: on-scope queries
measured 0.63-0.70, and the worst off-scope query -- "SQL injection
attempt on the login form", which shares login vocabulary with the
brute-force section -- measured 0.40. That query is kept verbatim below so
this suite re-measures the exact case the floor was chosen against.

Every citation's similarity score is printed in a table at the end of the
run, so the scores are visible in CI output rather than only pass/fail.

Run:
    pytest backend/tests/test_rag_retrieval.py -s
"""

from __future__ import annotations

import glob
import os

import pytest

from backend.rag.store import PolicyStore, _min_score_default

# (query, substring expected in the cited section or title)
ON_SCOPE = [
    ("repeated failed login attempts from the same external IP address", "brute"),
    ("SSH connections to several different internal hosts in one session", "lateral"),
    ("sudo commands run by a user with no prior sudo history", "privilege"),
    ("many file downloads sent to an external destination", "exfiltrat"),
]

# Must return None. A citation here is the severe failure: it attaches
# real-looking playbook evidence to an incident the playbook never covered.
OFF_SCOPE = [
    "SQL injection attempt on the login form",
    "an employee tailgating through a badge-controlled door",
    "what is the company travel expense policy",
]

# Collected across tests, printed by the fixture teardown.
_SCORES: list[tuple[str, str, float | None]] = []


@pytest.fixture(scope="session")
def floor() -> float:
    return _min_score_default()


@pytest.fixture(scope="session")
def store() -> PolicyStore:
    """PolicyStore with the ACIRO playbook ingested.

    Uses the same embedder class as the ingest pipeline so query vectors
    match the indexed ones. NOTE: store.py's floor was tuned on MiniLM
    score distributions while embedding_pipeline defaults to bge-m3 --
    if these tests show on-scope scores outside the documented 0.63-0.70,
    that mismatch is the first thing to check.
    """
    pytest.importorskip(
        "sentence_transformers",
        reason="embeddings extra not installed: pip install -e '.[embeddings]'",
    )
    from backend.orchestrator.embedding_pipeline import SentenceTransformerEmbedder

    paths = sorted(
        glob.glob("backend/playbooks_extracted/*.md")
        + glob.glob("backend/playbooks_extracted/*.txt")
    )
    assert paths, "no playbook found under backend/playbooks_extracted/"

    store = PolicyStore(SentenceTransformerEmbedder())
    for path in paths:
        with open(path, encoding="utf-8") as f:
            content = f.read()
        n = store.ingest_playbook(os.path.basename(path), content)
        assert n > 0, f"{path} produced no chunks"
    return store


@pytest.fixture(scope="session", autouse=True)
def _print_scores(request):
    """Print the similarity-score table after the suite finishes."""
    yield
    if not _SCORES:
        return
    print("\n\nRAG retrieval similarity scores")
    print(f"{'scope':<10} {'score':<8} query")
    print("-" * 78)
    for scope, query, score in _SCORES:
        shown = f"{score:.4f}" if score is not None else "no cite"
        print(f"{scope:<10} {shown:<8} {query[:56]}")


@pytest.mark.parametrize("query,expect_section", ON_SCOPE)
def test_on_scope_query_cites_correct_section(store, floor, query, expect_section):
    """A covered attack vector returns its own section, above the floor."""
    citation = store.get_playbook_citation(query)
    _SCORES.append(
        ("on-scope", query, citation["score"] if citation else None)
    )

    assert citation is not None, (
        f"no citation returned; best hit scored below the {floor} floor"
    )
    assert citation["score"] >= floor
    cited = f"{citation.get('section') or ''} {citation.get('title') or ''}".lower()
    assert expect_section in cited, (
        f"expected a section matching {expect_section!r}, got {cited.strip()!r} "
        f"at score {citation['score']:.4f}"
    )


@pytest.mark.parametrize("query", OFF_SCOPE)
def test_off_scope_query_returns_no_citation(store, floor, query):
    """An uncovered topic must be declined, not given the nearest section."""
    citation = store.get_playbook_citation(query)
    # Record the raw score even when correctly declined, so the margin
    # between accepted and rejected queries is visible.
    raw = store.get_playbook_citation(query, min_score=-1.0)
    _SCORES.append(("off-scope", query, raw["score"] if raw else None))

    assert citation is None, (
        f"fabricated citation: {citation.get('section')!r} at score "
        f"{citation['score']:.4f} cleared the {floor} floor for an "
        f"uncovered topic"
    )
