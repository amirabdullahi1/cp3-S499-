"""Page-aware PDF text extraction for playbook ingestion.

The vector store's citation contract (SPEC §3.2) needs a page number on every
chunk so a recommendation can be verified against the open playbook PDF. pypdf
gives us text per page; this module renders those pages into a single string
with ``[[PAGE:n]]`` markers that ``store.chunk_playbook`` understands. Pages are
1-indexed to match what a PDF viewer displays.
"""

from __future__ import annotations

from pathlib import Path

PAGE_MARKER_TEMPLATE = "[[PAGE:{n}]]"


def extract_pdf_pages(path: str | Path) -> list[str]:
    """Extract text per page. Empty/image-only pages yield empty strings so
    page numbering stays aligned with the PDF viewer."""
    from pypdf import PdfReader

    reader = PdfReader(str(path))
    return [(page.extract_text() or "") for page in reader.pages]


def pages_to_marked_text(pages: list[str]) -> str:
    """Join per-page text with ``[[PAGE:n]]`` markers, each on a paragraph of
    its own (blank lines around it) so chunk_playbook sees it as a standalone
    paragraph."""
    parts: list[str] = []
    for n, text in enumerate(pages, start=1):
        parts.append(PAGE_MARKER_TEMPLATE.format(n=n))
        if text.strip():
            parts.append(text.strip())
    return "\n\n".join(parts)


def extract_pdf_marked_text(path: str | Path) -> str:
    """Convenience: PDF file -> page-marked text ready for chunk_playbook."""
    return pages_to_marked_text(extract_pdf_pages(path))
