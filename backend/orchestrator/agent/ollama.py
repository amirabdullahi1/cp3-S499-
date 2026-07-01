"""Ollama client for the tool-using agent (SRS 4.4: LLM Interfacing = Ollama).

The documented stack runs LLaMA 3.1 locally via Ollama (SRS 4.4 / 5, Appendix B).
This module speaks Ollama's ``/api/chat`` tool-calling API so the agent's Core
LLM can select and invoke the four tools itself.

Everything here is optional and lazy: if no Ollama endpoint is configured (the
``ACIRO_LLM_ENDPOINT`` env var, which the Admin panel's system-config mirrors),
callers fall back to the deterministic planner. So CI and offline dev never need
a running model.

Config (env vars):
- ``ACIRO_LLM_ENDPOINT``  Ollama base URL, e.g. ``http://localhost:11434``.
                          Unset / a placeholder ``example.com`` disables the LLM.
- ``ACIRO_OLLAMA_MODEL``  model tag (default ``llama3.1``).
"""

from __future__ import annotations

import os
from typing import Any, Optional

DEFAULT_MODEL = "llama3.1"


class OllamaUnavailable(Exception):
    """Raised when no usable Ollama endpoint is configured."""


def ollama_base_url() -> Optional[str]:
    """The configured Ollama base URL, or None when the LLM is disabled.

    Accepts a bare base (``http://host:11434``) or one that already includes a
    known API suffix, and normalises to the base.
    """
    endpoint = os.environ.get("ACIRO_LLM_ENDPOINT", "").strip().rstrip("/")
    if not endpoint or "example.com" in endpoint:
        return None
    for suffix in ("/api/chat", "/api/generate", "/v1"):
        if endpoint.endswith(suffix):
            endpoint = endpoint[: -len(suffix)]
    return endpoint or None


def ollama_model() -> str:
    return os.environ.get("ACIRO_OLLAMA_MODEL", DEFAULT_MODEL)


def to_ollama_tools(tool_definitions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert Anthropic-style tool schemas ({name, description, input_schema})
    into the OpenAI/Ollama function-tool shape ``/api/chat`` expects."""
    return [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool["input_schema"],
            },
        }
        for tool in tool_definitions
    ]


def chat(
    messages: list[dict[str, Any]],
    tools: Optional[list[dict[str, Any]]] = None,
    *,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """One non-streaming ``/api/chat`` round-trip. Raises on any transport error
    (the caller treats that as 'fall back to the deterministic agent')."""
    import requests

    base = ollama_base_url()
    if not base:
        raise OllamaUnavailable("no Ollama endpoint configured")

    payload: dict[str, Any] = {
        "model": ollama_model(),
        "messages": messages,
        "stream": False,
    }
    if tools:
        payload["tools"] = tools

    resp = requests.post(f"{base}/api/chat", json=payload, timeout=timeout)
    resp.raise_for_status()
    return resp.json()
