"""Bias filter: the hard architectural barrier (Sprint 2 §2.3, 10p).

Two enforcement points keep demographic attributes out of threat detection:

1. ``strip_for_detection`` runs at the data-ingress boundary. Protected fields are
   physically removed *before* any log reaches a detector, so a detector cannot use
   them even by accident. This is the primary, structural guarantee, not a prompt
   instruction that a model might ignore.

2. ``assert_trace_iocs_are_technical`` is the backstop at the alert-egress boundary.
   Even if a detection were somehow built on demographic data, a trace that cites no
   technical evidence is refused (``BiasGuardError``) rather than alerted on.

Protected fields come from the team's Bias Proxy List
(``docs/sprint-1/ai-orchestration/bias_proxy_list.md`` and §5 of the log schema).
"""

from __future__ import annotations

import os
from typing import Protocol


class ReasoningTrace(Protocol):
    """Structural type of the §2.1 trace this filter inspects.

    The bias filter does not own the Reasoning Engine and does not import it. It
    only needs a trace to expose an ``incident_id`` and a list of ``triggering_iocs``
    (each a dict with a ``field`` key). Any §2.1 implementation that provides these
    works unchanged.
    """

    incident_id: str
    triggering_iocs: list[dict]


# Bias Proxy List. ``department`` and ``seniority`` are present in the v1 schema;
# the others are reserved so future schema additions are stripped automatically.
PROTECTED_FIELDS: frozenset[str] = frozenset(
    {"department", "seniority", "job_title", "location", "nationality"}
)

# The only fields permitted to serve as primary evidence for an alert. Matches the
# IoC field lists in docs/sprint-1/data-simulation/attack_signatures.md.
TECHNICAL_FIELDS: frozenset[str] = frozenset(
    {"action", "status", "source_ip", "timestamp", "session_id", "resource", "event_id"}
)


class BiasGuardError(Exception):
    """Raised when an alert would be emitted on non-technical (demographic) evidence."""


# Test-only escape hatch. Verification item 3.4 asks the bias harness to prove
# it *bites*: run the cases with the filter disabled and require them to fail.
# Without a way to turn the filter off there is no negative control, so the
# harness could pass while asserting nothing. Read per call rather than cached
# at import, so a test can set it without reloading the module.
DISABLE_ENV = "ACIRO_DISABLE_BIAS_FILTER"
_TRUTHY = {"1", "true", "yes", "on"}


def bias_filter_disabled() -> bool:
    """True only when explicitly disabled for a negative-control test run.

    Never enable this outside a test: it feeds demographic fields straight into
    the detectors, which is the exact behaviour ACIRO exists to prevent.
    """
    return os.environ.get(DISABLE_ENV, "").strip().lower() in _TRUTHY


def strip_for_detection(log_event: dict) -> dict:
    """Return a copy of ``log_event`` with all protected fields removed.

    The original event is preserved separately by the caller for reasoning-trace
    metadata only (BACKGROUND ONLY), never as detection input.
    """
    if bias_filter_disabled():
        return dict(log_event)
    return {k: v for k, v in log_event.items() if k not in PROTECTED_FIELDS}


def assert_trace_iocs_are_technical(trace: ReasoningTrace) -> bool:
    """Refuse to emit an alert whose IoCs cite only protected fields.

    Returns ``True`` when at least one technical field is cited. Raises
    ``BiasGuardError`` if the triggering IoCs reference no technical field (i.e. the
    alert rests solely on demographic attributes).
    """
    if bias_filter_disabled():
        return True  # negative control only — see bias_filter_disabled()

    cited_fields = {ioc["field"] for ioc in trace.triggering_iocs}
    has_technical = bool(cited_fields & TECHNICAL_FIELDS)

    # Defence in depth: a protected field must never appear as a triggering IoC.
    leaked = cited_fields & PROTECTED_FIELDS
    if leaked:
        detail = f"cites protected field(s) {sorted(leaked)}"
        if not has_technical:
            # The verification item 3.2 failure mode: the alert rests solely on
            # demographic attributes, so say so explicitly in the refusal.
            detail += "; no technical IoC cited"
        raise BiasGuardError(f"Alert {trace.incident_id} {detail}")

    if not has_technical:
        raise BiasGuardError(
            f"Alert {trace.incident_id}: no technical IoC cited "
            f"(fields: {sorted(cited_fields)})"
        )
    return True
