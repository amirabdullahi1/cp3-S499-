"""ACIRO Orchestrator — Attack detection classifiers and reasoning traces."""

from .detectors import detect_privilege_escalation
from .reasoning_trace import build_reasoning_trace

__all__ = [
    "detect_privilege_escalation",
    "build_reasoning_trace",
]
