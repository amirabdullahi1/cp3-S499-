"""Attack classifiers for ACIRO attack vectors."""

from .privilege_escalation import detect_privilege_escalation

__all__ = [
    "detect_privilege_escalation",
]
