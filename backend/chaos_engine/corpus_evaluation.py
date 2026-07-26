"""Evaluate attack detectors on the synthetic corpus.

This computes precision, recall, and F1 for the four attack
classes in the labeled synthetic corpus produced by ``build_corpus.py``.

Usage:
  python3 backend/chaos_engine/corpus_evaluation.py
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Any


_THIS_FILE = Path(__file__).resolve()
_BACKEND_DIR = _THIS_FILE.parents[1]
_REPO_ROOT = _THIS_FILE.parents[2]
for _path in (str(_REPO_ROOT), str(_BACKEND_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

try:
    from backend.orchestrator.pipeline import run_pipeline
except ImportError:  # pragma: no cover - fallback for running from backend/
    from orchestrator.pipeline import run_pipeline


ATTACK_LABELS = (
    "brute_force",
    "lateral_movement",
    "privilege_escalation",
    "exfiltration",
)

PIPELINE_TO_CORPUS_LABEL = {
    "brute_force_authentication": "brute_force",
    "lateral_movement": "lateral_movement",
    "privilege_escalation": "privilege_escalation",
    "data_exfiltration": "exfiltration",
}


@dataclass(frozen=True)
class Metrics:
    tp: int
    tn: int
    fp: int
    fn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def f1(self) -> float:
        precision = self.precision
        recall = self.recall
        return (
            2 * precision * recall / (precision + recall)
            if (precision + recall)
            else 0.0
        )


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_instance(corpus_dir: Path, row: dict[str, Any]) -> dict[str, Any]:
    return _load_json(corpus_dir / row["file"])


def _detector_matches(instance: dict[str, Any]) -> set[str]:
    """Run the production pipeline and return the corpus labels it detected."""
    return {
        PIPELINE_TO_CORPUS_LABEL[trace.attack_type]
        for trace in run_pipeline(instance["events"])
        if trace.attack_type in PIPELINE_TO_CORPUS_LABEL
    }


def evaluate_corpus(corpus_dir: Path) -> dict[str, Metrics]:
    """Compute one-vs-rest metrics for each labeled attack class.

    Each label is treated as a binary classification problem:
    - positive: corpus rows whose ``label`` matches the attack label
    - negative: every other corpus row, including benign rows and other attacks

    A detector firing on a positive row counts as a true positive. A detector
    firing on any negative row counts as a false positive for that label. A
    missed positive row counts as a false negative.
    """

    index = _load_json(corpus_dir / "corpus_index.json")
    stats = {
        label: {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
        for label in ATTACK_LABELS
    }

    for row in index:
        instance = _load_instance(corpus_dir, row)
        truth_label = instance["ground_truth"]["attack_type"]
        detected_labels = _detector_matches(instance)

        for label in ATTACK_LABELS:
            detected = label in detected_labels
            if truth_label == label:
                if detected:
                    stats[label]["tp"] += 1
                else:
                    stats[label]["fn"] += 1
            elif detected:
                stats[label]["fp"] += 1
            else:
                stats[label]["tn"] += 1

    return {
        label: Metrics(
            tp=stats[label]["tp"],
            tn=stats[label]["tn"],
            fp=stats[label]["fp"],
            fn=stats[label]["fn"],
        )
        for label in ATTACK_LABELS
    }


def evaluate_alerts(corpus_dir: Path) -> Metrics:
    """Compute overall alert/no-alert metrics using ``expected_alert``.

    A row is counted as predicted-alert if any detector fires on
    its events. This is the right view when the question is "should the system
    alert on this corpus row at all?"
    """

    index = _load_json(corpus_dir / "corpus_index.json")
    tp = tn = fp = fn = 0

    for row in index:
        instance = _load_instance(corpus_dir, row)
        predicted_alert = bool(_detector_matches(instance))
        actual_alert = bool(row.get("expected_alert"))

        if predicted_alert and actual_alert:
            tp += 1
        elif predicted_alert and not actual_alert:
            fp += 1
        elif actual_alert and not predicted_alert:
            fn += 1
        else:
            tn += 1

    return Metrics(tp=tp, tn=tn, fp=fp, fn=fn)


def evaluate_bias_traps(corpus_dir: Path) -> tuple[int, int]:
    """Return ``(trap_count, false_alert_count)`` for benign bias traps."""
    index = _load_json(corpus_dir / "corpus_index.json")
    trap_rows = [
        row
        for row in index
        if row["label"] == "benign" and row.get("variant", "").startswith("trap_")
    ]
    false_alerts = sum(
        bool(_detector_matches(_load_instance(corpus_dir, row)))
        for row in trap_rows
    )
    return len(trap_rows), false_alerts


def _format_metrics(label: str, metrics: Metrics) -> str:
    return (
        f"{label:<22} "
        f"precision={metrics.precision:.3f} "
        f"recall={metrics.recall:.3f} "
        f"f1={metrics.f1:.3f} "
        f"tp={metrics.tp} tn={metrics.tn} fp={metrics.fp} fn={metrics.fn}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate detector precision/recall/F1 on the synthetic corpus"
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=_REPO_ROOT / "corpus",
        help="Path to the corpus directory (default: repository corpus/)",
    )
    args = parser.parse_args()

    metrics = evaluate_corpus(args.corpus)
    for label in ATTACK_LABELS:
        print(_format_metrics(label, metrics[label]))

    alert_metrics = evaluate_alerts(args.corpus)
    print(
        f"{'overall_alert':<22} "
        f"precision={alert_metrics.precision:.3f} "
        f"recall={alert_metrics.recall:.3f} "
        f"f1={alert_metrics.f1:.3f} "
        f"tp={alert_metrics.tp} tn={alert_metrics.tn} fp={alert_metrics.fp} fn={alert_metrics.fn}"
    )

    trap_count, trap_false_alerts = evaluate_bias_traps(args.corpus)
    trap_status = "PASS" if trap_count and trap_false_alerts == 0 else "FAIL"
    print(
        f"{'bias_traps':<22} status={trap_status} "
        f"tested={trap_count} false_alerts={trap_false_alerts}"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
