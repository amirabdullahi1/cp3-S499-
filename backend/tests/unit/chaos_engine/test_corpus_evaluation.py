"""
Chaos Engine — Detector Precision/Recall/F1 evaluation tool
(supports Sprint 3 §3.5, Final Technical Dossier: Detection Precision Rates).

corpus_evaluation.py computes precision/recall/F1 for the four attack
classes against the labeled corpus build_corpus.py produces. It had no
test coverage prior to this file, even though the Dossier's precision-rate
item depends on it running correctly.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from backend.chaos_engine.corpus_evaluation import (
    ATTACK_LABELS,
    evaluate_alerts,
    evaluate_bias_traps,
    evaluate_corpus,
)

BUILD_CORPUS_SCRIPT = Path(__file__).resolve().parents[3] / "chaos_engine" / "build_corpus.py"


def _build_labeled_corpus(out_dir: Path, seed: int = 1) -> None:
    """build_corpus.py can't be imported (bare `from chaos_engine import
    ...`, see test_build_corpus.py), so build it the way it's actually
    invoked: as a subprocess from within its own directory."""
    subprocess.run(
        [sys.executable, str(BUILD_CORPUS_SCRIPT), "--seed", str(seed), "--out", str(out_dir)],
        check=True,
        cwd=BUILD_CORPUS_SCRIPT.parent,
        capture_output=True,
        text=True,
    )


def test_evaluate_corpus_returns_valid_metrics_for_all_four_attacks(tmp_path):
    """Every attack class must produce a Metrics object with values in the
    valid [0, 1] range and internally consistent confusion-matrix counts."""
    corpus_dir = tmp_path / "corpus"
    _build_labeled_corpus(corpus_dir)

    metrics = evaluate_corpus(corpus_dir)
    assert set(metrics.keys()) == set(ATTACK_LABELS)

    for label, m in metrics.items():
        assert 0.0 <= m.precision <= 1.0, f"{label} precision out of range: {m.precision}"
        assert 0.0 <= m.recall <= 1.0, f"{label} recall out of range: {m.recall}"
        assert 0.0 <= m.f1 <= 1.0, f"{label} f1 out of range: {m.f1}"
        assert m.tp + m.tn + m.fp + m.fn == 95, (
            f"{label}: confusion-matrix counts don't cover all 95 instances"
        )


def test_evaluate_corpus_perfect_score_on_the_labeled_corpus(tmp_path):
    """The labeled corpus's own ground truth should be detected perfectly
    by the real detectors -- this is what the Dossier's precision-rate
    section is actually reporting."""
    corpus_dir = tmp_path / "corpus"
    _build_labeled_corpus(corpus_dir)

    metrics = evaluate_corpus(corpus_dir)
    for label, m in metrics.items():
        assert m.precision == 1.0, f"{label} precision={m.precision}, expected no false alarms"
        assert m.recall == 1.0, f"{label} recall={m.recall}, expected no missed attacks"
        assert m.fp == 0 and m.fn == 0


def test_evaluate_alerts_overall_metrics(tmp_path):
    """The overall alert-vs-no-alert metrics (collapsing across attack
    types) must also be well-formed."""
    corpus_dir = tmp_path / "corpus"
    _build_labeled_corpus(corpus_dir)

    m = evaluate_alerts(corpus_dir)
    assert m.tp + m.tn + m.fp + m.fn == 95
    assert 0.0 <= m.precision <= 1.0
    assert 0.0 <= m.recall <= 1.0


def test_evaluate_bias_traps_all_pass(tmp_path):
    """The labeled corpus's benign bias-trap variants must all produce zero
    false alerts."""
    corpus_dir = tmp_path / "corpus"
    _build_labeled_corpus(corpus_dir)

    tested, false_alerts = evaluate_bias_traps(corpus_dir)
    assert tested > 0
    assert false_alerts == 0


def test_corpus_evaluation_cli_runs_end_to_end(tmp_path):
    """The CLI entrypoint (as the Dossier reproduction steps would actually
    invoke it) must run to completion with no error."""
    corpus_dir = tmp_path / "corpus"
    _build_labeled_corpus(corpus_dir)

    result = subprocess.run(
        [sys.executable, str(BUILD_CORPUS_SCRIPT.parent / "corpus_evaluation.py"),
         "--corpus", str(corpus_dir)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "bias_traps" in result.stdout
    assert "status=PASS" in result.stdout
