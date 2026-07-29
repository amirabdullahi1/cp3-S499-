"""
Chaos Engine — Synthetic Attack Corpus (Sprint 1 §1.3, 5p).

"At least 50 labeled attack instances across the four classes plus a
'benign' class." build_corpus.py had no test coverage at all prior to
this file, despite being a graded Sprint 1 deliverable that AI
Orchestration depends on for detector tuning and bias test cases.

build_corpus.py uses a bare `from chaos_engine import ...` (not
`backend.chaos_engine.chaos_engine`), so it cannot be imported as part of
the package -- only run standalone, the way its own `if __name__` CLI
block is written. That is very likely why it has had no test coverage:
`import backend.chaos_engine.build_corpus` fails with
`ModuleNotFoundError: No module named 'chaos_engine'`. Rather than change
that file's import structure as a side effect of adding tests, this suite
runs it the way it is actually invoked -- as a subprocess from within its
own directory -- and inspects the corpus_index.json / instance files it
writes.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

BUILD_CORPUS_SCRIPT = Path(__file__).resolve().parents[3] / "chaos_engine" / "build_corpus.py"
CHAOS_ENGINE_DIR = BUILD_CORPUS_SCRIPT.parent

EXPECTED_COUNTS = {
    "brute_force": 20,
    "lateral_movement": 15,
    "privilege_escalation": 15,
    "exfiltration": 15,
    "benign": 30,
}


def _run_build_corpus(out_dir: Path, seed: int = 1) -> list[dict]:
    subprocess.run(
        [sys.executable, str(BUILD_CORPUS_SCRIPT), "--seed", str(seed), "--out", str(out_dir)],
        check=True,
        cwd=CHAOS_ENGINE_DIR,
        capture_output=True,
        text=True,
    )
    with open(out_dir / "corpus_index.json") as f:
        return json.load(f)


def test_build_corpus_produces_95_labeled_instances(tmp_path):
    """Sprint 1 §1.3: at least 50 labeled attack instances across the four
    classes plus benign. The corpus actually ships 95 (65 attack + 30
    benign), well above the floor."""
    index = _run_build_corpus(tmp_path, seed=1)
    assert len(index) == 95

    counts: dict[str, int] = {}
    for row in index:
        counts[row["label"]] = counts.get(row["label"], 0) + 1
    assert counts == EXPECTED_COUNTS


def test_build_corpus_meets_50_instance_minimum(tmp_path):
    """Explicit floor check against the rubric's stated minimum, independent
    of the exact per-class breakdown above."""
    index = _run_build_corpus(tmp_path, seed=1)
    attack_rows = [r for r in index if r["label"] != "benign"]
    assert len(attack_rows) >= 50


def test_build_corpus_expected_alert_flags_are_consistent(tmp_path):
    """Every attack-class instance must be labelled expected_alert=True and
    every benign instance expected_alert=False, so the corpus is usable as
    ground truth for detector tuning and bias test-case construction."""
    index = _run_build_corpus(tmp_path, seed=1)
    for row in index:
        if row["label"] == "benign":
            assert row["expected_alert"] is False, f"{row['instance_id']} is benign but expects an alert"
        else:
            assert row["expected_alert"] is True, (
                f"{row['instance_id']} is {row['label']} but does not expect an alert"
            )


def test_build_corpus_instance_files_pass_schema_validation(tmp_path):
    """Every event in every written instance file must satisfy the Section
    4.1 log schema, checked via the same validate_event() every other
    corpus generator uses."""
    sys.path.insert(0, str(CHAOS_ENGINE_DIR))
    try:
        from chaos_engine import validate_event  # noqa: PLC0415
    finally:
        sys.path.remove(str(CHAOS_ENGINE_DIR))

    index = _run_build_corpus(tmp_path, seed=1)
    all_errors = []
    for row in index:
        with open(tmp_path / row["file"]) as f:
            instance = json.load(f)
        for i, evt in enumerate(instance["events"]):
            errors = validate_event(evt, i)
            if errors:
                all_errors.append((row["instance_id"], errors))
    assert not all_errors, f"schema errors in {len(all_errors)} instances: {all_errors[:5]}"


def test_build_corpus_instance_ids_are_unique(tmp_path):
    """Ids like BF-001, LM-003 must be unique across the whole corpus, or
    the index/ground-truth mapping used by consumers breaks."""
    index = _run_build_corpus(tmp_path, seed=1)
    ids = [row["instance_id"] for row in index]
    assert len(ids) == len(set(ids)), "duplicate instance_id in the corpus"


def test_build_corpus_is_reproducible_with_seed(tmp_path):
    """Same seed must produce the same labeled corpus (matches the
    reproducibility guarantee REQ-T8 requires of chaos_engine.py)."""
    index_a = _run_build_corpus(tmp_path / "a", seed=7)
    index_b = _run_build_corpus(tmp_path / "b", seed=7)
    assert index_a == index_b
