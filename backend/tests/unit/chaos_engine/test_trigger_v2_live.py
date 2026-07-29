"""
Chaos Engine v2 (Sprint 3 §3.2) — CLI Live Trigger fallback.

trigger_v2_live.py is the terminal-only contingency path for
POST /api/chaos-engine/live-trigger (see docs/sprint-3/data-simulation/
chaos_engine_v2_live_trigger.md), used if the frontend is unavailable
during the Shootout. It had no test coverage at all prior to this file.

subprocess.run and duckdb.connect are both mocked: unlike the API route it
mirrors, trigger_v2_live.py hardcodes its output paths relative to its own
file location (backend/chaos_engine/logs.jsonl, ground_truth.json, and the
real aciro.db) with no override, so an unmocked run would overwrite the
real checked-in corpus files.
"""

from __future__ import annotations

import sys
from unittest.mock import MagicMock, patch

from backend.chaos_engine import trigger_v2_live


def _run_args(mock_run):
    """The list of CLI args trigger_v2_live.main() passed to subprocess.run."""
    return mock_run.call_args[0][0]


@patch("backend.chaos_engine.trigger_v2_live.subprocess.run")
def test_main_generates_10000_events_by_default(mock_run):
    """Sprint 3 §3.2 (Scaled Generator): 10,000 logs per live run."""
    with patch.object(sys, "argv", ["trigger_v2_live.py"]):
        trigger_v2_live.main()

    assert mock_run.called
    args = _run_args(mock_run)
    assert "--count" in args
    assert args[args.index("--count") + 1] == "10000"


@patch("backend.chaos_engine.trigger_v2_live.subprocess.run")
def test_main_draws_a_live_seed_not_a_fixed_one(mock_run):
    """Anti-pre-staging requirement (Sprint 3 Key Risk #6): the seed must be
    drawn fresh on every invocation, not hardcoded or reused."""
    with patch.object(sys, "argv", ["trigger_v2_live.py"]):
        trigger_v2_live.main()
    seed1 = _run_args(mock_run)[_run_args(mock_run).index("--seed") + 1]

    mock_run.reset_mock()
    with patch.object(sys, "argv", ["trigger_v2_live.py"]):
        trigger_v2_live.main()
    seed2 = _run_args(mock_run)[_run_args(mock_run).index("--seed") + 1]

    assert seed1 != seed2, "two runs drew the same seed -- not truly live"


@patch("backend.chaos_engine.trigger_v2_live.subprocess.run")
def test_main_writes_to_the_documented_output_paths(mock_run):
    """Must write to the same logs.jsonl / ground_truth.json paths the rest
    of the system (and the demo procedure doc) expects, and must propagate
    a generator failure rather than continue silently (check=True)."""
    with patch.object(sys, "argv", ["trigger_v2_live.py"]):
        trigger_v2_live.main()

    args = _run_args(mock_run)
    assert args[args.index("--output") + 1] == str(trigger_v2_live.LOGS_JSONL)
    assert args[args.index("--ground-truth") + 1] == str(trigger_v2_live.GROUND_TRUTH_JSON)
    assert mock_run.call_args[1].get("check") is True


@patch("duckdb.connect")
@patch("backend.chaos_engine.trigger_v2_live.subprocess.run")
def test_main_without_load_flag_does_not_touch_log_store(mock_run, mock_connect):
    """Without --load, the CLI only regenerates the corpus files; it must
    not touch the DuckDB log store the running API server reads."""
    with patch.object(sys, "argv", ["trigger_v2_live.py"]):
        trigger_v2_live.main()

    assert not mock_connect.called, "--load was not passed; the log store must not be touched"


@patch("duckdb.connect")
@patch("backend.chaos_engine.trigger_v2_live.subprocess.run")
def test_main_with_load_flag_replaces_the_log_store(mock_run, mock_connect):
    """--load must have the same effect as the Admin Panel button: replace
    (not append to) raw_logs, so the running frontend reflects the new
    corpus without a restart."""
    mock_conn = MagicMock()
    mock_connect.return_value = mock_conn

    with patch.object(sys, "argv", ["trigger_v2_live.py", "--load"]):
        trigger_v2_live.main()

    mock_connect.assert_called_once_with(str(trigger_v2_live.DB_FILE))
    executed_sql = mock_conn.execute.call_args[0][0]
    assert "CREATE OR REPLACE TABLE raw_logs" in executed_sql
    assert mock_conn.close.called
