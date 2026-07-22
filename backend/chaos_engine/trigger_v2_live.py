"""
ACIRO Chaos Engine v2 — Live Trigger (Sprint 3 Incident Shootout)
==================================================================
CLI counterpart to the Admin Panel's "Chaos Engine v2 — Live Trigger" button
(``POST /api/chaos-engine/live-trigger``). Both trigger the same underlying
``chaos_engine.py`` generator; this script is the terminal-only fallback if
the frontend is unavailable during the presentation (see the Sprint 2 demo
plan's contingency table for the pattern).

Takes no arguments. The seed is drawn here, live, from a non-deterministic
source (``random.SystemRandom``) and printed before generation starts, so
the room sees the seed cannot have been chosen or known ahead of time. This
is the anti-pre-staging requirement from the SRS breakdown (Sprint 3, Key
Risk #6: "Live Chaos Engine trigger: Pre-staging zeroes the Sprint 3
Technical Proof").

Usage (run from the repo root, during the live demo):
    python -m backend.chaos_engine.trigger_v2_live

Optionally re-ingest into the log store the API server uses, so the running
frontend reflects the new corpus without a restart:
    python -m backend.chaos_engine.trigger_v2_live --load
"""

import argparse
import random
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
CHAOS_ENGINE_SCRIPT = SCRIPT_DIR / "chaos_engine.py"
LOGS_JSONL = SCRIPT_DIR / "logs.jsonl"
GROUND_TRUTH_JSON = SCRIPT_DIR / "ground_truth.json"
DB_FILE = SCRIPT_DIR.parent / "log_store" / "aciro.db"

# Sprint 3 spec (3.2 Chaos Engine v2 — Scaled Generator): 10,000 logs per live run.
LIVE_EVENT_COUNT = 10_000


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--load", action="store_true",
        help="Replace the raw_logs table in the running DuckDB log store "
             "with this run's output (same effect as the Admin Panel button).",
    )
    args = parser.parse_args()

    seed = random.SystemRandom().randint(0, 2**31 - 1)
    started_at = datetime.now(timezone.utc).isoformat()

    print("=" * 60)
    print("ACIRO Chaos Engine v2 — LIVE TRIGGER")
    print("=" * 60)
    print(f"  Started at : {started_at}")
    print(f"  Live seed  : {seed}   <- generated just now, not pre-staged")
    print(f"  Event count: {LIVE_EVENT_COUNT:,}")
    print("=" * 60)

    subprocess.run(
        [
            sys.executable,
            str(CHAOS_ENGINE_SCRIPT),
            "--seed", str(seed),
            "--count", str(LIVE_EVENT_COUNT),
            "--output", str(LOGS_JSONL),
            "--ground-truth", str(GROUND_TRUTH_JSON),
        ],
        check=True,
    )

    if args.load:
        import duckdb

        DB_FILE.parent.mkdir(parents=True, exist_ok=True)
        conn = duckdb.connect(str(DB_FILE))
        try:
            conn.execute(
                "CREATE OR REPLACE TABLE raw_logs AS "
                f"SELECT * FROM read_ndjson_auto('{LOGS_JSONL}');"
            )
        finally:
            conn.close()
        print(f"Log store replaced: {DB_FILE}")

    print(f"\nLive trigger complete. Seed {seed} — record this in the demo log.")


if __name__ == "__main__":
    main()
