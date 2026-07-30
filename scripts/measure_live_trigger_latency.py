#!/usr/bin/env python
"""
Performance Profiling (Sprint 3 §9.5) — measure Chaos Engine trigger latency.

Times the live-trigger endpoint two ways, both purely over HTTP (no shell/log
access to the backend host required):

  1. Ingestion leg: wall-clock around the POST /api/chaos-engine/live-trigger
     call itself. This call blocks until corpus generation and the DuckDB
     write are both done, so timing the request IS timing ingestion.
  2. Detection(+trace-building) leg: after the trigger response returns,
     polls GET /api/incidents until its own `detection_in_progress` field
     goes false. Detection runs as an incremental background task after
     ingestion -- the cache clears to empty and repopulates detector by
     detector, so neither "first difference from baseline" nor "stable
     across N polls" is a safe completion signal (both were tried and both
     fired early, confirmed by the incident count still climbing well after
     they reported "done"). `detection_in_progress` is the actual, correct
     signal the API exposes for this.

Reports both legs, the total, and the 300s (5 minute) gate from the rubric.
Note: the incident-detection pipeline never calls an LLM (confirmed by
inspection of engine.py/reasoning_trace.py/pipeline.py), so there is no LLM
leg to measure for this path.

Usage:
    ACIRO_API=http://100.64.0.9:8000 python scripts/measure_live_trigger_latency.py
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

API = os.environ.get("ACIRO_API", "http://100.64.0.9:8000").rstrip("/")
POLL_INTERVAL_S = float(os.environ.get("ACIRO_POLL_INTERVAL_S", "1"))
POLL_TIMEOUT_S = float(os.environ.get("ACIRO_POLL_TIMEOUT_S", "300"))  # the 5-minute gate itself


def _get(url: str, timeout: float = 15) -> tuple[int | None, object]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "null")
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:  # noqa: BLE001
        return None, str(e)


def _post(url: str, body: dict | None = None, timeout: float = 60) -> tuple[int | None, object]:
    data = json.dumps(body or {}).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "null")
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:  # noqa: BLE001
        return None, str(e)


def incidents_snapshot() -> tuple[set[str], set[str], bool] | None:
    """Returns (incident_id_set, attack_types_present, detection_in_progress), or None on failure."""
    status, body = _get(f"{API}/api/incidents?limit=500")
    if status != 200 or not isinstance(body, dict):
        return None
    incidents = body.get("incidents", [])
    ids = {i["incident_id"] for i in incidents}
    types = {i["attack_type"] for i in incidents}
    in_progress = bool(body.get("detection_in_progress", False))
    return ids, types, in_progress


def main() -> int:
    print(f"Target: {API}")

    status, _ = _get(f"{API}/health")
    if status != 200:
        print("NOT READY: /health did not return 200")
        return 1

    print("Capturing pre-trigger incident baseline...")
    snap = incidents_snapshot()
    if snap is None:
        print("NOT READY: could not read /api/incidents baseline")
        return 1
    baseline, _, _ = snap
    print(f"  baseline: {len(baseline)} incidents")

    print("Firing live trigger...")
    t0 = time.perf_counter()
    status, body = _post(f"{API}/api/chaos-engine/live-trigger")
    t1 = time.perf_counter()
    if status != 200 or not isinstance(body, dict):
        print(f"FAILED: live-trigger returned status={status} body={body}")
        return 1

    ingestion_ms = (t1 - t0) * 1000
    seed = body.get("seed")
    event_count = body.get("event_count")
    generated_at = body.get("generated_at")
    print(f"  seed={seed} event_count={event_count} generated_at={generated_at}")
    print(f"  ingestion leg: {ingestion_ms:.1f} ms")

    print(f"Polling /api/incidents every {POLL_INTERVAL_S}s until detection_in_progress is false...")
    t_detect_start = time.perf_counter()
    new_ids: set[str] | None = None
    new_types: set[str] = set()
    while time.perf_counter() - t_detect_start < POLL_TIMEOUT_S:
        snap = incidents_snapshot()
        if snap is not None:
            current, types, in_progress = snap
            if not in_progress:
                new_ids, new_types = current, types
                break
        time.sleep(POLL_INTERVAL_S)
    t2 = time.perf_counter()

    if new_ids is None:
        print(f"NOT DETECTED: detection_in_progress had not cleared after {POLL_TIMEOUT_S:.0f}s")
        return 1

    detection_ms = (t2 - t1) * 1000
    total_ms = (t2 - t0) * 1000
    all_four = {"brute_force_authentication", "lateral_movement",
                "privilege_escalation", "data_exfiltration"}
    sanity = "OK, all four present" if all_four <= new_types else f"WARNING, missing {all_four - new_types}"

    print()
    print("=" * 60)
    print(f"  Ingestion (trigger call):             {ingestion_ms:8.1f} ms")
    print(f"  Detection + trace-building (polled):  {detection_ms:8.1f} ms (+/- {POLL_INTERVAL_S}s poll granularity)")
    print(f"  LLM generation:                       N/A -- incident pipeline has no LLM call")
    print(f"  TOTAL (trigger -> detection_in_progress=false): {total_ms:8.1f} ms  ({total_ms/1000:.2f} s)")
    print(f"  Gate:                                 300000.0 ms (300 s)")
    if total_ms > 0:
        print(f"  Headroom:                              {300000/total_ms:.1f}x")
    print(f"  Incidents: {len(baseline)} -> {len(new_ids)}")
    print(f"  Attack-type sanity check: {sanity}")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    sys.exit(main())
