# Chaos Engine v2 — Live Trigger Procedure

**Sprint 3 deliverable 3.2 "Live Trigger Mechanism".** Covers only the live
trigger itself (this doc); the scaled generator and bias trap sequence are
tracked separately in `backend/chaos_engine/README.md`.

## What "live trigger" means here

Per the SRS breakdown's Key Risks list: *"Live Chaos Engine trigger:
Pre-staging zeroes the Sprint 3 Technical Proof."* Both trigger paths below
therefore take **no seed input from the operator** — the seed is drawn
server-side, at the moment of the click/command, from
`random.SystemRandom()` (OS entropy, not the deterministic `random.Random`
used for the reproducible Sprint 1/2 corpus). The seed is echoed back and
must be read aloud / shown to the room as evidence the run wasn't
pre-computed.

Both paths generate 10,000 events (all four attack vectors + the bias trap)
and fully replace the log store's `raw_logs` table with that run's output —
not append to it — so there's no ambiguity about which corpus is live.

## Path 1: Admin Panel button (primary)

1. Open the frontend Admin Panel (`/admin`).
2. In the **"Chaos Engine v2 · Live Trigger"** card, click **"Trigger v2
   (Fresh Seed)"**. No fields to fill in — that's intentional.
3. The card displays the run's `seed`, `events` count, and `generated_at`
   timestamp inline once the request completes. Read the seed out loud.
4. `POST /api/chaos-engine/live-trigger` is the endpoint behind the button;
   it can also be hit directly from `localhost:8000/docs` (Swagger UI) if
   the frontend is unavailable — same contingency pattern as the Sprint 2
   demo plan.

## Path 2: CLI (fallback / terminal demo)

From the repo root, with the backend's virtualenv active:

```bash
python -m backend.chaos_engine.trigger_v2_live
```

This prints the live seed before generation starts, then runs the generator.
To also replace the log store the running API server reads from (so the
frontend picks up the new corpus without a restart):

```bash
python -m backend.chaos_engine.trigger_v2_live --load
```

## Demo script

1. Announce that a fresh 10,000-event corpus will be generated live, seed
   unknown until this moment.
2. Trigger via the Admin Panel button (or the CLI as fallback).
3. Read the returned seed aloud.
4. Point out `event_count == 10,000` and that this is the same generator
   (`chaos_engine.py`) used for the Sprint 1/2 corpus, just invoked at scale
   with a live seed instead of a fixed one — same schema, same four attack
   vectors, same bias trap sequence folded in.

## Known dependency — flag before rehearsing

`backend/orchestrator/engine.py` (Threat Map / incident detection) currently
reads from an in-process, `lru_cache`'d corpus generated once at server
startup (fixed seed 42, 2,000 events) via `loader_S1.get_corpus()` — it does
**not** read the DuckDB `raw_logs` table this trigger writes to. That table
is read by `GET /api/events/{event_id}` and the `/logs/load` admin upload,
but not by `list_incidents` / `get_incident_trace`.

Practically: triggering this live will correctly generate and store a fresh
10,000-event corpus, but the Threat Map dashboard will keep showing
incidents from the Sprint 1/2 startup corpus until the detection layer is
wired to read the live corpus (or the process is restarted with the new
`logs.jsonl`). That wiring is AI Orchestration / detector-layer scope, not
Data & Simulation — confirm with whoever owns `engine.py` before the
Shootout rehearsal so the audience-visible part of the demo (Threat Map
updating) is covered by someone's task, not silently missing.

## Reproducing a specific run after the fact

Both paths write `backend/chaos_engine/logs.jsonl` and
`backend/chaos_engine/ground_truth.json` for the triggered run. To
regenerate the exact same corpus later (e.g. for the audit dossier), rerun
the underlying generator directly with the seed that was read out during the
demo:

```bash
python backend/chaos_engine/chaos_engine.py --seed <seed> --count 10000
```
