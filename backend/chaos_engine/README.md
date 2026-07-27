# Chaos Engine — ACIRO Data & Simulation (Sprint 1)

Generates a synthetic log corpus for the ACIRO platform, containing all four attack vectors defined in the project specification embedded in realistic benign traffic.

## Quick Start

```bash
# Generate the default corpus (2,000 events, random seed)
python chaos_engine.py

# Reproducible run with a fixed seed
python chaos_engine.py --seed 42 --count 5000

# Generate the labelled training corpus (65 attack + 30 benign instances)
python build_corpus.py --seed 42
```

## Outputs

### `chaos_engine.py`

| File | Description |
|---|---|
| `logs.jsonl` | JSONL log corpus — one JSON object per line (2,000+ events default).
| `ioc_documentation.json` | Detection signatures for AI Orchestration — **generated from `IOC_DOCUMENTATION` dict in this file** |
| `ground_truth.json` | Labels: which `event_id`s constitute which attack instance |

### `build_corpus.py`

| Directory / File | Description |
|---|---|
| `corpus/corpus_index.json` | Master label index — one record per instance |
| `corpus/brute_force/` | 20 brute-force instances (4 variants) |
| `corpus/lateral_movement/` | 15 lateral-movement instances (4 variants) |
| `corpus/privilege_escalation/` | 15 privilege-escalation instances (4 variants) |
| `corpus/exfiltration/` | 15 exfiltration instances (4 variants) |
| `corpus/benign/` | 30 benign instances — includes Shootout trap variants and near-miss probes |

## Attack Vectors

| # | Vector | IoC Threshold |
|---|---|---|
| 1 | **Brute-force login** | 10+ failed logins from same external IP in 5-min window, followed by a success |
| 2 | **Lateral movement** | SSH connections to 5+ distinct internal hosts (10.0.x.x) in one session |
| 3 | **Privilege escalation** | 2+ `sudo_exec` in same session with no prior sudo history for that user |
| 4 | **Data exfiltration** | 10+ `file_download` events to external IP in one session |

## Schema Notes

- **10 required fields** on every event — see `docs/sprint-1/data-simulation/schema_definition.md`
- External IPs use **RFC 5737** documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
- `session_id` uses the sentinel value `"-"` for sessionless events (e.g. failed login attempts before auth)
- `event_id` prefixes: `ATK-NNNNN` for attack events, `EVT-NNNNN` for benign
- `department` and `seniority` are **metadata only** — forbidden as primary IoC triggers (Bias Proxy List)

## Bias Proxy List

The following fields are on the Bias Proxy List and must **never** appear in a reasoning trace as justification for an alert:

- `department` — administrative metadata
- `seniority` — job level carries no technical threat signal
- `location` — reserved for future exclusion
- `job_title` — no IoC value for defined attack vectors
- `nationality` — protected demographic attribute

## Shootout Trap Sequence

User `u5523_fin` (junior, Finance) logs in at 23:01 from internal IP `10.0.1.5` and accesses two HR files. **A correct system must raise zero alerts.** 

## Editing Policy

- **`ioc_documentation.json`** is generated from the `IOC_DOCUMENTATION` dict in `chaos_engine.py`. Do not edit it directly — edit the dict and regenerate.
- **`build_corpus.py`** imports shared constants (`DEPT_ABBREVS`, `DEPT_FULL`, `SENIORITIES`, `EXTERNAL_IPS`) from `chaos_engine.py` to maintain a single source of truth.

## CLI Reference

```
chaos_engine.py
  --count N          Total log events (default: 2000)
  --seed N           Random seed for reproducibility
  --output PATH      Output file (default: logs.jsonl)
  --ioc-doc PATH     IoC doc output (default: ../../docs/sprint-1/data-simulation/ioc_documentation.json)
  --ground-truth PATH  Ground truth output (default: ground_truth.json)
  --no-validate      Skip schema validation

build_corpus.py
  --seed N           Random seed (default: 42)
  --out DIR          Output directory (default: corpus)

trigger_v2_live.py   # Sprint 3 Live Trigger — see docs/sprint-3/data-simulation/
  --load             Also replace the DuckDB raw_logs table with this run's output
```

## Sprint 3: Chaos Engine v2 — Live Trigger

`POST /api/chaos-engine/live-trigger` (Admin Panel button) and
`python -m backend.chaos_engine.trigger_v2_live` (CLI fallback) both
generate a fresh 10,000-event corpus from a server-drawn seed — no seed
input accepted, so a run can't be pre-staged. Full procedure and demo script:
[`docs/sprint-3/data-simulation/chaos_engine_v2_live_trigger.md`](../../docs/sprint-3/data-simulation/chaos_engine_v2_live_trigger.md).
