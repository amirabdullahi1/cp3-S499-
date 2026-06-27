# Dataset Selection

SENG 499 — Project VANGUARD  |  Data & Simulation Sub-Team  |  Sprint 1

Version 1.0  |  May 2026

---

## 1. Sources for the Synthetic Log Corpus

### Generator

All log data is produced by two Python scripts in `backend/chaos_engine/`. No real-world log datasets are used — every event is synthetically generated.

| Script | Purpose | Output |
|---|---|---|
| `chaos_engine.py` | Generates 2,000+ log events with four embedded attack sequences in realistic benign traffic | `logs.jsonl`, `ground_truth.json`, `ioc_documentation.json` |
| `build_corpus.py` | Generates 95 labelled instances (65 attack + 30 benign) across 5 categories for detector training and bias testing | `corpus/` directory with per-class subdirectories and `corpus_index.json` |

**Corpus breakdown (build_corpus.py):**

| Category | Instance Count | Instance ID Prefix |
|---|---|---|
| Brute-force login | 20 (4 variants) | BF-001 to BF-020 |
| Lateral movement | 15 (4 variants) | LM-001 to LM-015 |
| Privilege escalation | 15 (4 variants) | PE-001 to PE-015 |
| Data exfiltration | 15 (4 variants) | EX-001 to EX-015 |
| Benign (includes trap and near-miss) | 30 | BN-001 to BN-030 |

`build_corpus.py` imports shared constants and the `validate_event()` function from `chaos_engine.py` to ensure schema consistency across both generators.

### Schema Source

The 10-field log schema is defined in:

- **SENG 499 Project VANGUARD specification** — Section 4 (Query Scaffolding) and the Sample Log Schema table.
- **ACIRO Log Entry Specification** — internal project document specifying field types, constraints, and validation rules.

The authoritative in-repo definition is [`schema_definition.md`](schema_definition.md), which consolidates both sources into the formal schema used by the Chaos Engine and the ACIRO API.

### Provenance

All synthetic data is original work by the Data & Simulation sub-team. The generators use:

- **RFC 5737 IP ranges** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for external IP addresses — these are IANA-reserved documentation ranges that do not correspond to real hosts.
- **Internal IP range** `10.0.0.0/8` (RFC 1918) for simulated internal network hosts.
- **Fictional user IDs, departments, and file paths** — no personally identifiable information is present.

No third-party log datasets, anonymised production logs, or external data files are used.

---

## 2. Playbook

### Current Source

**CISA Federal Government Cybersecurity Incident and Vulnerability Response Playbooks** (November 2021)

- Publisher: Cybersecurity and Infrastructure Security Agency (CISA), U.S. Department of Homeland Security
- License: U.S. Government work — not subject to copyright under 17 U.S.C. §105. Free to use, distribute, and modify.
- Format: PDF

The playbook is referenced in `ioc_documentation.json` and `attack_signatures.md` via the `playbook_ref` field on each attack vector.

### MITRE ATTACK Mappings

Each attack vector is mapped to a MITRE ATTACK technique:

| Attack Vector | MITRE Technique | CISA Playbook Section |
|---|---|---|
| Brute-force login | T1110 — Credential Access | Detection & Analysis, Credential Access |
| Lateral movement | T1210 — Exploitation of Remote Services | Detection & Analysis, Lateral Movement |
| Privilege escalation | T1078 — Valid Accounts | Detection & Analysis, Privilege Escalation |
| Data exfiltration | T1041 — Exfiltration Over C2 Channel | Detection & Analysis, Exfiltration |

- MITRE ATTACK is maintained by The MITRE Corporation and is publicly available under the [ATTACK Terms of Use](https://attack.mitre.org/resources/terms-of-use/).

### Planned Additions

The SRS recommends a hybrid approach: CISA playbook + an internal addendum covering ACIRO-specific response procedures. The internal addendum is not yet written and is expected in Sprint 2 when the RAG pipeline is implemented.

---

## 3. Third-Party Data

No third-party datasets are used in the current sprint. All data is synthetically generated. If external datasets are introduced in future sprints (e.g., for benchmarking against real-world log distributions), their license and provenance will be documented here.

---

## 4. License Summary

| Source | License | Restrictions |
|---|---|---|
| Synthetic log corpus (`chaos_engine.py`, `build_corpus.py`) | Original work — project team | None |
| CISA IR Playbooks | U.S. Government work (public domain) | None |
| MITRE ATTACK Framework | [ATTACK Terms of Use](https://attack.mitre.org/resources/terms-of-use/) | Attribution required |
| RFC 5737 / RFC 1918 IP ranges | IETF standards (public domain) | None |
