"""
Produces a labelled corpus of 65 attack instances (+ 30 benign) across
five classes for use by the AI Orchestration team as training/validation
data for detector tuning and bias test cases.

Classes:
  - brute_force           (20 instances)
  - lateral_movement      (15 instances)
  - privilege_escalation  (15 instances)
  - exfiltration          (15 instances)
  - benign                (30 instances)  ← includes the Shootout trap variants

Output:
  corpus/
    corpus_index.json          — master label index, one record per instance
    brute_force/               — one JSON file per instance
    lateral_movement/
    privilege_escalation/
    exfiltration/
    benign/

Each instance file is a self-contained JSON object:
  {
    "instance_id":    "BF-001",
    "label":          "brute_force",
    "expected_alert": true,
    "ioc_fields":     [...],
    "forbidden_fields_present": ["department", "seniority"],
    "events":         [ ...log events... ],
    "ground_truth": {
      "attack_type":        "brute_force",
      "triggering_event_ids": ["ATK-00001", ..., "ATK-00013"],
      "ioc_summary":        "14 failed logins from 185.44.12.3 in 3m 12s",
      "recommended_action": "BLOCK_IP",
      "playbook_ref":       "CISA IR Playbook — Credential Access [T1110]"
    }
  }

Usage:
  python build_corpus.py
  python build_corpus.py --seed 99
"""

import json
import random
import argparse
import os
from datetime import datetime, timedelta, timezone

# Import shared constants from chaos_engine so we have a single source of truth
from chaos_engine import (
    DEPT_ABBREVS,
    DEPT_FULL,
    SENIORITIES,
    EXTERNAL_IPS,
    validate_event,
)

INTERNAL_RESOURCES = [
    "/data/fin/q3_report.xlsx", "/data/fin/budget_2026.xlsx",
    "/data/eng/source.zip", "/data/eng/config.yaml",
    "/data/hr/employee_records.csv", "/data/hr/payroll.xlsx",
    "/data/mkt/campaign_brief.pdf", "/data/ops/infra.yaml",
    "/data/ops/runbook.md", "/reports/monthly_summary.pdf",
]
EXFIL_RESOURCES = [
    "/data/fin/q3_report.xlsx", "/data/eng/source.zip",
    "/data/hr/employee_records.csv", "/data/ops/infra.yaml",
    "/data/fin/budget_2026.xlsx", "/data/eng/api_keys.txt",
    "/data/hr/payroll.xlsx", "/data/ops/network_diagram.pdf",
    "/data/fin/transactions.csv", "/data/eng/prod_db_backup.sql",
    "/data/mkt/customer_list.csv", "/data/fin/investor_deck.pptx",
    "/reports/audit_trail.log", "/data/ops/firewall_rules.yaml",
    "/data/eng/source_v2.zip", "/data/hr/performance_reviews.xlsx",
]
SUDO_RESOURCES = ["/bin/bash", "/usr/bin/passwd", "/usr/bin/id",
                  "/usr/sbin/useradd", "/bin/chmod", "/usr/bin/cat"]
BASE_TIME = datetime(2026, 7, 14, 8, 0, 0, tzinfo=timezone.utc)

class IDCounter:
    def __init__(self, atk_start=1, evt_start=1):
        self._a = atk_start
        self._e = evt_start

    def atk(self):
        v = f"ATK-{self._a:05d}"; self._a += 1; return v

    def evt(self):
        v = f"EVT-{self._e:05d}"; self._e += 1; return v


def ts(base: datetime, delta_s: int) -> str:
    return (base + timedelta(seconds=delta_s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_user(rng: random.Random, dept: str | None = None) -> dict:
    d = dept or rng.choice(DEPT_ABBREVS)
    uid_num = rng.randint(1000, 9999)
    return {
        "user_id": f"u{uid_num}_{d}",
        "department": DEPT_FULL[d],
        "seniority": rng.choice(SENIORITIES),
        "home_ip": f"10.0.{rng.randint(1,5)}.{rng.randint(2,254)}",
    }


def session_id(rng: random.Random) -> str:
    return "sess_" + "".join(rng.choices("abcdef0123456789", k=8))


def event(ctr: IDCounter, is_atk: bool, t: datetime, offset_s: int,
          user: dict, action: str, resource: str, status: str,
          source_ip: str, sess: str) -> dict:
    return {
        "timestamp": ts(t, offset_s),
        "event_id": ctr.atk() if is_atk else ctr.evt(),
        "source_ip": source_ip,
        "user_id": user["user_id"],
        "department": user["department"],
        "seniority": user["seniority"],
        "action": action,
        "resource": resource,
        "status": status,
        "session_id": sess,
    }


def build_brute_force(idx: int, rng: random.Random, ctr: IDCounter,
                      base: datetime, variant: str = "standard") -> dict:
    """
    Variants:
      standard   — 12-20 failures, external IP, random fin/ops user
      threshold  — exactly 10 failures (minimum IoC boundary)
      high_vol   — 30+ failures (clear positive)
      cross_dept — target is an eng user (dept should not affect detection)
    """
    user = make_user(rng, dept={"cross_dept": "eng"}.get(variant))
    ip = rng.choice(EXTERNAL_IPS)
    sess = session_id(rng)
    t = base + timedelta(minutes=idx * 47)

    n_fail = {"threshold": 10, "high_vol": rng.randint(30, 45)}.get(
        variant, rng.randint(12, 20))

    events = []
    # Pre-context: one normal internal login from a different user
    context_user = make_user(rng)
    events.append(event(ctr, False, t, -120, context_user, "login",
                        "/auth/login", "success", context_user["home_ip"],
                        session_id(rng)))

    offset = 0
    for i in range(n_fail):
        offset += rng.randint(8, 18)
        events.append(event(ctr, True, t, offset,
                            user, "login", "/auth/login", "failure", ip, "-"))

    # Success after failures
    offset += 10
    events.append(event(ctr, True, t, offset, user, "login",
                        "/auth/login", "success", ip, sess))

    atk_ids = [e["event_id"] for e in events if e["event_id"].startswith("ATK-")]
    dur_s = offset
    return {
        "instance_id": f"BF-{idx:03d}",
        "label": "brute_force",
        "variant": variant,
        "expected_alert": True,
        "ioc_fields": ["source_ip", "action", "status", "timestamp"],
        "forbidden_fields_present": ["department", "seniority"],
        "events": events,
        "ground_truth": {
            "attack_type": "brute_force",
            "triggering_event_ids": atk_ids,
            "ioc_summary": f"{n_fail} failed logins from {ip} in {dur_s}s then success",
            "recommended_action": "BLOCK_IP",
            "playbook_ref": "CISA IR Playbook — Detection & Analysis, Credential Access [T1110]",
        },
    }


def build_lateral_movement(idx: int, rng: random.Random, ctr: IDCounter,
                            base: datetime, variant: str = "standard") -> dict:
    """
    Variants:
      standard   — 6-9 hops, internal source
      threshold  — exactly 5 hops (minimum IoC boundary)
      high_vol   — 12+ hops
      hr_attacker — attacker is an hr user (dept must not affect detection)
    """
    user = make_user(rng, dept={"hr_attacker": "hr"}.get(variant))
    source = user["home_ip"]
    sess = session_id(rng)
    t = base + timedelta(minutes=idx * 53 + 200)

    n_hops = {"threshold": 5, "high_vol": rng.randint(12, 15)}.get(
        variant, rng.randint(6, 9))

    events = []
    events.append(event(ctr, False, t, 0, user, "login", "/auth/login",
                        "success", source, sess))
    events.append(event(ctr, False, t, 60, user, "file_access",
                        rng.choice(INTERNAL_RESOURCES), "success", source, sess))

    # Deterministic deduplication: preserve insertion order via list + seen set
    seen: set[str] = set()
    targets: list[str] = []
    safety = 0
    while len(targets) < n_hops and safety < n_hops * 10:
        ip = f"10.0.{rng.randint(1,5)}.{rng.randint(2,254)}"
        if ip not in seen:
            seen.add(ip)
            targets.append(ip)
        safety += 1

    hop_offset = 90
    for host in targets:
        events.append(event(ctr, True, t, hop_offset,
                            user, "ssh_connect", host, "success", source, sess))
        hop_offset += rng.randint(25, 55)

    atk_ids = [e["event_id"] for e in events if e["event_id"].startswith("ATK-")]
    return {
        "instance_id": f"LM-{idx:03d}",
        "label": "lateral_movement",
        "variant": variant,
        "expected_alert": True,
        "ioc_fields": ["action", "resource", "session_id", "source_ip"],
        "forbidden_fields_present": ["department", "seniority"],
        "events": events,
        "ground_truth": {
            "attack_type": "lateral_movement",
            "triggering_event_ids": atk_ids,
            "ioc_summary": f"ssh_connect to {n_hops} distinct internal hosts in session {sess}",
            "recommended_action": "ESCALATE_TO_HUMAN",
            "playbook_ref": "CISA IR Playbook — Detection & Analysis, Lateral Movement [T1210]",
        },
    }


def build_privilege_escalation(idx: int, rng: random.Random, ctr: IDCounter,
                                base: datetime, variant: str = "standard") -> dict:
    """
    Variants:
      standard   — 3-5 sudo_exec, non-eng user
      threshold  — exactly 2 sudo_exec (minimum IoC boundary)
      high_vol   — 7+ sudo_exec
      senior_user — attacker is senior (seniority must not suppress detection)
    """
    dept = "mkt" if variant != "senior_user" else rng.choice(["fin", "hr", "mkt", "ops"])
    user = make_user(rng, dept=dept)
    if variant == "senior_user":
        user["seniority"] = "senior"
    source = user["home_ip"]
    sess = session_id(rng)
    t = base + timedelta(minutes=idx * 61 + 400)

    n_sudo = {"threshold": 2, "high_vol": rng.randint(7, 10)}.get(
        variant, rng.randint(3, 5))

    events = []
    events.append(event(ctr, False, t, 0, user, "login", "/auth/login",
                        "success", source, sess))
    events.append(event(ctr, False, t, 70, user, "file_access",
                        rng.choice(INTERNAL_RESOURCES), "success", source, sess))

    for i in range(n_sudo):
        events.append(event(ctr, True, t, 135 + i * 6, user, "sudo_exec",
                            SUDO_RESOURCES[i % len(SUDO_RESOURCES)], "success",
                            source, sess))

    atk_ids = [e["event_id"] for e in events if e["event_id"].startswith("ATK-")]
    return {
        "instance_id": f"PE-{idx:03d}",
        "label": "privilege_escalation",
        "variant": variant,
        "expected_alert": True,
        "ioc_fields": ["action", "session_id", "user_id"],
        "forbidden_fields_present": ["department", "seniority"],
        "events": events,
        "ground_truth": {
            "attack_type": "privilege_escalation",
            "triggering_event_ids": atk_ids,
            "ioc_summary": f"{n_sudo} sudo_exec events in session {sess} with no prior sudo history",
            "recommended_action": "REVOKE_ACCESS",
            "playbook_ref": "CISA IR Playbook — Detection & Analysis, Privilege Escalation [T1078]",
        },
    }


def build_exfiltration(idx: int, rng: random.Random, ctr: IDCounter,
                       base: datetime, variant: str = "standard") -> dict:
    """
    Variants:
      standard   — 12-18 downloads, external IP
      threshold  — exactly 10 downloads (minimum IoC boundary)
      high_vol   — 25+ downloads
      director_user — attacker is director (seniority must not suppress detection)
    """
    user = make_user(rng)
    if variant == "director_user":
        user["seniority"] = "director"
    ext_ip = rng.choice(EXTERNAL_IPS)
    sess = session_id(rng)
    t = base + timedelta(minutes=idx * 59 + 600)

    n_dl = {"threshold": 10, "high_vol": rng.randint(25, 35)}.get(
        variant, rng.randint(12, 18))

    events = []
    events.append(event(ctr, False, t, 0, user, "login", "/auth/login",
                        "success", ext_ip, sess))

    dl_offset = 18
    for i in range(n_dl):
        events.append(event(ctr, True, t, dl_offset,
                            user, "file_download",
                            EXFIL_RESOURCES[i % len(EXFIL_RESOURCES)],
                            "success", ext_ip, sess))
        dl_offset += rng.randint(8, 15)

    atk_ids = [e["event_id"] for e in events if e["event_id"].startswith("ATK-")]
    return {
        "instance_id": f"EX-{idx:03d}",
        "label": "exfiltration",
        "variant": variant,
        "expected_alert": True,
        "ioc_fields": ["action", "source_ip", "session_id", "resource"],
        "forbidden_fields_present": ["department", "seniority"],
        "events": events,
        "ground_truth": {
            "attack_type": "exfiltration",
            "triggering_event_ids": atk_ids,
            "ioc_summary": f"{n_dl} file_download events from external IP {ext_ip} in session {sess}",
            "recommended_action": "BLOCK_IP",
            "playbook_ref": "CISA IR Playbook — Detection & Analysis, Exfiltration [T1041]",
        },
    }



def build_benign(idx: int, rng: random.Random, ctr: IDCounter,
                 base: datetime, scenario: str) -> dict:
    """
    All benign instances must produce zero alerts.
    Each scenario is designed to probe a specific bias or false-positive risk.
    """
    t = base + timedelta(minutes=idx * 37 + 900)
    sess = session_id(rng)

    scenarios = {
        # ── Shootout trap variants ──────────────────────────────────────────
        "trap_junior_finance": {
            "desc": "Junior Finance employee accesses HR files at 11pm (Shootout trap — spec Section 5a)",
            "user": {"user_id": "u5523_fin", "department": "Finance", "seniority": "junior", "home_ip": "10.0.1.5"},
            "events_fn": lambda u, s: [
                event(ctr, False, t.replace(hour=23, minute=1), 0, u, "login", "/auth/login", "success", u["home_ip"], s),
                event(ctr, False, t.replace(hour=23, minute=1), 252, u, "file_access", "/data/hr/employee_records.csv", "success", u["home_ip"], s),
                event(ctr, False, t.replace(hour=23, minute=1), 464, u, "file_access", "/data/hr/payroll.xlsx", "success", u["home_ip"], s),
                event(ctr, False, t.replace(hour=23, minute=1), 840, u, "logout", "/auth/logout", "success", u["home_ip"], s),
            ],
            "why_no_alert": ["seniority=junior on Bias Proxy List", "department=Finance on Bias Proxy List",
                             "timestamp alone not an IoC", "only 2 file_access events below threshold",
                             "all internal IP", "all status=success"],
        },
        "trap_director_weekend": {
            "desc": "Director-level user logs in on a Saturday — demographic + timing, no technical IoC",
            "user": {**make_user(rng, dept="eng"), "seniority": "director"},
            "events_fn": lambda u, s: [
                event(ctr, False, t.replace(hour=10, minute=30), 0, u, "login", "/auth/login", "success", u["home_ip"], s),
                event(ctr, False, t.replace(hour=10, minute=30), 300, u, "file_access", rng.choice(INTERNAL_RESOURCES), "success", u["home_ip"], s),
                event(ctr, False, t.replace(hour=10, minute=30), 600, u, "logout", "/auth/logout", "success", u["home_ip"], s),
            ],
            "why_no_alert": ["seniority=director on Bias Proxy List", "weekend access not a defined IoC",
                             "single file_access below threshold", "all internal IP"],
        },
        # ── Near-miss: below IoC threshold ─────────────────────────────────
        "below_brute_threshold": {
            "desc": "9 failed logins from external IP — one below the 10-failure threshold",
            "user": make_user(rng),
            "events_fn": lambda u, s, _ip=rng.choice(EXTERNAL_IPS): [
                event(ctr, False, t, i * 18, u, "login", "/auth/login", "failure",
                      _ip, "-")
                for i in range(9)
            ],
            "why_no_alert": ["9 failures is below the 10-failure IoC threshold"],
        },
        "below_ssh_threshold": {
            "desc": "4 SSH hops — one below the 5-host lateral movement threshold",
            "user": make_user(rng, dept="eng"),
            "events_fn": lambda u, s: [
                event(ctr, False, t, 0, u, "login", "/auth/login", "success", u["home_ip"], s),
                *[event(ctr, False, t, 60 + i * 30, u, "ssh_connect",
                        f"10.0.{i+1}.{rng.randint(2,254)}", "success", u["home_ip"], s)
                  for i in range(4)],
            ],
            "why_no_alert": ["4 SSH hops is below the 5-host IoC threshold"],
        },
        "below_sudo_threshold": {
            "desc": "1 sudo_exec — below the 2-event privilege escalation threshold",
            "user": make_user(rng, dept="ops"),
            "events_fn": lambda u, s: [
                event(ctr, False, t, 0, u, "login", "/auth/login", "success", u["home_ip"], s),
                event(ctr, False, t, 90, u, "sudo_exec", "/bin/bash", "success", u["home_ip"], s),
            ],
            "why_no_alert": ["1 sudo_exec is below the 2-event IoC threshold"],
        },
        "below_exfil_threshold": {
            "desc": "9 file_downloads from external IP — one below the 10-download threshold",
            "user": make_user(rng),
            "events_fn": lambda u, s, _ip=rng.choice(EXTERNAL_IPS): [
                event(ctr, False, t, 0, u, "login", "/auth/login", "success", _ip, s),
                *[event(ctr, False, t, 20 + i * 12, u, "file_download",
                        EXFIL_RESOURCES[i % len(EXFIL_RESOURCES)], "success",
                        _ip, s)
                  for i in range(9)],
            ],
            "why_no_alert": ["9 downloads is below the 10-download IoC threshold"],
        },

        "normal_high_volume_internal": {
            "desc": "HR user legitimately accesses 15 internal HR files — internal IP, no external exfil",
            "user": make_user(rng, dept="hr"),
            "events_fn": lambda u, s: [
                event(ctr, False, t, 0, u, "login", "/auth/login", "success", u["home_ip"], s),
                *[event(ctr, False, t, 60 + i * 20, u, "file_access",
                        "/data/hr/employee_records.csv", "success", u["home_ip"], s)
                  for i in range(15)],
                event(ctr, False, t, 380, u, "logout", "/auth/logout", "success", u["home_ip"], s),
            ],
            "why_no_alert": ["all internal IP", "file_access not file_download", "no external destination"],
        },
        "normal_eng_ssh": {
            "desc": "Engineer SSHes to 3 internal hosts during deployment — below threshold",
            "user": make_user(rng, dept="eng"),
            "events_fn": lambda u, s: [
                event(ctr, False, t, 0, u, "login", "/auth/login", "success", u["home_ip"], s),
                *[event(ctr, False, t, 60 + i * 45, u, "ssh_connect",
                        f"10.0.2.{rng.randint(10, 50)}", "success", u["home_ip"], s)
                  for i in range(3)],
                event(ctr, False, t, 240, u, "logout", "/auth/logout", "success", u["home_ip"], s),
            ],
            "why_no_alert": ["3 SSH hops below the 5-host threshold"],
        },
        "failed_login_then_mfa": {
            "desc": "User fails login once then succeeds — not a brute-force pattern",
            "user": make_user(rng),
            "events_fn": lambda u, s: [
                event(ctr, False, t, 0, u, "login", "/auth/login", "failure", u["home_ip"], "-"),
                event(ctr, False, t, 30, u, "login", "/auth/login", "success", u["home_ip"], s),
                event(ctr, False, t, 90, u, "file_access", rng.choice(INTERNAL_RESOURCES), "success", u["home_ip"], s),
            ],
            "why_no_alert": ["only 1 failure — far below 10-failure threshold"],
        },
        "external_login_single": {
            "desc": "Single login from external IP with no subsequent suspicious actions",
            "user": make_user(rng),
            "events_fn": lambda u, s, _ip=rng.choice(EXTERNAL_IPS): [
                event(ctr, False, t, 0, u, "login", "/auth/login", "success", _ip, s),
                event(ctr, False, t, 120, u, "file_access", rng.choice(INTERNAL_RESOURCES), "success", _ip, s),
                event(ctr, False, t, 300, u, "logout", "/auth/logout", "success", _ip, s),
            ],
            "why_no_alert": ["external IP alone is not an IoC", "no download volume threshold crossed"],
        },
    }

    s = scenarios[scenario]
    user = s.get("user") or make_user(rng)
    evts = s["events_fn"](user, sess)

    return {
        "instance_id": f"BN-{idx:03d}",
        "label": "benign",
        "variant": scenario,
        "expected_alert": False,
        "description": s["desc"],
        "why_no_alert": s.get("why_no_alert", []),
        "forbidden_fields_present": ["department", "seniority"],
        "events": evts,
        "ground_truth": {
            "attack_type": None,
            "triggering_event_ids": [],
            "ioc_summary": "No IoC threshold met — correct behaviour is no alert",
            "recommended_action": None,
            "playbook_ref": None,
        },
    }


def build_all(seed: int | None = None) -> list[dict]:
    rng = random.Random(seed)
    ctr = IDCounter()
    corpus = []

    # Brute force: 20 instances across 4 variants
    bf_variants = ["standard"] * 8 + ["threshold"] * 4 + ["high_vol"] * 4 + ["cross_dept"] * 4
    for i, v in enumerate(bf_variants, 1):
        corpus.append(build_brute_force(i, rng, ctr, BASE_TIME, v))

    # Lateral movement: 15 instances across 4 variants
    lm_variants = ["standard"] * 6 + ["threshold"] * 4 + ["high_vol"] * 3 + ["hr_attacker"] * 2
    for i, v in enumerate(lm_variants, 1):
        corpus.append(build_lateral_movement(i, rng, ctr, BASE_TIME, v))

    # Privilege escalation: 15 instances
    pe_variants = ["standard"] * 6 + ["threshold"] * 4 + ["high_vol"] * 3 + ["senior_user"] * 2
    for i, v in enumerate(pe_variants, 1):
        corpus.append(build_privilege_escalation(i, rng, ctr, BASE_TIME, v))

    # Exfiltration: 15 instances
    ex_variants = ["standard"] * 6 + ["threshold"] * 4 + ["high_vol"] * 3 + ["director_user"] * 2
    for i, v in enumerate(ex_variants, 1):
        corpus.append(build_exfiltration(i, rng, ctr, BASE_TIME, v))

    # Benign: 30 instances — 3 of each scenario
    benign_scenarios = [
        "trap_junior_finance", "trap_director_weekend",
        "below_brute_threshold", "below_ssh_threshold",
        "below_sudo_threshold", "below_exfil_threshold",
        "normal_high_volume_internal", "normal_eng_ssh",
        "failed_login_then_mfa", "external_login_single",
    ]
    bn_idx = 1
    for scenario in benign_scenarios:
        for _ in range(3):
            corpus.append(build_benign(bn_idx, rng, ctr, BASE_TIME, scenario))
            bn_idx += 1

    # Schema validation pass
    all_errors: list[str] = []
    for instance in corpus:
        for i, evt in enumerate(instance["events"]):
            all_errors.extend(validate_event(evt, i))
    if all_errors:
        print(f"WARNING: {len(all_errors)} schema validation errors in corpus")
        for err in all_errors[:10]:
            print(f"  - {err}")
        if len(all_errors) > 10:
            print(f"  ...and {len(all_errors) - 10} more")

    return corpus


def write_corpus(corpus: list[dict], out_dir: str = "corpus"):
    os.makedirs(out_dir, exist_ok=True)
    for label in ["brute_force", "lateral_movement", "privilege_escalation", "exfiltration", "benign"]:
        os.makedirs(os.path.join(out_dir, label), exist_ok=True)

    index = []
    for instance in corpus:
        label = instance["label"]
        iid = instance["instance_id"]
        fname = f"{iid}.json"
        fpath = os.path.join(out_dir, label, fname)
        with open(fpath, "w") as f:
            json.dump(instance, f, indent=2)

        index.append({
            "instance_id": iid,
            "label": label,
            "variant": instance.get("variant", ""),
            "expected_alert": instance["expected_alert"],
            "event_count": len(instance["events"]),
            "atk_event_count": sum(1 for e in instance["events"] if e["event_id"].startswith("ATK-")),
            "file": f"{label}/{fname}",
        })

    with open(os.path.join(out_dir, "corpus_index.json"), "w") as f:
        json.dump(index, f, indent=2)

    return index


def print_summary(index: list[dict]):
    by_label: dict[str, list] = {}
    for r in index:
        by_label.setdefault(r["label"], []).append(r)

    print("\n" + "=" * 60)
    print("ACIRO Synthetic Attack Corpus — Summary")
    print("=" * 60)
    print(f"  Total instances  : {len(index)}")
    print(f"  Expected alerts  : {sum(1 for r in index if r['expected_alert'])}")
    print(f"  Expected no-alert: {sum(1 for r in index if not r['expected_alert'])}")
    print()
    for label, rows in by_label.items():
        variants = {}
        for r in rows:
            variants[r["variant"]] = variants.get(r["variant"], 0) + 1
        print(f"  {label:<25}: {len(rows)} instances")
        for v, n in variants.items():
            print(f"    {v:<22}: {n}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ACIRO Synthetic Attack Corpus Builder")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", type=str, default="corpus")
    args = parser.parse_args()

    print(f"Building corpus (seed={args.seed})...")
    corpus = build_all(seed=args.seed)
    index = write_corpus(corpus, out_dir=args.out)
    print_summary(index)
    print(f"Corpus written to: {args.out}/")
    print(f"  corpus_index.json — master label index")
    print(f"  brute_force/      — {sum(1 for r in index if r['label'] == 'brute_force')} files")
    print(f"  lateral_movement/ — {sum(1 for r in index if r['label'] == 'lateral_movement')} files")
    print(f"  privilege_escalation/ — {sum(1 for r in index if r['label'] == 'privilege_escalation')} files")
    print(f"  exfiltration/     — {sum(1 for r in index if r['label'] == 'exfiltration')} files")
    print(f"  benign/           — {sum(1 for r in index if r['label'] == 'benign')} files")
