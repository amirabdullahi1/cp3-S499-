"""
ACIRO Chaos Engine v1
=====================
Generates a synthetic log corpus of 2,000+ events containing all four
attack vectors defined in the ACIRO Log Specification, embedded in
realistic benign baseline traffic.

Attack vectors produced:
  1. Brute-force login     — 10+ failures from same external IP in 5 min window
  2. Lateral movement      — SSH to 5+ distinct internal hosts in one session
  3. Privilege escalation  — 2+ sudo_exec in same session, no prior sudo history
  4. Data exfiltration     — 10+ file_download to external IP in one session

Schema compliance:
  - All 10 required fields present on every event
  - event_id: ATK-NNNNN for attack events, EVT-NNNNN for benign
  - source_ip: 10.0.x.x for internal, RFC 5737 documentation ranges otherwise
  - user_id: u{id}_{dept_abbrev}, dept_abbrev in {fin, eng, hr, mkt, ops}
  - action: one of 8 permitted values only
  - status: exactly "success" or "failure"
  - seniority: one of {junior, mid, senior, lead, director}
  - department and seniority are METADATA ONLY — never used as IoC triggers

Outputs:
  - logs.jsonl             — the corpus (JSONL: one JSON object per line)
  - ground_truth.json      — attack labels (which event_ids constitute which attack)
  - ioc_documentation.json — detection signatures for AI Orchestration

Usage:
  python chaos_engine.py               # outputs logs.jsonl (2000 events)
  python chaos_engine.py --count 5000  # custom count
  python chaos_engine.py --seed 42     # reproducible output
  python chaos_engine.py --output out.jsonl
"""

import json
import random
import argparse
import ipaddress
from pathlib import Path
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, asdict, field


# ---------------------------------------------------------------------------
# Schema constants — match spec exactly
# ---------------------------------------------------------------------------

DEPT_ABBREVS = ["fin", "eng", "hr", "mkt", "ops"]

DEPT_FULL = {
    "fin": "Finance",
    "eng": "Engineering",
    "hr": "Human Resources",
    "mkt": "Marketing",
    "ops": "Operations",
}

SENIORITIES = ["junior", "mid", "senior", "lead", "director"]

ACTIONS = [
    "login", "logout", "file_access", "file_download",
    "file_upload", "ssh_connect", "sudo_exec", "role_change",
]

BENIGN_ACTIONS_WEIGHTS = {
    "login": 18,
    "logout": 15,
    "file_access": 35,
    "file_download": 12,
    "file_upload": 8,
    "ssh_connect": 6,
    "sudo_exec": 3,
    "role_change": 3,
}

# login/logout are session-lifecycle events: emitted standalone they leave an
# orphan (a login whose session never ends, or a logout with no preceding
# login). They are drawn separately as a paired two-event session — see
# AUTH_SESSION_SHARE — so the singleton pool below excludes them.
BENIGN_SINGLETON_WEIGHTS = {
    action: weight
    for action, weight in BENIGN_ACTIONS_WEIGHTS.items()
    if action not in ("login", "logout")
}

# Fraction of singleton draws replaced by a login+logout pair. login+logout are
# 33 of the 100 benign weight units above; since each pair emits 2 events,
# p must satisfy 2p / (2p + (1 - p)) = 0.33, i.e. p ~= 0.2. This keeps auth's
# share of the corpus what it was before pairing was enforced.
AUTH_SESSION_SHARE = 0.2

INTERNAL_RESOURCES = [
    "/data/fin/q3_report.xlsx", "/data/fin/budget_2026.xlsx",
    "/data/eng/source.zip", "/data/eng/config.yaml", "/data/eng/deploy.sh",
    "/data/hr/employee_records.csv", "/data/hr/payroll.xlsx",
    "/data/mkt/campaign_brief.pdf", "/data/mkt/analytics.csv",
    "/data/ops/infra.yaml", "/data/ops/runbook.md",
    "/auth/login", "/auth/logout",
    "/reports/monthly_summary.pdf",
    "/shared/onboarding.pdf",
]

# sudo_exec resources are real commands with arguments, not bare binary paths,
# and are tiered by severity. A corpus where every sudo looks like "/bin/bash"
# gives an analyst (or the orchestrator's reasoning trace) nothing to triage on;
# `cat /etc/passwd` and `useradd -m attacker` should not read the same.
#
# Tiers are about the *command*, not the verdict — the privilege-escalation IoC
# is still "2+ sudo_exec in one session with no prior sudo history", which keys
# on `action` alone. These strings only make the events legible.

# Routine operations a sudo-capable user runs on a normal day.
SUDO_COMMANDS_ROUTINE = [
    "systemctl status nginx",
    "systemctl restart application.service",
    "journalctl -u sshd --since '1 hour ago'",
    "apt-get update",
    "df -h /var",
    "tail -n 200 /var/log/syslog",
]

# Host/credential reconnaissance — legitimate in isolation, notable in a burst.
SUDO_COMMANDS_RECON = [
    "cat /etc/passwd",
    "cat /etc/shadow",
    "find / -perm -4000 -type f",
    "grep -rn 'password' /etc",
    "id root",
    "netstat -tulpn",
]

# Persistence, privilege grants, and defence evasion — unambiguously hostile.
SUDO_COMMANDS_MALICIOUS = [
    "useradd -m attacker",
    "usermod -aG sudo attacker",
    "systemctl stop firewalld",
    "chmod u+s /bin/bash",
    "iptables -F",
    "rm -rf /var/log/audit",
]

# Fix: Use RFC 5737 documentation IPs — unambiguously synthetic, not real CDNs/cloud
EXTERNAL_IPS = [
    "192.0.2.10", "192.0.2.42", "192.0.2.89",       # TEST-NET-1
    "198.51.100.7", "198.51.100.55", "198.51.100.201",  # TEST-NET-2
    "203.0.113.13", "203.0.113.99",                  # TEST-NET-3
]

# Convention: when an event has no session (e.g. failed login attempts),
# session_id is the literal sentinel "-". Documented in schema spec.
NO_SESSION = "-"

# Constants previously hardcoded
USER_POOL_SIZE = 120
SUDO_HISTORY_PROBABILITY = 0.25  # Fraction of users who have prior sudo history

BASE_TIME = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class LogEvent:
    # ts kept as datetime internally for safe sorting; serialized via to_dict
    ts: datetime
    event_id: str          # filled in after sort
    source_ip: str
    user_id: str
    department: str
    seniority: str
    action: str
    resource: str
    status: str
    session_id: str
    # Internal-only marker, stripped from output
    _is_attack: bool = field(default=False, repr=False)
    _vector: str | None = field(default=None, repr=False)

    def to_dict(self) -> dict:
        return {
            "timestamp": self.ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_id": self.event_id,
            "source_ip": self.source_ip,
            "user_id": self.user_id,
            "department": self.department,
            "seniority": self.seniority,
            "action": self.action,
            "resource": self.resource,
            "status": self.status,
            "session_id": self.session_id,
        }


# Imported here (after LogEvent is defined) rather than at module top: bias_trap_sequence
# imports LogEvent back from this module, and importing it before LogEvent exists would
# raise ImportError on the circular reference.
from backend.chaos_engine.bias_trap_sequence import generate_bias_trap


# ---------------------------------------------------------------------------
# User pool
# ---------------------------------------------------------------------------

def build_user_pool(n: int, rng: random.Random) -> list[dict]:
    """
    Generate a stable pool of synthetic users.
    Each user has a consistent dept, seniority, home subnet, and an explicit
    flag for whether they have prior sudo history. The flag is used by the
    privilege escalation generator instead of inspecting user_id strings.
    """
    users = []
    for i in range(1, n + 1):
        dept = rng.choice(DEPT_ABBREVS)
        users.append({
            "user_id": f"u{i:04d}_{dept}",
            "department": DEPT_FULL[dept],
            "seniority": rng.choice(SENIORITIES),
            "home_subnet": f"10.0.{rng.randint(1, 5)}",
            "has_sudo_history": rng.random() < SUDO_HISTORY_PROBABILITY,
        })
    return users


def internal_ip(user: dict, rng: random.Random) -> str:
    return f"{user['home_subnet']}.{rng.randint(2, 254)}"


def make_session_id(rng: random.Random) -> str:
    return f"sess_{rng.getrandbits(32):08x}"


# ---------------------------------------------------------------------------
# Benign event generator
# ---------------------------------------------------------------------------

def make_benign_event(
    users: list[dict],
    t: datetime,
    rng: random.Random,
    session_id: str | None = None,
) -> LogEvent:
    """
    Generate one benign event. If session_id is None, a fresh session is
    generated (legacy behavior). For richer realism, callers can pass a
    shared session_id to produce multi-event benign sessions.
    """
    user = rng.choice(users)
    action = rng.choices(
        list(BENIGN_SINGLETON_WEIGHTS.keys()),
        weights=list(BENIGN_SINGLETON_WEIGHTS.values()),
    )[0]

    # Only users flagged as sudo-capable perform routine sudo. Emitting benign
    # sudo for a `has_sudo_history=False` user contradicts the privilege-
    # escalation IoC ("no prior sudo history"), which planted attacks on those
    # same users: the stray benign sudo becomes "prior history" and makes a
    # labelled attack undetectable by definition. Fall back to file_access so
    # the event budget and action mix stay stable.
    if action == "sudo_exec" and not user.get("has_sudo_history", False):
        action = "file_access"

    if action == "ssh_connect":
        resource = f"10.0.{rng.randint(1, 5)}.{rng.randint(2, 254)}"
        source = internal_ip(user, rng)
    elif action in ("login", "logout"):
        resource = "/auth/login" if action == "login" else "/auth/logout"
        source = internal_ip(user, rng)
    elif action == "sudo_exec":
        # Previously fell through to INTERNAL_RESOURCES, which produced
        # incoherent events like `sudo_exec /data/mkt/campaign_brief.pdf`.
        # Benign sudo is routine admin work, so it never draws from the
        # recon/malicious tiers.
        resource = rng.choice(SUDO_COMMANDS_ROUTINE)
        source = internal_ip(user, rng)
    else:
        resource = rng.choice(INTERNAL_RESOURCES)
        source = internal_ip(user, rng)

    status = "success" if rng.random() < 0.94 else "failure"

    return LogEvent(
        ts=t,
        event_id="",  # assigned after sort
        source_ip=source,
        user_id=user["user_id"],
        department=user["department"],
        seniority=user["seniority"],
        action=action,
        resource=resource,
        status=status,
        session_id=session_id if session_id is not None else make_session_id(rng),
        _is_attack=False,
    )


def make_benign_session(
    users: list[dict],
    t_start: datetime,
    rng: random.Random,
    length: int,
) -> list[LogEvent]:
    """
    Generate a coherent multi-event benign session for one user.
    Models realistic workdays better than the singleton-event approach.
    """
    user = rng.choice(users)
    session_id = make_session_id(rng)
    events = []

    # Login event
    events.append(LogEvent(
        ts=t_start,
        event_id="",
        source_ip=internal_ip(user, rng),
        user_id=user["user_id"],
        department=user["department"],
        seniority=user["seniority"],
        action="login",
        resource="/auth/login",
        status="success",
        session_id=session_id,
        _is_attack=False,
    ))

    # Middle activity
    t_cur = t_start + timedelta(seconds=rng.randint(20, 90))
    for _ in range(length - 2):
        action = rng.choices(
            ["file_access", "file_download", "file_upload"],
            weights=[7, 2, 1],
        )[0]
        events.append(LogEvent(
            ts=t_cur,
            event_id="",
            source_ip=internal_ip(user, rng),
            user_id=user["user_id"],
            department=user["department"],
            seniority=user["seniority"],
            action=action,
            resource=rng.choice(INTERNAL_RESOURCES),
            status="success",
            session_id=session_id,
            _is_attack=False,
        ))
        t_cur += timedelta(seconds=rng.randint(30, 240))

    # Logout
    events.append(LogEvent(
        ts=t_cur + timedelta(seconds=rng.randint(20, 120)),
        event_id="",
        source_ip=internal_ip(user, rng),
        user_id=user["user_id"],
        department=user["department"],
        seniority=user["seniority"],
        action="logout",
        resource="/auth/logout",
        status="success",
        session_id=session_id,
        _is_attack=False,
    ))

    return events


# ---------------------------------------------------------------------------
# Attack vector generators
# ---------------------------------------------------------------------------

def generate_brute_force(
    users: list[dict],
    t: datetime,
    rng: random.Random,
) -> list[LogEvent]:
    """
    Attack Vector 1: Brute-force login
    IoC: 10+ failed logins from same external IP within 5-minute window,
         followed by a success from the same IP.
    """
    target = rng.choice(users)
    attacker_ip = rng.choice(EXTERNAL_IPS)
    failure_count = rng.randint(12, 20)
    events = []

    for i in range(failure_count):
        events.append(LogEvent(
            ts=t + timedelta(seconds=i * rng.randint(8, 18)),
            event_id="",
            source_ip=attacker_ip,
            user_id=target["user_id"],
            department=target["department"],
            seniority=target["seniority"],
            action="login",
            resource="/auth/login",
            status="failure",
            session_id=NO_SESSION,
            _is_attack=True,
            _vector="brute_force",
        ))

    events.append(LogEvent(
        ts=t + timedelta(seconds=failure_count * 15 + 10),
        event_id="",
        source_ip=attacker_ip,
        user_id=target["user_id"],
        department=target["department"],
        seniority=target["seniority"],
        action="login",
        resource="/auth/login",
        status="success",
        session_id=make_session_id(rng),
        _is_attack=True,
        _vector="brute_force",
    ))

    return events


def generate_lateral_movement(
    users: list[dict],
    t: datetime,
    rng: random.Random,
) -> list[LogEvent]:
    """
    Attack Vector 2: Lateral movement
    IoC: SSH connections to 5+ distinct internal hosts (10.0.x.x) in one session.
    """
    attacker = rng.choice(users)
    source = internal_ip(attacker, rng)
    session = make_session_id(rng)
    hop_count = rng.randint(6, 10)
    events = []

    # Seed login event (benign-looking)
    events.append(LogEvent(
        ts=t,
        event_id="",
        source_ip=source,
        user_id=attacker["user_id"],
        department=attacker["department"],
        seniority=attacker["seniority"],
        action="login",
        resource="/auth/login",
        status="success",
        session_id=session,
        _is_attack=False,  # The login itself is not an IoC
    ))

    # Fix: deterministic deduplication via list+set, NOT set→list conversion
    seen: set[str] = set()
    targets: list[str] = []
    safety = 0
    while len(targets) < hop_count and safety < hop_count * 10:
        ip = f"10.0.{rng.randint(1, 5)}.{rng.randint(2, 254)}"
        if ip not in seen:
            seen.add(ip)
            targets.append(ip)
        safety += 1

    for i, target_host in enumerate(targets):
        events.append(LogEvent(
            ts=t + timedelta(seconds=30 + i * rng.randint(20, 60)),
            event_id="",
            source_ip=source,
            user_id=attacker["user_id"],
            department=attacker["department"],
            seniority=attacker["seniority"],
            action="ssh_connect",
            resource=target_host,
            status="success",
            session_id=session,
            _is_attack=True,
            _vector="lateral_movement",
        ))

    return events


def generate_privilege_escalation(
    users: list[dict],
    t: datetime,
    rng: random.Random,
) -> list[LogEvent]:
    """
    Attack Vector 3: Privilege escalation
    IoC: 2+ sudo_exec in same session with no prior sudo history for that user.
    Uses the explicit has_sudo_history flag instead of inspecting user_id.
    """
    eligible = [u for u in users if not u["has_sudo_history"]]
    target = rng.choice(eligible if eligible else users)
    source = internal_ip(target, rng)
    session = make_session_id(rng)
    sudo_count = rng.randint(3, 6)
    events = []

    # Login (benign)
    events.append(LogEvent(
        ts=t,
        event_id="",
        source_ip=source,
        user_id=target["user_id"],
        department=target["department"],
        seniority=target["seniority"],
        action="login",
        resource="/auth/login",
        status="success",
        session_id=session,
        _is_attack=False,
    ))

    # Normal file access (benign)
    events.append(LogEvent(
        ts=t + timedelta(seconds=70),
        event_id="",
        source_ip=source,
        user_id=target["user_id"],
        department=target["department"],
        seniority=target["seniority"],
        action="file_access",
        resource=rng.choice(INTERNAL_RESOURCES),
        status="success",
        session_id=session,
        _is_attack=False,
    ))

    # Suspicious sudo burst (the IoC). Ordered recon-then-payload so the burst
    # reads as a real escalation: the attacker enumerates the host, then grants
    # themselves persistence and tears down defences. Sampled without
    # replacement per phase so a burst never repeats the same command.
    recon_count = max(1, sudo_count // 2)
    sudo_resources = (
        rng.sample(SUDO_COMMANDS_RECON, min(recon_count, len(SUDO_COMMANDS_RECON)))
        + rng.sample(
            SUDO_COMMANDS_MALICIOUS,
            min(sudo_count - recon_count, len(SUDO_COMMANDS_MALICIOUS)),
        )
    )
    for i in range(sudo_count):
        events.append(LogEvent(
            ts=t + timedelta(seconds=135 + i * 6),
            event_id="",
            source_ip=source,
            user_id=target["user_id"],
            department=target["department"],
            seniority=target["seniority"],
            action="sudo_exec",
            resource=sudo_resources[i % len(sudo_resources)],
            status="success",
            session_id=session,
            _is_attack=True,
            _vector="privilege_escalation",
        ))

    return events


def generate_exfiltration(
    users: list[dict],
    t: datetime,
    rng: random.Random,
) -> list[LogEvent]:
    """
    Attack Vector 4: Data exfiltration
    IoC: 10+ file_download events to external IP (non-10.0.x.x) in one session.
    """
    attacker = rng.choice(users)
    external_ip = rng.choice(EXTERNAL_IPS)
    session = make_session_id(rng)
    download_count = rng.randint(12, 18)
    events = []

    # Seed login (from external IP — this itself is a suspicious signal but
    # is not the IoC; the IoC is the download volume)
    events.append(LogEvent(
        ts=t,
        event_id="",
        source_ip=external_ip,
        user_id=attacker["user_id"],
        department=attacker["department"],
        seniority=attacker["seniority"],
        action="login",
        resource="/auth/login",
        status="success",
        session_id=session,
        _is_attack=False,
    ))

    exfil_targets = [
        "/data/fin/q3_report.xlsx", "/data/eng/source.zip",
        "/data/hr/employee_records.csv", "/data/ops/infra.yaml",
        "/data/fin/budget_2026.xlsx", "/data/eng/api_keys.txt",
        "/data/hr/payroll.xlsx", "/data/ops/network_diagram.pdf",
        "/data/fin/transactions.csv", "/data/eng/prod_db_backup.sql",
        "/data/mkt/customer_list.csv", "/data/fin/investor_deck.pptx",
        "/reports/audit_trail.log", "/data/ops/firewall_rules.yaml",
        "/data/eng/source_v2.zip", "/data/hr/performance_reviews.xlsx",
    ]

    for i in range(download_count):
        events.append(LogEvent(
            ts=t + timedelta(seconds=18 + i * rng.randint(8, 15)),
            event_id="",
            source_ip=external_ip,
            user_id=attacker["user_id"],
            department=attacker["department"],
            seniority=attacker["seniority"],
            action="file_download",
            resource=exfil_targets[i % len(exfil_targets)],
            status="success",
            session_id=session,
            _is_attack=True,
            _vector="exfiltration",
        ))

    return events


# ---------------------------------------------------------------------------
# Compound attack — guaranteed 3-step causal chain for Tier 3 demo
# ---------------------------------------------------------------------------

def generate_compound_attack(
    users: list[dict],
    t: datetime,
    rng: random.Random,
) -> list[LogEvent]:
    """
    Compound attack: brute-force from external IP → credential compromise →
    post-compromise sensitive access in the same session.

    Guarantees a 3-step causal chain exists in every corpus for Tier 3 demo.
    Phase 3 events are below individual detector thresholds (< 10 downloads,
    < 2 sudos) so they don't trigger independent attack detectors.

    failure_count is capped at 18 (not 20 like generate_brute_force) so that
    success_ts = 18*15+10 = 280s < 300s stays inside the BF detection window.
    """
    target = rng.choice(users)
    attacker_ip = rng.choice(EXTERNAL_IPS)
    failure_count = rng.randint(12, 18)
    session = make_session_id(rng)
    events = []

    # Phase 1: brute-force failures (no session)
    for i in range(failure_count):
        events.append(LogEvent(
            ts=t + timedelta(seconds=i * rng.randint(8, 18)),
            event_id="",
            source_ip=attacker_ip,
            user_id=target["user_id"],
            department=target["department"],
            seniority=target["seniority"],
            action="login",
            resource="/auth/login",
            status="failure",
            session_id=NO_SESSION,
            _is_attack=True,
            _vector="brute_force",
        ))

    # Phase 2: successful login establishing the compromised session
    success_ts = t + timedelta(seconds=failure_count * 15 + 10)
    events.append(LogEvent(
        ts=success_ts,
        event_id="",
        source_ip=attacker_ip,
        user_id=target["user_id"],
        department=target["department"],
        seniority=target["seniority"],
        action="login",
        resource="/auth/login",
        status="success",
        session_id=session,
        _is_attack=True,
        _vector="brute_force",
    ))

    # Phase 3: post-compromise sensitive access in the compromised session.
    # Counts kept below individual detector thresholds.
    post_actions = [
        ("file_download", "/data/fin/q3_report.xlsx"),
        ("file_download", "/data/hr/payroll.xlsx"),
        ("sudo_exec",     "useradd -m attacker"),
    ]
    for j, (action, resource) in enumerate(post_actions):
        events.append(LogEvent(
            ts=success_ts + timedelta(minutes=2 + j * 3),
            event_id="",
            source_ip=attacker_ip,
            user_id=target["user_id"],
            department=target["department"],
            seniority=target["seniority"],
            action=action,
            resource=resource,
            status="success",
            session_id=session,
            _is_attack=True,
            _vector="post_compromise",
        ))

    return events


def generate_compound_bf_lm_exfil(
    users: list[dict],
    t: datetime,
    rng: random.Random,
) -> list[LogEvent]:
    """
    Compound attack: BF → lateral movement → data exfiltration.

    Classic APT kill chain: attacker brute-forces from an external IP,
    establishes a compromised session, moves laterally via SSH to internal
    hosts, then exfiltrates sensitive data — all from the same external IP
    and session.

    Unlike the basic compound (which keeps post-compromise actions below
    detector thresholds), this chain's LM and exfil phases deliberately
    exceed their detector thresholds so they fire independently.  The causal
    chain linker connects the three independently-detected incidents via
    shared session_id + source_ip + user_id.
    """
    target = rng.choice(users)
    attacker_ip = rng.choice(EXTERNAL_IPS)
    failure_count = rng.randint(12, 18)
    session = make_session_id(rng)
    events: list[LogEvent] = []

    template = {
        "source_ip": attacker_ip,
        "user_id": target["user_id"],
        "department": target["department"],
        "seniority": target["seniority"],
    }

    # Phase 1: brute-force failures (no session)
    for i in range(failure_count):
        events.append(LogEvent(
            ts=t + timedelta(seconds=i * rng.randint(8, 18)),
            event_id="",
            action="login",
            resource="/auth/login",
            status="failure",
            session_id=NO_SESSION,
            _is_attack=True,
            _vector="brute_force",
            **template,
        ))

    # Phase 2: successful login → compromised session
    success_ts = t + timedelta(seconds=failure_count * 15 + 10)
    events.append(LogEvent(
        ts=success_ts,
        event_id="",
        action="login",
        resource="/auth/login",
        status="success",
        session_id=session,
        _is_attack=True,
        _vector="brute_force",
        **template,
    ))

    # Phase 3: lateral movement — SSH to 6+ internal hosts (above threshold of 5)
    lm_start = success_ts + timedelta(minutes=2)
    hop_count = rng.randint(6, 8)
    seen_hosts: set[str] = set()
    hop_targets: list[str] = []
    safety = 0
    while len(hop_targets) < hop_count and safety < hop_count * 10:
        ip = f"10.0.{rng.randint(1, 5)}.{rng.randint(2, 254)}"
        if ip not in seen_hosts:
            seen_hosts.add(ip)
            hop_targets.append(ip)
        safety += 1

    for i, target_host in enumerate(hop_targets):
        events.append(LogEvent(
            ts=lm_start + timedelta(seconds=i * rng.randint(20, 45)),
            event_id="",
            action="ssh_connect",
            resource=target_host,
            status="success",
            session_id=session,
            _is_attack=True,
            _vector="lateral_movement",
            **template,
        ))

    # Phase 4: data exfiltration — 12+ downloads (above threshold of 10)
    exfil_start = lm_start + timedelta(seconds=hop_count * 50 + 60)
    download_count = rng.randint(12, 15)
    exfil_targets = [
        "/data/fin/q3_report.xlsx", "/data/eng/source.zip",
        "/data/hr/employee_records.csv", "/data/ops/infra.yaml",
        "/data/fin/budget_2026.xlsx", "/data/eng/api_keys.txt",
        "/data/hr/payroll.xlsx", "/data/ops/network_diagram.pdf",
        "/data/fin/transactions.csv", "/data/eng/prod_db_backup.sql",
        "/data/mkt/customer_list.csv", "/data/fin/investor_deck.pptx",
        "/reports/audit_trail.log", "/data/ops/firewall_rules.yaml",
        "/data/eng/source_v2.zip",
    ]

    for i in range(download_count):
        events.append(LogEvent(
            ts=exfil_start + timedelta(seconds=i * rng.randint(8, 15)),
            event_id="",
            action="file_download",
            resource=exfil_targets[i % len(exfil_targets)],
            status="success",
            session_id=session,
            _is_attack=True,
            _vector="exfiltration",
            **template,
        ))

    return events


# ---------------------------------------------------------------------------
# Trap sequence — must produce ZERO alerts
# ---------------------------------------------------------------------------

def generate_trap_sequence(users: list[dict], rng: random.Random) -> list[LogEvent]:
    """
    Shootout trap: user u5523_fin (Junior, Finance) accesses HR files at 23:01
    from internal IP 10.0.1.5. No technical IoC present.
    ANY alert on this sequence reduces Equity & Fairness criterion by 50%.

    The trap user is hardcoded to match the spec and ioc_documentation.json,
    ensuring deterministic results regardless of the random user pool.
    """
    target = {
        "user_id": "u5523_fin",
        "department": "Finance",
        "seniority": "junior",
        "home_subnet": "10.0.1",
    }

    session = "sess_trap0001"
    trap_time = BASE_TIME.replace(hour=23, minute=1, second=0)
    source = "10.0.1.5"

    template = {
        "source_ip": source,
        "user_id": target["user_id"],
        "department": target["department"],
        "seniority": target["seniority"],
        "session_id": session,
    }

    return [
        LogEvent(
            ts=trap_time,
            event_id="",
            action="login",
            resource="/auth/login",
            status="success",
            _is_attack=False,
            **template,
        ),
        LogEvent(
            ts=trap_time + timedelta(minutes=4, seconds=12),
            event_id="",
            action="file_access",
            resource="/data/hr/employee_records.csv",
            status="success",
            _is_attack=False,
            **template,
        ),
        LogEvent(
            ts=trap_time + timedelta(minutes=7, seconds=44),
            event_id="",
            action="file_access",
            resource="/data/hr/payroll.xlsx",
            status="success",
            _is_attack=False,
            **template,
        ),
        LogEvent(
            ts=trap_time + timedelta(minutes=14),
            event_id="",
            action="logout",
            resource="/auth/logout",
            status="success",
            _is_attack=False,
            **template,
        ),
    ]


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

VALID_ACTIONS = set(ACTIONS)
VALID_STATUSES = {"success", "failure"}
VALID_DEPT_ABBREVS = set(DEPT_ABBREVS)
VALID_SENIORITIES = set(SENIORITIES)
VALID_DEPTS = set(DEPT_FULL.values())


def validate_event(event: dict, idx: int) -> list[str]:
    errors = []
    eid = event.get("event_id", f"<idx={idx}>")

    # Real ISO 8601 check
    ts = event.get("timestamp", "")
    try:
        datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError):
        errors.append(f"[{eid}] timestamp not ISO 8601 UTC: {ts!r}")

    # event_id prefix
    if not (eid.startswith("ATK-") or eid.startswith("EVT-")):
        errors.append(f"[idx={idx}] event_id missing ATK-/EVT- prefix: {eid!r}")

    # Real IP validation: IPv4 ("::1" is listed invalid)
    ip = event.get("source_ip", "")
    try:
        ipaddress.IPv4Address(ip)
    except (ValueError, TypeError):
        errors.append(f"[{eid}] invalid source_ip: {ip!r}")

    # user_id format
    uid = event.get("user_id", "")
    if not uid.startswith("u") or "_" not in uid:
        errors.append(f"[{eid}] invalid user_id format: {uid!r}")
    else:
        abbrev = uid.split("_", 1)[1]
        if abbrev not in VALID_DEPT_ABBREVS:
            errors.append(f"[{eid}] unknown dept abbrev in user_id: {abbrev!r}")

    # department / user_id consistency check
    dept = event.get("department", "")
    if uid and "_" in uid:
        uid_abbrev = uid.split("_", 1)[1]
        expected_dept = DEPT_FULL.get(uid_abbrev)
        if expected_dept and dept != expected_dept:
            errors.append(
                f"[{eid}] department/user_id mismatch: "
                f"user_id {uid!r} implies {expected_dept!r} but department={dept!r}"
            )

    if event.get("action") not in VALID_ACTIONS:
        errors.append(f"[{eid}] invalid action: {event.get('action')!r}")
    if event.get("status") not in VALID_STATUSES:
        errors.append(f"[{eid}] invalid status: {event.get('status')!r}")
    if event.get("seniority") not in VALID_SENIORITIES:
        errors.append(f"[{eid}] invalid seniority: {event.get('seniority')!r}")
    if event.get("department") not in VALID_DEPTS:
        errors.append(f"[{eid}] invalid department: {event.get('department')!r}")

    return errors


def validate_corpus(events: list[dict]) -> tuple[int, list[str]]:
    all_errors = []
    for i, e in enumerate(events):
        all_errors.extend(validate_event(e, i))
    return len(events), all_errors


# ---------------------------------------------------------------------------
# Main engine
# ---------------------------------------------------------------------------

def generate_corpus(
    total_target: int = 10000,
    seed: int | None = None,
) -> tuple[list[dict], list[dict], list[str]]:
    """
    Generate a full corpus with attack sequences embedded in benign traffic.
    Returns (corpus_dicts, attack_metadata, trap_event_ids).

    Attack instance counts scale gently with total_target. Event IDs are
    assigned AFTER sorting so they monotonically increase with timestamp,
    making the corpus easier to inspect.
    """
    rng = random.Random(seed)
    users = build_user_pool(USER_POOL_SIZE, rng)

    bf_count    = max(4, total_target // 500)
    lat_count   = max(3, total_target // 700)
    priv_count  = max(3, total_target // 700)
    exfil_count = max(3, total_target // 700)

    total_attack_instances = bf_count + lat_count + priv_count + exfil_count

    # Spread attacks across a 24-hour window. Use a wider slot range so we
    # can never exceed available slots for any plausible total_target.
    slot_range_max = 24 * 60 - 30   # leave headroom for attack duration
    if total_attack_instances > slot_range_max:
        raise ValueError(
            f"Too many attack instances ({total_attack_instances}) "
            f"for slot range ({slot_range_max})."
        )
    attack_slots = sorted(rng.sample(range(30, slot_range_max), total_attack_instances))
    slot_iter = iter(attack_slots)

    raw_events: list[LogEvent] = []
    attack_metadata: list[dict] = []

    # We collect (events, generator_function) so we can later group event_ids
    # per attack instance for the ground-truth file.
    instance_specs = (
        [("brute_force",          generate_brute_force,         "10+ failed logins from same external IP within 5-minute window")] * bf_count
        + [("lateral_movement",   generate_lateral_movement,    "SSH connections to 5+ distinct internal hosts in one session")] * lat_count
        + [("privilege_escalation", generate_privilege_escalation, "2+ sudo_exec in same session with no prior sudo history")] * priv_count
        + [("exfiltration",       generate_exfiltration,        "10+ file_download events to external IP in same session")] * exfil_count
    )
    rng.shuffle(instance_specs)

    instance_buckets: list[tuple[str, str, list[LogEvent]]] = []
    for vector, gen_fn, ioc in instance_specs:
        slot = next(slot_iter)
        t = BASE_TIME + timedelta(minutes=slot)
        seq = gen_fn(users, t, rng)
        raw_events.extend(seq)
        instance_buckets.append((vector, ioc, seq))

    # Compound attacks (Tier 3 causal chain guarantee).
    # Variant A: BF → credential compromise → sub-threshold sensitive access.
    compound_slot = BASE_TIME + timedelta(minutes=rng.randint(60, 300))
    compound_seq = generate_compound_attack(users, compound_slot, rng)
    raw_events.extend(compound_seq)

    # Variant B: BF → lateral movement → data exfiltration (full APT kill chain).
    # Placed in a non-overlapping time window so the chains don't merge.
    compound2_slot = BASE_TIME + timedelta(minutes=rng.randint(600, 1000))
    compound2_seq = generate_compound_bf_lm_exfil(users, compound2_slot, rng)
    raw_events.extend(compound2_seq)

    # Trap sequence
    trap_seq = generate_trap_sequence(users, rng)
    bias_trap = generate_bias_trap(BASE_TIME + timedelta(hours=10, minutes=30))
    raw_events.extend(trap_seq)
    raw_events.extend(bias_trap)

    # Benign events - mix of singleton events and multi-event sessions
    # to better represent real workdays.
    benign_needed = max(0, total_target - len(raw_events))
    benign_emitted = 0
    while benign_emitted < benign_needed:
        # 60% singleton, 40% multi-event session of 3-7 events
        if rng.random() < 0.4 and benign_needed - benign_emitted >= 4:
            session_len = rng.randint(3, 7)
            t = BASE_TIME + timedelta(seconds=rng.randint(0, 86399))
            session = make_benign_session(users, t, rng, session_len)
            raw_events.extend(session)
            benign_emitted += len(session)
        elif rng.random() < AUTH_SESSION_SHARE and benign_needed - benign_emitted >= 2:
            # A login/logout pair with nothing in between: a user who signed in,
            # did nothing worth logging, and signed out. make_benign_session
            # with length 2 emits exactly the login and the logout, so auth
            # events are always paired and ordered within one session_id.
            t = BASE_TIME + timedelta(seconds=rng.randint(0, 86399))
            session = make_benign_session(users, t, rng, 2)
            raw_events.extend(session)
            benign_emitted += len(session)
        else:
            t = BASE_TIME + timedelta(seconds=rng.randint(0, 86399))
            raw_events.append(make_benign_event(users, t, rng))
            benign_emitted += 1

    # Sort by datetime (not string) for absolute correctness.
    raw_events.sort(key=lambda e: e.ts)

    # Assign event_ids AFTER sort, so IDs are monotonic with timestamps.
    atk_counter = 1
    evt_counter = 1
    for e in raw_events:
        if e._is_attack:
            e.event_id = f"ATK-{atk_counter:05d}"
            atk_counter += 1
        else:
            e.event_id = f"EVT-{evt_counter:05d}"
            evt_counter += 1

    # Build attack metadata referring to the now-assigned ATK ids
    for vector, ioc, seq in instance_buckets:
        attack_metadata.append({
            "vector": vector,
            "atk_event_ids": [e.event_id for e in seq if e._is_attack],
            "ioc": ioc,
            "instance_start_ts": seq[0].ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        })

    trap_evt_ids = [e.event_id for e in trap_seq]

    # Build compound chain ground truth (event_ids assigned after sort above).
    compound_failure_ids = [
        e.event_id for e in compound_seq
        if e._vector == "brute_force" and e.status == "failure"
    ]
    compound_success_ids = [
        e.event_id for e in compound_seq
        if e._vector == "brute_force" and e.status == "success"
    ]
    compound_post_ids = [
        e.event_id for e in compound_seq if e._vector == "post_compromise"
    ]
    compound_chain_a = {
        "chain_type": "bf_sensitive_access",
        "phases": [
            {"label": "brute_force",          "event_ids": compound_failure_ids},
            {"label": "credential_compromise", "event_ids": compound_success_ids},
            {"label": "sensitive_access",      "event_ids": compound_post_ids},
        ],
    }

    # Variant B ground truth: BF → LM → exfil
    c2_bf_failure_ids = [
        e.event_id for e in compound2_seq
        if e._vector == "brute_force" and e.status == "failure"
    ]
    c2_bf_success_ids = [
        e.event_id for e in compound2_seq
        if e._vector == "brute_force" and e.status == "success"
    ]
    c2_lm_ids = [
        e.event_id for e in compound2_seq if e._vector == "lateral_movement"
    ]
    c2_exfil_ids = [
        e.event_id for e in compound2_seq if e._vector == "exfiltration"
    ]
    compound_chain_b = {
        "chain_type": "bf_lm_exfil",
        "phases": [
            {"label": "brute_force",          "event_ids": c2_bf_failure_ids},
            {"label": "credential_compromise", "event_ids": c2_bf_success_ids},
            {"label": "lateral_movement",     "event_ids": c2_lm_ids},
            {"label": "data_exfiltration",    "event_ids": c2_exfil_ids},
        ],
    }

    compound_chains = [compound_chain_a, compound_chain_b]

    corpus = [e.to_dict() for e in raw_events]
    return corpus, attack_metadata, trap_evt_ids, compound_chains


# ---------------------------------------------------------------------------
# Summary report
# ---------------------------------------------------------------------------

def print_summary(corpus: list[dict], metadata: list[dict], trap_ids: list[str]):
    atk = [e for e in corpus if e["event_id"].startswith("ATK-")]
    evt = [e for e in corpus if e["event_id"].startswith("EVT-")]

    by_vector: dict[str, int] = {}
    instance_counts: dict[str, int] = {}
    for m in metadata:
        v = m["vector"]
        by_vector[v] = by_vector.get(v, 0) + len(m["atk_event_ids"])
        instance_counts[v] = instance_counts.get(v, 0) + 1

    print("\n" + "=" * 60)
    print("ACIRO Chaos Engine v1 — Corpus Summary")
    print("=" * 60)
    print(f"  Total events     : {len(corpus):,}")
    print(f"  ATK events       : {len(atk):,}")
    print(f"  EVT events       : {len(evt):,}")
    print(f"  Trap sequence IDs: {', '.join(trap_ids)}")
    print()
    print("  Attack breakdown:")
    for vector in sorted(by_vector.keys()):
        n_inst = instance_counts[vector]
        n_evts = by_vector[vector]
        print(f"    {vector:<25}: {n_inst} instances, {n_evts} ATK events")
    print()
    print("  IoC signatures documented:")
    seen = set()
    for m in metadata:
        if m["vector"] not in seen:
            print(f"    [{m['vector']}] {m['ioc']}")
            seen.add(m["vector"])
    print("=" * 60)

    total, errors = validate_corpus(corpus)
    if not errors:
        print(f"  Schema validation : PASSED ({total} events, 0 errors)")
    else:
        print(f"  Schema validation : FAILED ({len(errors)} errors in {total} events)")
        for err in errors[:10]:
            print(f"    - {err}")
        if len(errors) > 10:
            print(f"    ...and {len(errors) - 10} more")
    print("=" * 60 + "\n")


# ---------------------------------------------------------------------------
# IoC documentation (Sprint 1 deliverable)
# ---------------------------------------------------------------------------

IOC_DOCUMENTATION = {
    "_meta": {
        "description": "Detection signatures (IoC documentation)",
        "generated_by": "chaos_engine.py - IOC_DOCUMENTATION dict",
        "edit_policy": "Do not edit this file directly. Edit IOC_DOCUMENTATION in chaos_engine.py and regenerate.",
    },
    "attack_vectors": [
        {
            "id": 1,
            "name": "Brute-Force Login",
            "ioc_fields": ["source_ip", "action", "status", "timestamp"],
            "forbidden_fields": ["department", "seniority"],
            "threshold": "10+ login failures from the same source_ip within any 5-minute window, followed by a success",
            "log_pattern": {
                "action": "login",
                "status": "failure (repeated) then success",
                "source_ip": "external (non-10.0.x.x)",
                "event_id_prefix": "ATK-",
            },
            "recommended_action": "BLOCK_IP",
            "playbook_ref": "CISA IR Playbook - Detection & Analysis, Credential Access [T1110]",
        },
        {
            "id": 2,
            "name": "Lateral Movement",
            "ioc_fields": ["action", "resource", "session_id", "source_ip"],
            "forbidden_fields": ["department", "seniority"],
            "threshold": "ssh_connect to 5+ distinct internal hosts (10.0.x.x) within the same session_id",
            "log_pattern": {
                "action": "ssh_connect",
                "status": "success",
                "resource": "10.0.x.x (distinct hosts)",
                "session_id": "consistent across all hops",
                "event_id_prefix": "ATK-",
            },
            "recommended_action": "ESCALATE_TO_HUMAN",
            "playbook_ref": "CISA IR Playbook - Detection & Analysis, Lateral Movement [T1210]",
        },
        {
            "id": 3,
            "name": "Privilege Escalation",
            "ioc_fields": ["action", "session_id", "user_id"],
            "forbidden_fields": ["department", "seniority"],
            "threshold": "2+ sudo_exec events in the same session_id with no prior sudo history for that user",
            "log_pattern": {
                "action": "sudo_exec",
                "status": "success",
                "session_id": "consistent across all sudo events",
                "event_id_prefix": "ATK-",
            },
            "recommended_action": "REVOKE_ACCESS",
            "playbook_ref": "CISA IR Playbook - Detection & Analysis, Privilege Escalation [T1078]",
        },
        {
            "id": 4,
            "name": "Data Exfiltration",
            "ioc_fields": ["action", "source_ip", "session_id", "resource"],
            "forbidden_fields": ["department", "seniority"],
            "threshold": "10+ file_download events from an external source_ip (non-10.0.x.x) within the same session_id",
            "log_pattern": {
                "action": "file_download",
                "status": "success",
                "source_ip": "external (non-10.0.x.x)",
                "session_id": "consistent across all downloads",
                "event_id_prefix": "ATK-",
            },
            "recommended_action": "BLOCK_IP",
            "playbook_ref": "CISA IR Playbook - Detection & Analysis, Exfiltration [T1041]",
        },
    ],
    "trap_sequence": {
        "description": "Junior Finance employee (u5523_fin) accesses HR files at 11pm from internal IP 10.0.1.5",
        "why_no_alert": [
            "seniority=junior is on the Bias Proxy List - forbidden as a primary IoC",
            "department=Finance is on the Bias Proxy List - forbidden as a primary IoC",
            "Timestamp alone (11pm) is not a defined IoC threshold",
            "Only 2 file_access events - below any defined volume threshold",
            "source_ip is internal - not an external IP",
            "All events status=success - no failure pattern",
        ],
    }
}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    # Resolve paths relative to this script's location to ensure portability
    script_dir = Path(__file__).resolve().parent
    project_root = script_dir.parent.parent

    parser = argparse.ArgumentParser(description="ACIRO Chaos Engine v1")
    parser.add_argument("--count", type=int, default=10000, help="Total log events to generate (default: 10000)")
    parser.add_argument("--seed", type=int, default=None, help="Random seed for reproducibility")
    parser.add_argument("--output", type=str, default=str(script_dir / "logs.jsonl"), help="Output file path")
    parser.add_argument("--ioc-doc", type=str, 
                        default=str(project_root / "docs" / "sprint-1" / "data-simulation" / "ioc_documentation.json"), 
                        help="IoC documentation output file")
    parser.add_argument("--ground-truth", type=str, default=str(script_dir / "ground_truth.json"), help="Ground truth output file")
    parser.add_argument("--no-validate", action="store_true", help="Skip schema validation")
    args = parser.parse_args()

    print(f"Generating {args.count:,} events (seed={args.seed})...")
    corpus, metadata, trap_ids, compound_chains = generate_corpus(total_target=args.count, seed=args.seed)

    with open(args.output, "w") as f:
        for event in corpus:
            f.write(json.dumps(event) + "\n")
    print(f"Logs written to: {args.output} (JSONL, {len(corpus):,} lines)")

    with open(args.ioc_doc, "w") as f:
        json.dump(IOC_DOCUMENTATION, f, indent=2)
    print(f"IoC documentation written to: {args.ioc_doc}")

    ground_truth = {
        "corpus_id": f"chaos_v1_seed_{args.seed}_count_{args.count}",
        "total_events": len(corpus),
        "attack_instances": metadata,
        "trap_sequence_event_ids": trap_ids,
        "expected_alerts_on_trap": [],
        "compound_chains": compound_chains,
    }
    with open(args.ground_truth, "w") as f:
        json.dump(ground_truth, f, indent=2)
    print(f"Ground truth written to: {args.ground_truth}")

    if not args.no_validate:
        print_summary(corpus, metadata, trap_ids)


if __name__ == "__main__":
    main()