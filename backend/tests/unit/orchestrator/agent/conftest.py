"""Shared synthetic corpus for the agent tests.

Hand-built so each of the four attack signatures fires deterministically, with a
few benign events mixed in. Every event carries department/seniority so the bias
barrier has something to strip.
"""

import pytest

from backend.orchestrator.agent import InMemoryLogSource


def _ev(
    event_id,
    minute,
    action,
    *,
    second=0,
    status="success",
    source_ip="10.0.1.10",
    user_id="u0001_eng",
    session_id="sess_benign",
    resource="/auth/login",
    department="Engineering",
    seniority="mid",
):
    ts = f"2026-07-14T00:{minute:02d}:{second:02d}"
    return {
        "timestamp": ts,
        "event_id": event_id,
        "source_ip": source_ip,
        "user_id": user_id,
        "department": department,
        "seniority": seniority,
        "action": action,
        "resource": resource,
        "status": status,
        "session_id": session_id,
    }


def build_corpus():
    events = []

    # -- Benign baseline (for query_logs / Tier-1 lookups) --------------------
    events.append(_ev("BN-1", 0, "login", user_id="u0044_eng"))
    events.append(_ev("BN-2", 1, "file_access", user_id="u0032_fin"))

    # -- Brute force: 10 failed external logins within one 5-min window (20s
    #    apart, so 10 events land inside 3 minutes), then a success -----------
    for i in range(10):
        events.append(_ev(
            f"BF-{i:02d}", i // 3, "login", second=(i % 3) * 20, status="failure",
            source_ip="203.0.113.9", user_id="uvictim_eng",
            session_id="-", resource="/auth/login",
        ))
    events.append(_ev(
        "BF-OK", 4, "login", status="success",
        source_ip="203.0.113.9", user_id="uvictim_eng", session_id="-",
    ))

    # -- Privilege escalation: 2 sudo_exec, same session, no prior history ----
    events.append(_ev("PE-1", 10, "sudo_exec", user_id="upe_eng",
                      session_id="sess_pe", resource="/bin/sudo"))
    events.append(_ev("PE-2", 11, "sudo_exec", user_id="upe_eng",
                      session_id="sess_pe", resource="/bin/sudo"))

    # -- Lateral movement: ssh_connect to 5 distinct internal hosts ----------
    for i in range(5):
        events.append(_ev(
            f"LM-{i}", 20 + i, "ssh_connect", source_ip="10.0.5.7",
            user_id="ulm_eng", session_id="sess_lm",
            resource=f"10.0.2.{i + 1}",
        ))

    # -- Data exfiltration: 10 external file_download in one session ----------
    for i in range(10):
        events.append(_ev(
            f"EX-{i:02d}", 30 + i, "file_download", source_ip="198.51.100.7",
            user_id="uexfil_eng", session_id="sess_ex",
            resource=f"/data/hr/file{i}.csv",
        ))

    # -- Compound chain: BF → LM (linked by session_id + source_ip) ---------
    # The BF success login establishes session "sess_compound" from external IP.
    # The same session is then used for lateral movement SSH hops.  This gives
    # the causal chain linker shared attributes to connect the two incidents.
    compound_ip = "203.0.113.50"
    for i in range(10):
        events.append(_ev(
            f"CBF-{i:02d}", 42 + (i // 3), "login", second=(i % 3) * 15,
            status="failure", source_ip=compound_ip, user_id="ucompound_eng",
            session_id="-", resource="/auth/login",
        ))
    events.append(_ev(
        "CBF-OK", 46, "login", status="success",
        source_ip=compound_ip, user_id="ucompound_eng",
        session_id="sess_compound",
    ))
    # Lateral movement in the compromised session (same external IP).
    for i in range(5):
        events.append(_ev(
            f"CLM-{i}", 48 + i, "ssh_connect", source_ip=compound_ip,
            user_id="ucompound_eng", session_id="sess_compound",
            resource=f"10.0.3.{i + 1}",
        ))

    return events


@pytest.fixture
def corpus():
    return build_corpus()


@pytest.fixture
def source(corpus):
    return InMemoryLogSource(corpus)
