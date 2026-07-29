import random
from datetime import datetime, timezone

from backend.chaos_engine.chaos_engine import (
    build_user_pool,
    generate_brute_force,
    generate_lateral_movement,
    generate_privilege_escalation,
    generate_exfiltration,
    generate_compound_attack,
    generate_compound_bf_lm_exfil,
    generate_corpus,
    validate_corpus,
    NO_SESSION,
)

def test_generate_brute_force():
    rng = random.Random(42)
    users = build_user_pool(5, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)
    
    events = generate_brute_force(users, t, rng)
    
    # Brute force should generate 12-20 failures and 1 success
    assert len(events) >= 13
    
    # Check that all failures come from same IP and are login
    attacker_ip = events[0].source_ip
    for e in events[:-1]:
        assert e.action == "login"
        assert e.status == "failure"
        assert e.source_ip == attacker_ip
        assert getattr(e, "_is_attack") is True
        assert getattr(e, "_vector") == "brute_force"
        
    # Check the last one is success
    assert events[-1].action == "login"
    assert events[-1].status == "success"
    assert events[-1].source_ip == attacker_ip
    assert getattr(events[-1], "_is_attack") is True

def test_generate_lateral_movement():
    rng = random.Random(42)
    users = build_user_pool(5, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)
    
    events = generate_lateral_movement(users, t, rng)
    
    # First is benign login, then 6-10 ssh connections
    assert len(events) >= 7
    
    login_event = events[0]
    assert login_event.action == "login"
    assert getattr(login_event, "_is_attack") is False
    
    session_id = login_event.session_id
    targets = set()
    
    for e in events[1:]:
        assert e.action == "ssh_connect"
        assert e.status == "success"
        assert e.session_id == session_id
        assert getattr(e, "_is_attack") is True
        assert getattr(e, "_vector") == "lateral_movement"
        targets.add(e.resource)
        
    assert len(targets) >= 5
    
def test_generate_privilege_escalation():
    rng = random.Random(42)
    # Ensure at least one user has no sudo history
    users = build_user_pool(10, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)
    
    events = generate_privilege_escalation(users, t, rng)
    
    # Login, file access, then 3-6 sudo execs
    assert len(events) >= 5
    
    session_id = events[0].session_id
    sudo_events = [e for e in events if e.action == "sudo_exec"]
    
    assert len(sudo_events) >= 2
    for e in sudo_events:
        assert e.session_id == session_id
        assert e.status == "success"
        assert getattr(e, "_is_attack") is True
        assert getattr(e, "_vector") == "privilege_escalation"

def test_generate_exfiltration():
    rng = random.Random(42)
    users = build_user_pool(5, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)
    
    events = generate_exfiltration(users, t, rng)
    
    # Login + 12-18 file downloads
    assert len(events) >= 13
    
    session_id = events[0].session_id
    downloads = [e for e in events if e.action == "file_download"]
    
    assert len(downloads) >= 10
    for e in downloads:
        assert e.session_id == session_id
        assert not e.source_ip.startswith("10.0.") # External IP
        assert getattr(e, "_is_attack") is True
        assert getattr(e, "_vector") == "exfiltration"

# --- compound attack variants ------------------------------------------------

def test_generate_compound_bf_lm_exfil_structure():
    """BF → LM → exfil compound produces the right phases with correct vectors."""
    rng = random.Random(42)
    users = build_user_pool(10, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)

    events = generate_compound_bf_lm_exfil(users, t, rng)

    bf_failures = [e for e in events if e._vector == "brute_force" and e.status == "failure"]
    bf_success = [e for e in events if e._vector == "brute_force" and e.status == "success"]
    lm_events = [e for e in events if e._vector == "lateral_movement"]
    exfil_events = [e for e in events if e._vector == "exfiltration"]

    # Phase counts above detector thresholds
    assert len(bf_failures) >= 12
    assert len(bf_success) == 1
    assert len(lm_events) >= 6   # above LM threshold of 5
    assert len(exfil_events) >= 12  # above exfil threshold of 10


def test_compound_bf_lm_exfil_shared_attributes():
    """All phases share the same external IP, user, and session (post-BF success)."""
    rng = random.Random(42)
    users = build_user_pool(10, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)

    events = generate_compound_bf_lm_exfil(users, t, rng)

    # All events use the same external IP and user_id.
    ips = {e.source_ip for e in events}
    assert len(ips) == 1, f"Expected one IP across all phases, got {ips}"
    user_ids = {e.user_id for e in events}
    assert len(user_ids) == 1

    # BF failures use NO_SESSION; success + LM + exfil share one session.
    bf_failures = [e for e in events if e._vector == "brute_force" and e.status == "failure"]
    post_bf = [e for e in events if e not in bf_failures]
    assert all(e.session_id == NO_SESSION for e in bf_failures)
    sessions = {e.session_id for e in post_bf}
    assert len(sessions) == 1
    assert NO_SESSION not in sessions


def test_compound_bf_lm_exfil_temporal_ordering():
    """BF finishes before LM starts, LM finishes before exfil starts."""
    rng = random.Random(42)
    users = build_user_pool(10, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)

    events = generate_compound_bf_lm_exfil(users, t, rng)

    bf_events = [e for e in events if e._vector == "brute_force"]
    lm_events = [e for e in events if e._vector == "lateral_movement"]
    exfil_events = [e for e in events if e._vector == "exfiltration"]

    bf_end = max(e.ts for e in bf_events)
    lm_start = min(e.ts for e in lm_events)
    lm_end = max(e.ts for e in lm_events)
    exfil_start = min(e.ts for e in exfil_events)

    assert bf_end < lm_start, "BF must finish before LM starts"
    assert lm_end < exfil_start, "LM must finish before exfil starts"


def test_compound_bf_lm_exfil_ssh_targets_are_internal():
    """LM phase SSH hops target distinct internal hosts (10.0.x.x)."""
    rng = random.Random(42)
    users = build_user_pool(10, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)

    events = generate_compound_bf_lm_exfil(users, t, rng)
    lm_events = [e for e in events if e._vector == "lateral_movement"]

    hosts = {e.resource for e in lm_events}
    assert all(h.startswith("10.0.") for h in hosts)
    assert len(hosts) >= 5, "LM must reach 5+ distinct internal hosts"


def test_generate_corpus_returns_two_compound_chains():
    """generate_corpus should produce ground truth for both compound variants."""
    corpus, metadata, trap_ids, compound_chains = generate_corpus(
        total_target=2000, seed=42
    )
    assert isinstance(compound_chains, list)
    assert len(compound_chains) == 2
    chain_types = {c["chain_type"] for c in compound_chains}
    assert chain_types == {"bf_sensitive_access", "bf_lm_exfil"}

    # Each chain's phases should have event IDs assigned.
    for chain in compound_chains:
        for phase in chain["phases"]:
            assert len(phase["event_ids"]) > 0, (
                f"Phase {phase['label']} in {chain['chain_type']} has no event IDs"
            )
            assert all(eid.startswith("ATK-") for eid in phase["event_ids"])


def test_schema_validation_success():
    rng = random.Random(42)
    users = build_user_pool(5, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)
    
    # Generate some valid events
    events = generate_brute_force(users, t, rng)
    
    # Give them ATK- event IDs since validation requires ATK- or EVT-
    for i, e in enumerate(events):
        e.event_id = f"ATK-{i:05d}"
        
    corpus = [e.to_dict() for e in events]
    total, errors = validate_corpus(corpus)
    
    assert len(errors) == 0

def test_schema_validation_failure():
    rng = random.Random(42)
    users = build_user_pool(5, rng)
    t = datetime(2026, 7, 14, 0, 0, 0, tzinfo=timezone.utc)
    
    # Generate some valid events
    events = generate_brute_force(users, t, rng)
    for i, e in enumerate(events):
        e.event_id = f"ATK-{i:05d}"
        
    corpus = [e.to_dict() for e in events]
    
    # Corrupt one event intentionally
    corpus[0]["action"] = "invalid_action"
    corpus[0]["source_ip"] = "not.an.ip"
    
    total, errors = validate_corpus(corpus)
    assert len(errors) > 0
    
    error_messages = " ".join(errors)
    assert "invalid action" in error_messages
    assert "invalid source_ip" in error_messages
