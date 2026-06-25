import random
from datetime import datetime, timezone

from backend.chaos_engine.chaos_engine import (
    build_user_pool,
    generate_brute_force,
    generate_lateral_movement,
    generate_privilege_escalation,
    generate_exfiltration,
    validate_corpus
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
