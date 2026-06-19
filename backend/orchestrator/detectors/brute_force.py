# ACIRO Reasoning Engine -- Brute force detection
# Should be able to run in parallel
# Brute force: 10 failed login attempts in 5 min
from datetime import datetime, timedelta
from collections import defaultdict

THRESHOLD = 10
WINDOW = timedelta(minutes=5)
WINDOW_MINUTES = 5

def parse_timestamp(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))



def detect_brute_force(logs: list[dict]) -> list[dict]:
    incidents = []

    # Filter to only failed login attempts
    failed_attempts = [
        e for e in logs
        if e.get("action") == "login" and e.get("status") == "failure"
    ]

    # For each failed attempt, store in dict with ip as key
    by_ip = defaultdict(list)
    for event in failed_attempts:
        by_ip[event["source_ip"]].append(event)

    # Look at each ip, check if > THRESHOLD of attempts
    # If yes, look at window of time
    # If THRESHOLD of attempts happens in window of time, add to incidents list
    for ip, events in by_ip.items():
        events.sort(key=lambda e: e["timestamp"])
        last_incident_end = None  # track where the last incident ended

        for i, start_event in enumerate(events):
            # Skip events that were already part of a previous incident window
            if last_incident_end and parse_timestamp(start_event["timestamp"]) <= last_incident_end:
                continue

            t0 = parse_timestamp(start_event["timestamp"])
            window_events = [
                e for e in events[i:]
                if parse_timestamp(e["timestamp"]) - t0 <= WINDOW
            ]

            if len(window_events) >= THRESHOLD:
                incidents.append({
                    "attack_type": "brute_force",
                    "recommended_action": "BLOCK_IP",
                    "triggering_iocs": [
                        f"{len(window_events)} failed logins from {ip}",
                        f"Within a {WINDOW_MINUTES}-minute window",
                        f"Window: {window_events[0]['timestamp']} → {window_events[-1]['timestamp']}",
                    ],
                    "event_ids_cited": [e["event_id"] for e in window_events],
                    "playbook_ref": "Section 3.2 — Brute Force Response",
                    "plain_language_summary": (
                        f"IP {ip} made {len(window_events)} failed login attempts within "
                        f"5 minutes. This matches a brute force pattern. "
                        f"Access from this IP should be blocked immediately pending review."
                    ),
                })
                # Move past this window before looking for another incident from same IP
                last_incident_end = parse_timestamp(window_events[-1]["timestamp"])

    return incidents