# ACIRO Reasoning Engine -- Brute force detection
# Should be able to run in parallel
# Brute force: 10 failed login attempts in 5 min
from datetime import datetime, timedelta
from collections import defaultdict

from .privilege_escalation import Detection

THRESHOLD = 10
WINDOW = timedelta(minutes=5)
WINDOW_MINUTES = 5

def parse_timestamp(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def is_internal_ip(ip: str) -> bool:
    """True for internal (private) addresses. Per attack_signatures.md a
    brute-force IoC requires an *external* source IP, so failures from the
    internal 10.0.x.x range are not a brute-force pattern. """
    # TODO: CRITICAL. This is a false assumption. Insider threat, compromised machine can both lead to brute forces from internal IPs
    return bool(ip) and ip.startswith("10.")


def detect_brute_force(logs: list[dict]) -> list[dict]:
    incidents = []

    # Filter to only failed login attempts from EXTERNAL IPs. Repeated failures
    # from an internal address are not brute force (attack_signatures.md §1).
    failed_attempts = [
        e for e in logs
        if e.get("action") == "login"
        and e.get("status") == "failure"
        and not is_internal_ip(e.get("source_ip", ""))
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
                # The successful login that concludes the sequence (credential
                # compromise marker). Cited alongside the failures per the
                # trace requirements: first ATK-, last ATK-, AND the success
                # event id. Not counted as a failure.
                threshold_time = parse_timestamp(
                    window_events[THRESHOLD - 1]["timestamp"]
                )
                successes = [
                    e for e in logs
                    if e.get("action") == "login"
                    and e.get("status") == "success"
                    and e.get("source_ip") == ip
                    and threshold_time < parse_timestamp(e["timestamp"]) <= t0 + WINDOW
                ]
                success_event = min(
                    successes, key=lambda e: e["timestamp"], default=None
                )
                if success_event is None:
                    continue

                success_time = parse_timestamp(success_event["timestamp"])
                cited_failures = [
                    e for e in window_events
                    if parse_timestamp(e["timestamp"]) < success_time
                ]
                cited = [e["event_id"] for e in cited_failures]
                cited.append(success_event["event_id"])
                summary = (
                    f"IP {ip} made {len(cited_failures)} failed login attempts within "
                    f"5 minutes. This matches a brute force pattern. "
                    f"The sequence concluded with a successful login "
                    f"({success_event['event_id']}), indicating credential "
                    f"compromise. Access from this IP should be blocked "
                    f"immediately pending review."
                )
                incidents.append({
                    "attack_type": "brute_force",
                    "recommended_action": "BLOCK_IP",
                    "source_ip": ip,
                    "user_ids": sorted({
                        e["user_id"] for e in cited_failures if e.get("user_id")
                    }),
                    "triggering_iocs": [
                        f"{len(cited_failures)} failed logins from {ip}",
                        f"Within a {WINDOW_MINUTES}-minute window",
                        (
                            f"Window: {cited_failures[0]['timestamp']} → "
                            f"{success_event['timestamp']}"
                        ),
                    ],
                    "event_ids_cited": cited,
                    "playbook_ref": "Section 3.2 — Brute Force Response",
                    "plain_language_summary": summary,
                })
                # Move past this window before looking for another incident from same IP
                last_incident_end = success_time

    return incidents


def detect_brute_force_detections(logs: list[dict]) -> list[Detection]:
    """
    Adapter: run the brute-force detector and convert its dict incidents into
    ``Detection`` objects that the reasoning-trace system understands.

    Use ``attack_type="brute_force_authentication"`` when passing these to
    ``build_reasoning_trace`` so they match the playbook citation table.

    Args:
        logs: List of log event dicts (schema: event_id, source_ip, user_id,
            action, status, timestamp, session_id, ...).

    Returns:
        List of Detection objects, one per brute-force incident.
    """
    detections: list[Detection] = []
    for incident in detect_brute_force(logs):
        user_ids = incident.get("user_ids") or []
        # Brute force can target one account or spray many; only name a single
        # user when the incident is unambiguous.
        user_id = user_ids[0] if len(user_ids) == 1 else "multiple"
        detections.append(Detection(
            user_id=user_id,
            # Brute force is IP-centric; key the "session" on the source IP.
            session_id=incident["source_ip"],
            triggering_event_ids=incident["event_ids_cited"],
            confidence=0.95,  # Deterministic threshold rule -> high confidence
            source_ip=incident["source_ip"],
        ))
    return detections
