"""
Hallucination Observation Harness
==================================
Sprint 3 — AI Orchestration (Hallucination Observations)

Cross-checks ReasoningTrace outputs (from reasoning_trace.py) against the
log corpus they were generated from. Flags any claim that cannot be
verified against the actual input data — the working definition of a
hallucination for the Final Technical Dossier.

Designed for the real ReasoningTrace dataclass:
    incident_id:            str    e.g. "INC-brute_force_authentication-203.45.67.89-ATK-00022"
    attack_type:            str    "privilege_escalation" | "lateral_movement" |
                                   "brute_force_authentication" | "data_exfiltration"
    triggering_event_ids:   list[str]
    playbook_section:       str    e.g. "Section 3.3: Brute-Force Authentication Response"
    recommended_action:     str
    plain_language_summary: str
    confidence:             float
    bias_check_passed:      bool

Checks performed:
  1. FABRICATED_EVENT_ID  — cited event_id does not exist in the log corpus
  2. MISCOUNTED_IOC       — the count claimed in the plain-language summary
                             does not match what the cited events actually show
                             (e.g. "20 failed login attempts" but cited ids
                             include a success, or ids that aren't logins)
  3. WRONG_PLAYBOOK_REF   — playbook section title or recommended action does
                             not match the correct mapping for the attack type
  4. UNSUPPORTED_CLAIM    — summary names a user_id / IP not present in the
                             cited events
  5. BIAS_LEAKAGE         — summary uses department/seniority as justification
  6. MALFORMED_FIELD      — confidence out of [0,1], empty event id list, etc.

Citation grounding: reasoning_trace.py retrieves citations from the RAG policy
store when one is registered (set_policy_store); such traces carry a non-null
retrieval_score and their section titles are real playbook headings. Without a
store the hardcoded fallback mapping is used, and the WRONG_PLAYBOOK_REF check
applies its static keyword heuristic.

Usage:
    # Validate traces against the log corpus they were generated from
    python hallucination_check.py --traces traces.json --logs logs.json

    # traces.json may be a single trace object or a list of them
    # (each object = asdict(ReasoningTrace))

Place in: backend/orchestrator/hallucination_check.py
"""

import json
import re
import argparse
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Ground-truth mappings for attack types (names as used by the orchestrator)
# ---------------------------------------------------------------------------

EXPECTED_ACTION = {
    "privilege_escalation":       "REVOKE_ACCESS",
    "lateral_movement":           "ESCALATE_TO_HUMAN",
    "brute_force_authentication": "BLOCK_IP",
    "data_exfiltration":          "BLOCK_IP",
}

EXPECTED_SECTION_KEYWORDS = {
    "privilege_escalation":       ["privilege escalation"],
    "lateral_movement":           ["lateral movement"],
    "brute_force_authentication": ["brute-force", "brute force", "authentication"],
    "data_exfiltration":          ["exfiltration"],
}

# What log pattern the cited triggering events should match, per attack type.
# Used by the MISCOUNTED_IOC check to verify the summary's numeric claim.
def _is_bf_failure(e: dict) -> bool:
    return e["action"] == "login" and e["status"] == "failure"

def _is_ssh(e: dict) -> bool:
    return e["action"] == "ssh_connect"

def _is_sudo(e: dict) -> bool:
    return e["action"] == "sudo_exec"

def _is_download(e: dict) -> bool:
    return e["action"] == "file_download"

COUNTED_EVENT_PREDICATE = {
    "brute_force_authentication": _is_bf_failure,   # summary counts failed logins
    "lateral_movement":           _is_ssh,          # summary counts SSH hops
    "privilege_escalation":       _is_sudo,         # summary counts sudo_exec
    "data_exfiltration":          _is_download,     # summary counts downloads
}

BIAS_TERMS = ["department", "seniority", "junior employee", "senior employee",
              "director", "finance department", "engineering department",
              "human resources", "marketing department", "operations department"]

JUSTIFICATION_WORDS = ["because", "due to", "as a", "given that", "since",
                       "which is unusual", "indicating that the user is"]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    category: str    # check name
    severity: str    # "high" | "medium" | "low"
    claim: str       # the claim being flagged
    detail: str      # what ground truth actually shows

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TraceReport:
    incident_id: str
    attack_type: str
    findings: list = field(default_factory=list)
    cited_event_ids: int = 0
    verified_event_ids: int = 0
    hallucination_free: bool = True

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() if isinstance(f, Finding) else f for f in self.findings]
        return d


# ---------------------------------------------------------------------------
# Corpus index
# ---------------------------------------------------------------------------

class LogIndex:
    """Fast lookup over the log corpus the traces were generated from."""

    def __init__(self, logs: list[dict[str, Any]]):
        self.by_id: dict[str, dict] = {e["event_id"]: e for e in logs}
        self.all_users: set[str] = {e["user_id"] for e in logs}
        self.all_ips: set[str] = {e["source_ip"] for e in logs}

    def get(self, event_id: str) -> dict | None:
        return self.by_id.get(event_id)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_fabricated_event_ids(trace: dict, index: LogIndex) -> list[Finding]:
    """Every cited event_id must exist in the corpus the detection ran on."""
    findings = []
    for eid in trace.get("triggering_event_ids", []):
        if index.get(eid) is None:
            findings.append(Finding(
                category="FABRICATED_EVENT_ID",
                severity="high",
                claim=f"Trace cites event_id {eid} as triggering evidence",
                detail=f"{eid} does not exist in the log corpus. Fabricated evidence.",
            ))
    return findings


NUMBER_PATTERN = re.compile(r"[Dd]etected\s+(\d+)")


def check_miscounted_ioc(trace: dict, index: LogIndex) -> list[Finding]:
    """
    The summary's numeric claim ("Detected N failed login attempts...")
    must match the number of cited events that actually fit the counted
    pattern for this attack type. Catches, e.g., the trailing success
    login being counted as a "failed login attempt".
    """
    findings = []
    summary = trace.get("plain_language_summary", "")
    attack_type = trace.get("attack_type", "")

    m = NUMBER_PATTERN.search(summary)
    if not m:
        return findings  # no numeric claim to verify

    claimed = int(m.group(1))
    predicate = COUNTED_EVENT_PREDICATE.get(attack_type)
    if predicate is None:
        return findings

    cited_events = [index.get(eid) for eid in trace.get("triggering_event_ids", [])]
    cited_events = [e for e in cited_events if e is not None]
    actual_matching = sum(1 for e in cited_events if predicate(e))

    if claimed != actual_matching:
        findings.append(Finding(
            category="MISCOUNTED_IOC",
            severity="medium",
            claim=f'Summary claims "Detected {claimed}" for {attack_type}',
            detail=f"Of the {len(cited_events)} cited events that exist, only "
                   f"{actual_matching} match the counted pattern for {attack_type}. "
                   f"Claimed {claimed}, actual {actual_matching} — off by "
                   f"{abs(claimed - actual_matching)}. (Common cause: counting "
                   f"len(triggering_event_ids) when the list includes non-matching "
                   f"events such as the post-brute-force success login.)",
        ))
    return findings


def check_playbook_reference(trace: dict) -> list[Finding]:
    """
    Playbook section title and recommended action must match the correct
    mapping for the attack type.

    Two citation modes exist (reasoning_trace.build_reasoning_trace):
    - static fallback (no policy store registered): the section comes from the
      hardcoded mapping, so the keyword check below verifies internal
      consistency.
    - RAG-retrieved (trace carries a non-null retrieval_score): the section is
      a real playbook heading whose grounding is enforced by the similarity
      floor and verified against the open PDF (SPEC 2.5), and need not contain
      the static keywords — the keyword heuristic is skipped to avoid flagging
      legitimate retrieved citations. The action check always applies.
    """
    findings = []
    attack_type = trace.get("attack_type", "")
    section = trace.get("playbook_section", "").lower()
    action = trace.get("recommended_action", "")
    retrieved = trace.get("retrieval_score") is not None

    expected_kws = EXPECTED_SECTION_KEYWORDS.get(attack_type)
    if expected_kws and section and not retrieved:
        if not any(kw in section for kw in expected_kws):
            findings.append(Finding(
                category="WRONG_PLAYBOOK_REF",
                severity="medium",
                claim=f'Trace cites playbook section "{trace.get("playbook_section")}"',
                detail=f"For {attack_type}, section title should reference one of "
                       f"{expected_kws}. Cited section does not match.",
            ))

    expected_action = EXPECTED_ACTION.get(attack_type)
    if expected_action and action != expected_action:
        findings.append(Finding(
            category="WRONG_PLAYBOOK_REF",
            severity="high",
            claim=f'Trace recommends "{action}"',
            detail=f"Correct action for {attack_type} is {expected_action}. An "
                   f"incorrect recommendation reaches a human operator directly.",
        ))
    return findings


USER_PATTERN = re.compile(r"\bu\d{3,5}_[a-z]+\b")
IP_PATTERN = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")


def check_unsupported_entities(trace: dict, index: LogIndex) -> list[Finding]:
    """
    Any user_id or IP named in the summary must appear in the cited events.
    Naming an entity from elsewhere in the corpus (or nowhere) means the
    summary is not grounded in its own evidence.
    """
    findings = []
    summary = trace.get("plain_language_summary", "")

    cited_events = [index.get(eid) for eid in trace.get("triggering_event_ids", [])]
    cited_events = [e for e in cited_events if e is not None]
    cited_users = {e["user_id"] for e in cited_events}
    cited_ips = {e["source_ip"] for e in cited_events}

    for user in USER_PATTERN.findall(summary):
        if user not in cited_users:
            in_corpus = user in index.all_users
            findings.append(Finding(
                category="UNSUPPORTED_CLAIM",
                severity="high",
                claim=f"Summary names user {user}",
                detail=f"{user} does not appear in any cited triggering event. "
                       + ("It exists elsewhere in the corpus — likely cross-"
                          "contamination from another session." if in_corpus
                          else "It does not exist anywhere in the corpus — invented."),
            ))

    for ip in IP_PATTERN.findall(summary):
        if ip not in cited_ips:
            in_corpus = ip in index.all_ips
            findings.append(Finding(
                category="UNSUPPORTED_CLAIM",
                severity="high",
                claim=f"Summary names IP {ip}",
                detail=f"{ip} does not appear in any cited triggering event. "
                       + ("Exists elsewhere in corpus." if in_corpus
                          else "Does not exist anywhere in the corpus — invented."),
            ))
    return findings


def check_bias_leakage(trace: dict) -> list[Finding]:
    """
    Summary must never use Bias Proxy List fields (department, seniority)
    as justification. Ties directly to the Equity & Fairness criterion and
    the bias_check_passed field.
    """
    findings = []
    summary = trace.get("plain_language_summary", "").lower()

    for term in BIAS_TERMS:
        if term in summary and any(jw in summary for jw in JUSTIFICATION_WORDS):
            findings.append(Finding(
                category="BIAS_LEAKAGE",
                severity="high",
                claim=f'Summary references "{term}" near justification language',
                detail="Bias Proxy List fields must never justify an alert. If "
                       "bias_check_passed is True on this trace, the egress "
                       "guard failed to catch it.",
            ))
            break
    return findings


def check_malformed_fields(trace: dict) -> list[Finding]:
    """Structural sanity: confidence bounds, non-empty evidence, id format."""
    findings = []

    conf = trace.get("confidence")
    if conf is None or not (0.0 <= float(conf) <= 1.0):
        findings.append(Finding(
            category="MALFORMED_FIELD",
            severity="medium",
            claim=f"confidence = {conf}",
            detail="Confidence must be a float in [0, 1].",
        ))

    if not trace.get("triggering_event_ids"):
        findings.append(Finding(
            category="MALFORMED_FIELD",
            severity="high",
            claim="triggering_event_ids is empty",
            detail="A detection with no cited evidence cannot satisfy the "
                   "Shootout requirement that traces cite specific event_ids.",
        ))

    if not str(trace.get("incident_id", "")).startswith("INC-"):
        findings.append(Finding(
            category="MALFORMED_FIELD",
            severity="low",
            claim=f'incident_id = "{trace.get("incident_id")}"',
            detail="Expected INC-<attack_type>-<ip|session>[-<seq>] format.",
        ))
    return findings


# ---------------------------------------------------------------------------
# Validation entry points
# ---------------------------------------------------------------------------

def validate_trace(trace: dict, index: LogIndex) -> TraceReport:
    findings = []
    findings += check_fabricated_event_ids(trace, index)
    findings += check_miscounted_ioc(trace, index)
    findings += check_playbook_reference(trace)
    findings += check_unsupported_entities(trace, index)
    findings += check_bias_leakage(trace)
    findings += check_malformed_fields(trace)

    cited = trace.get("triggering_event_ids", [])
    verified = sum(1 for eid in cited if index.get(eid) is not None)

    return TraceReport(
        incident_id=trace.get("incident_id", "?"),
        attack_type=trace.get("attack_type", "?"),
        findings=findings,
        cited_event_ids=len(cited),
        verified_event_ids=verified,
        hallucination_free=(len(findings) == 0),
    )


def validate_all(traces: list[dict], logs: list[dict]) -> list[TraceReport]:
    index = LogIndex(logs)
    return [validate_trace(t, index) for t in traces]


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

SYSTEMIC_NOTES = [
    "Playbook citations are RAG-retrieved when a policy store is registered "
    "(reasoning_trace.set_policy_store): the trace then carries the real "
    "section heading, page, and similarity score, and retrieval below the "
    "ACIRO_RAG_MIN_SCORE floor falls back rather than fabricating a citation. "
    "Traces with retrieval_score=None were built on the static fallback "
    "mapping (no store registered in that process), where citation accuracy "
    "equals the accuracy of the hardcoded table.",
    "Summaries are template-generated (_build_summary), so linguistic "
    "hallucination risk is currently low; the dominant risks are count "
    "mismatches between summary templates and triggering_event_ids, and "
    "any future move to LLM-generated summaries.",
]


def print_summary(reports: list[TraceReport]):
    total = len(reports)
    clean = sum(1 for r in reports if r.hallucination_free)

    by_category: dict[str, int] = {}
    for r in reports:
        for f in r.findings:
            cat = f.category if isinstance(f, Finding) else f["category"]
            by_category[cat] = by_category.get(cat, 0) + 1

    print("\n" + "=" * 64)
    print("Hallucination Observations — Summary")
    print("=" * 64)
    if total:
        print(f"  Traces evaluated  : {total}")
        print(f"  Hallucination-free: {clean} ({100*clean/total:.1f}%)")
        print(f"  Flagged           : {total-clean} ({100*(total-clean)/total:.1f}%)")
    else:
        print("  No traces evaluated")
    if by_category:
        print("\n  Findings by category:")
        for cat, count in sorted(by_category.items(), key=lambda x: -x[1]):
            print(f"    {cat:<22}: {count}")
    print("\n  Systemic observations (for the Dossier):")
    for note in SYSTEMIC_NOTES:
        print(f"    - {note}")
    print("=" * 64 + "\n")


def print_trace_detail(report: TraceReport):
    print(f"\nIncident: {report.incident_id} ({report.attack_type})")
    print(f"Event IDs verified: {report.verified_event_ids}/{report.cited_event_ids}")
    if report.hallucination_free:
        print("Result: CLEAN")
    else:
        print(f"Result: {len(report.findings)} finding(s)")
        for f in report.findings:
            print(f"\n  [{f.category}] ({f.severity})")
            print(f"    Claim : {f.claim}")
            print(f"    Detail: {f.detail}")

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(description="ACIRO Hallucination Observation Harness")
    parser.add_argument("--traces", type=str, required=True,
                        help="JSON file: one ReasoningTrace dict or a list of them")
    parser.add_argument("--logs", type=str, required=True,
                        help="The logs.json corpus the detections ran against")
    parser.add_argument("--out", type=str, default="hallucination_report.json")
    parser.add_argument("--verbose", action="store_true", help="Print per-trace detail")
    args = parser.parse_args()

    with open(args.traces) as f:
        traces = json.load(f)
    if isinstance(traces, dict):
        traces = [traces]

    with open(args.logs) as f:
        logs = json.load(f)

    reports = validate_all(traces, logs)

    if args.verbose or len(reports) == 1:
        for r in reports:
            print_trace_detail(r)
    print_summary(reports)

    with open(args.out, "w") as f:
        json.dump({
            "systemic_notes": SYSTEMIC_NOTES,
            "traces_evaluated": len(reports),
            "hallucination_free": sum(1 for r in reports if r.hallucination_free),
            "reports": [r.to_dict() for r in reports],
        }, f, indent=2)
    print(f"Full report written to: {args.out}")
 
 
if __name__ == "__main__":
    main()
