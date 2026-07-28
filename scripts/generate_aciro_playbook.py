#!/usr/bin/env python3
"""Generate the ACIRO Security Incident Response Playbook PDF.

This is the playbook the RAG policy store indexes and reasoning traces cite
(SPEC 2.5 requires the playbook to cover all four attack vectors, with
citations verifiable against the open PDF page). Section numbering matches the
orchestrator's citation contract (reasoning_trace.PLAYBOOK_CITATIONS):

  3.1 Lateral Movement Response          -> ESCALATE_TO_HUMAN
  3.2 Privilege Escalation Response      -> REVOKE_ACCESS
  3.3 Brute-Force Authentication Response-> BLOCK_IP
  3.4 Data Exfiltration Response         -> BLOCK_IP

Detection thresholds in the text mirror backend/orchestrator/detectors/ so the
document and the code tell the same story to an assessor.

Usage:
  python3 scripts/generate_aciro_playbook.py \
      [--out "backend/playbooks/ACIRO Security Playbook.pdf"]
"""

from __future__ import annotations

import argparse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "backend" / "playbooks" / "ACIRO Security Playbook.pdf"

TITLE = "ACIRO Security Incident Response Playbook"
SUBTITLE = (
    "Autonomous Cyber Incident Response Orchestrator (ACIRO)\n"
    "Version 1.0 - SENG 499 Sprint 3\n"
    "Applies to: synthetic enterprise environment monitored by ACIRO"
)

# (heading or None, [paragraphs])
SECTIONS: list[tuple[str | None, list[str]]] = [
    (
        "Section 1: Purpose and Scope",
        [
            "This playbook defines the response procedures the ACIRO reasoning "
            "engine cites when it detects an attack in the monitored log "
            "stream. Every reasoning trace produced by the orchestrator names "
            "the section and page of this document that justifies its "
            "recommended action, so that a human analyst can verify each "
            "recommendation against the exact procedure it came from.",
            "The playbook covers the four attack vectors ACIRO detects: "
            "brute-force authentication, privilege escalation, lateral "
            "movement, and data exfiltration. Out-of-scope threats such as "
            "phishing, malware detonation, or physical compromise are "
            "deliberately not covered here; a query about them must return no "
            "relevant section rather than a fabricated citation.",
            "ACIRO recommends actions but never executes them. The four "
            "permitted recommendation values are REVOKE_ACCESS, BLOCK_IP, "
            "ESCALATE_TO_HUMAN, and MONITOR_ONLY. Execution authority stays "
            "with the on-call analyst.",
        ],
    ),
    (
        "Section 2: Detection and Triage Overview",
        [
            "Detection operates exclusively on technical indicators of "
            "compromise: source IP addresses, login outcomes, command "
            "execution, session topology, and file transfer destinations. "
            "Demographic and organisational attributes of the users involved "
            "(department, seniority, job title, location, nationality) are "
            "physically stripped before detection and are never grounds for "
            "an alert. They may appear in a trace only as background context "
            "for the analyst, explicitly marked as ignored by detection.",
            "Each incident carries a confidence score and a complete "
            "reasoning trace citing the triggering event identifiers. Traces "
            "must cite the first and last attack event and, where relevant, "
            "the pivotal event such as the successful login that concludes a "
            "brute-force sequence.",
            "Severity triage: an incident with an active foothold (successful "
            "authentication after brute force, first-time privilege use, or "
            "confirmed outbound transfer) is handled as high severity. "
            "Pattern-only incidents without confirmed success are medium "
            "severity and may be handled with MONITOR_ONLY at analyst "
            "discretion.",
        ],
    ),
    (
        "Section 3: Attack Response Procedures",
        [
            "Sections 3.1 through 3.4 define, per attack vector: the "
            "detection indicators, the immediate response, and containment "
            "and follow-up steps. The recommended action named in each "
            "section is the only value the orchestrator may attach to an "
            "incident of that type.",
        ],
    ),
    (
        "Section 3.1: Lateral Movement Response",
        [
            "Indicators. Lateral movement across the internal network is "
            "indicated by a single session that establishes SSH connections "
            "to five or more distinct internal hosts. The pattern is scoped "
            "to one session identifier: the same number of connections spread "
            "across unrelated sessions is not lateral movement. Reference: "
            "MITRE ATT&CK T1210 (Exploitation of Remote Services) and T1021 "
            "(Remote Services).",
            "Immediate response. Recommended action: ESCALATE_TO_HUMAN. "
            "Lateral movement implies an attacker is already inside the "
            "perimeter, so automated blocking of a single address is "
            "insufficient and may alert the intruder. The analyst should "
            "review the session's SSH connection fan-out, identify the "
            "compromised origin account and host, and decide on coordinated "
            "containment.",
            "Containment and follow-up. Isolate the origin host from the "
            "network segment, invalidate the session, and force credential "
            "rotation for the account involved. Audit every host the session "
            "connected to for persistence mechanisms such as new keys, cron "
            "entries, or created accounts. Preserve authentication logs for "
            "the full session window before any host is rebuilt.",
        ],
    ),
    (
        "Section 3.2: Privilege Escalation Response",
        [
            "Indicators. Privilege escalation is indicated by two or more "
            "sudo command executions within one session by a user account "
            "with no prior history of sudo use anywhere in the corpus. "
            "First-time administrative activity is the signal; routine sudo "
            "use by an administrator with an established history is normal "
            "operations and must not alert. Reference: MITRE ATT&CK T1548 "
            "(Abuse Elevation Control Mechanism) and T1078 (Valid Accounts).",
            "Immediate response. Recommended action: REVOKE_ACCESS. Suspend "
            "the account's elevated privileges and terminate its active "
            "sessions pending review. Revocation is preferred over an IP "
            "block because the account itself, not a network address, is the "
            "compromised asset.",
            "Containment and follow-up. Review the exact commands executed "
            "with elevated rights and any files or services they touched. "
            "Determine how the account obtained sudo capability, restore "
            "affected configuration from known-good state, and re-enable "
            "access only after ownership of the account is re-verified with "
            "its holder and credentials are rotated.",
        ],
    ),
    (
        "Section 3.3: Brute-Force Authentication Response",
        [
            "Indicators. A brute-force authentication attack, including "
            "credential stuffing, is indicated by ten or more failed login "
            "attempts within a five minute window originating from a single "
            "external source IP address, in particular when followed by a "
            "successful login from that same address. The scoping key is the "
            "external source IP: failures spread across multiple addresses, "
            "or originating from the internal 10.0.0.0/8 range, do not match "
            "this pattern. Reference: MITRE ATT&CK T1110 (Brute Force).",
            "Immediate response. Recommended action: BLOCK_IP. Block the "
            "offending external address at the perimeter. If a successful "
            "login concluded the sequence, treat the targeted account as "
            "compromised: terminate its sessions and require a password "
            "reset with re-enrolment of multi-factor authentication before "
            "the next sign-in.",
            "Containment and follow-up. Verify no sessions from the blocked "
            "address survive, review activity performed by the account "
            "between the successful login and containment, and check "
            "neighbouring accounts for the same source address. Add the "
            "address to the threat intelligence watchlist and monitor for "
            "the pattern re-appearing from adjacent network ranges, which "
            "indicates a distributed retry of the same campaign.",
        ],
    ),
    (
        "Section 3.4: Data Exfiltration Response",
        [
            "Indicators. Data exfiltration is indicated by ten or more file "
            "download events within a single session transferring data to an "
            "external destination IP address. Transfers to internal "
            "addresses, and download counts below the threshold, are normal "
            "bulk activity and must not alert. Volume to an external "
            "destination is the defining signal. Reference: MITRE ATT&CK "
            "T1041 (Exfiltration Over C2 Channel) and T1048 (Exfiltration "
            "Over Alternative Protocol).",
            "Immediate response. Recommended action: BLOCK_IP. Block the "
            "external destination address to sever the transfer channel, "
            "then suspend the session that produced the transfers. Speed "
            "matters more than attribution at this stage: every additional "
            "minute of an open channel is additional data lost.",
            "Containment and follow-up. Inventory exactly which resources "
            "were downloaded, from the cited event identifiers, and classify "
            "the sensitivity of the exposed data. Determine whether the "
            "account acted under compromise or insider intent, and engage "
            "the data-protection escalation path if regulated records were "
            "involved. Retain the session's full transfer log as evidence.",
        ],
    ),
    (
        "Section 4: Post-Incident Review",
        [
            "Within five working days of closing an incident, the responding "
            "analyst reviews the reasoning trace end to end: were the cited "
            "events correct, was the playbook section appropriate, and did "
            "the recommended action match this document. Discrepancies "
            "between what the orchestrator cited and what this playbook "
            "prescribes are filed as reasoning defects.",
            "Detection thresholds in Section 3 are reviewed against the "
            "false-positive record each sprint. Threshold changes require a "
            "corresponding update to this playbook in the same change set, "
            "so the cited document never drifts from the deployed detectors.",
        ],
    ),
    (
        "Appendix A: Recommended Action Reference",
        [
            "REVOKE_ACCESS: suspend the implicated account's privileges and "
            "sessions. Used by Section 3.2 (privilege escalation).",
            "BLOCK_IP: block the implicated external address at the "
            "perimeter. Used by Section 3.3 (brute-force authentication) and "
            "Section 3.4 (data exfiltration).",
            "ESCALATE_TO_HUMAN: hand the incident to the on-call analyst "
            "without automated recommendation beyond escalation. Used by "
            "Section 3.1 (lateral movement).",
            "MONITOR_ONLY: continue observation without intervention. "
            "Reserved for medium-severity, pattern-only incidents at analyst "
            "discretion; never the primary recommendation for a confirmed "
            "attack in Sections 3.1 through 3.4.",
        ],
    ),
]


def build_pdf(out_path: Path) -> int:
    from fpdf import FPDF

    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(18, 18, 18)

    # Title page
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 20)
    pdf.ln(40)
    pdf.multi_cell(0, 10, TITLE)
    pdf.ln(6)
    pdf.set_font("Helvetica", "", 12)
    pdf.multi_cell(0, 7, SUBTITLE)
    pdf.ln(10)
    pdf.multi_cell(
        0,
        7,
        "This document is chunked and indexed into the ACIRO vector store. "
        "Reasoning traces cite its sections by page; do not renumber "
        "sections without updating the orchestrator's citation contract.",
    )

    for heading, paragraphs in SECTIONS:
        if heading and heading.startswith("Section ") and heading.count(":") and not heading.startswith("Section 3."):
            pdf.add_page()
        if heading:
            pdf.set_font("Helvetica", "B", 14)
            pdf.ln(4)
            pdf.multi_cell(0, 8, heading)
            pdf.ln(1)
        pdf.set_font("Helvetica", "", 11)
        for para in paragraphs:
            pdf.multi_cell(0, 6, para)
            pdf.ln(3)

    pdf.output(str(out_path))
    return pdf.pages_count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    pages = build_pdf(args.out)
    print(f"Wrote {args.out} ({pages} pages)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
