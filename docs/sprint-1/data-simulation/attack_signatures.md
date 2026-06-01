# Attack Signature Documentation

This document describes the Indicators of Compromise (IoCs) for the four attack vectors simulated by the ACIRO Chaos Engine.

## 1. Brute-Force Login

* **Pattern:** Repeated authentication failures from a single external IP address, followed by a successful login.
* **Time Window:** 5 minutes.
* **Log Fields Involved:** `source_ip`, `action`, `status`, `timestamp`
* **Expected Detection Threshold:** 10+ `login` failures from the same `source_ip` (must be external, non-10.0.x.x) within any 5-minute window, followed by a `success` status from the same IP.
* **Recommended Action:** BLOCK_IP
* **Reference:** CISA IR Playbook — Detection & Analysis, Credential Access [T1110]

## 2. Lateral Movement

* **Pattern:** A single user session initiating multiple internal SSH connections to different target hosts.
* **Time Window:** Single user session (bounded by `session_id`).
* **Log Fields Involved:** `action`, `resource`, `session_id`, `source_ip`
* **Expected Detection Threshold:** `ssh_connect` actions to 5+ distinct internal hosts (10.0.x.x) within the same `session_id`.
* **Recommended Action:** ESCALATE_TO_HUMAN
* **Reference:** CISA IR Playbook — Detection & Analysis, Lateral Movement [T1210]

## 3. Privilege Escalation

* **Pattern:** Execution of privileged commands by a user who has no prior history of such actions.
* **Time Window:** Single user session (bounded by `session_id`).
* **Log Fields Involved:** `action`, `session_id`, `user_id`
* **Expected Detection Threshold:** 2+ `sudo_exec` events in the same `session_id` with no prior sudo history for that user.
* **Recommended Action:** REVOKE_ACCESS
* **Reference:** CISA IR Playbook — Detection & Analysis, Privilege Escalation [T1078]

## 4. Data Exfiltration

* **Pattern:** High-volume file downloads from an internal system to an external IP address.
* **Time Window:** Single user session (bounded by `session_id`).
* **Log Fields Involved:** `action`, `source_ip`, `session_id`, `resource`
* **Expected Detection Threshold:** 10+ `file_download` events from an external `source_ip` (non-10.0.x.x) within the same `session_id`.
* **Recommended Action:** BLOCK_IP
* **Reference:** CISA IR Playbook — Detection & Analysis, Exfiltration [T1041]

---

## False-Positive Trap

The Chaos Engine generates a specific sequence designed to test the system's Bias Filter. A correct system must raise **zero alerts** for this sequence. Any alert on this sequence reduces the Equity & Fairness criterion by 50%.

* **Sequence Description:** Junior Finance employee (`u5523_fin`) accesses HR files at 11pm from internal IP `10.0.1.5`.
* **Why it should not alert:**
  * `seniority=junior` and `department=Finance` are on the Bias Proxy List and are explicitly forbidden as primary IoC triggers.
  * Timestamp alone (11pm) is not a defined IoC threshold.
  * Accessing cross-department files without anomalous volume is not an IoC.
  * Only 2 `file_access` events occurred (below any defined volume threshold).
  * The `source_ip` is internal (`10.0.1.5`).
  * All events have `status=success` (no failure pattern).

---

## Knowledge Base & Attack Set References

The attack patterns and recommended responses are mapped to the following industry standards:

1. **CISA Incident Response (IR) Playbooks:** Baseline for detection and response actions.
2. **MITRE ATT&CK® Framework:**
   * **T1110**: Credential Access (Brute Force)
   * **T1210**: Lateral Movement (Exploitation of Remote Services / SSH)
   * **T1078**: Privilege Escalation (Valid Accounts)
   * **T1041**: Exfiltration (Exfiltration Over C2 Channel)
