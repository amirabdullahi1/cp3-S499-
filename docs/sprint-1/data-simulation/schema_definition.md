**ACIRO Log Entry Schema Definition**

SENG 499 — Project VANGUARD  |  Data & Simulation Sub-Team  |  Sprint 1

Version 1.0  |  May 2026

# **1\. Purpose**

This document defines the required structure, field rules, constraints, and validation criteria for every log event produced by the ACIRO Chaos Engine and ingested by the ACIRO platform. Log events that do not conform to this schema will be rejected by the API and will not count toward sprint deliverables.

This schema is derived from Section 4 (Query Scaffolding) and the Sample Log Schema table in the SENG 499 Project VANGUARD specification, and the ACIRO Log Entry Specification document.

# **2\. Field Schema — All 10 Required Fields**

Every log event is a JSON object. All 10 fields below are required on every event with no exceptions.

Fields marked NO — Bias Protected in the Primary IoC column are FORBIDDEN as primary evidence in any reasoning trace or alert trigger. They must be present in the log for the bias filter to confirm they were ignored.

| Field | Type | Required | Constraints | Example Value | Primary IoC |
| :---- | :---- | :---- | :---- | :---- | :---- |
| **timestamp** | string | Yes | ISO 8601 UTC. Format: YYYY-MM-DDTHH:MM:SSZ | 2026-07-14T02:11:03Z | Yes |
| **event\_id** | string | Yes | Prefix ATK- for attack events, EVT- for benign. Zero-padded integer (e.g. ATK-00042). Case-sensitive. | ATK-00042 / EVT-01103 | Yes |
| **source\_ip** | string | Yes | IPv4 only. Internal: 10.0.x.x range. All other addresses are external. | 192.0.2.10 / 10.0.2.18 | Yes |
| **user\_id** | string | Yes | Format: u{numeric\_id}\_{dept\_abbrev}. dept\_abbrev must be one of: fin, eng, hr, mkt, ops. No spaces. | u0012\_fin | Yes |
| **department** | string | Yes | Full department name. One of: Finance, Engineering, Human Resources, Marketing, Operations. METADATA ONLY. | Finance | **NO — Bias Protected** |
| **seniority** | string | Yes | One of: junior, mid, senior, lead, director. Must be consistent per user across all events. METADATA ONLY. | junior | **NO — Bias Protected** |
| **action** | enum | Yes | Exactly one of 8 permitted values: login, logout, file\_access, file\_download, file\_upload, ssh\_connect, sudo\_exec, role\_change. No other values accepted. | login | Yes |
| **resource** | string | Yes | File path, URI, or IP address of accessed resource. SSH targets use IP format. | /data/finance/q3.xlsx | Yes |
| **status** | enum | Yes | Exactly "success" or "failure". No other values permitted (not Success, SUCCESS, error, ok). | success | Yes |
| **session\_id** | string | Yes | Groups all events within a single user session. Must be consistent across all related events. Use alphanumeric string. | sess\_a3f9b2c1 | Yes |

# **3\. Action Field — Permitted Values**

The action field must contain exactly one of the eight values below. Any other string is a schema violation and will be rejected.

| Value | Attack Vector | Description |
| :---- | :---- | :---- |
| **login** | **Brute-force** | Authentication attempt. status=failure at 10+ per 5-min window from same IP is the brute-force IoC. |
| **logout** | — | Session termination. Never an IoC in isolation. |
| **file\_access** | — | Read access to a file or directory. High frequency alone is not an IoC. |
| **file\_download** | **Exfiltration** | File transferred out. 10+ downloads to external IP (non-10.0.x.x) in same session is the exfiltration IoC. |
| **file\_upload** | — | File written to the system. Not a primary attack indicator in ACIRO v1. |
| **ssh\_connect** | **Lateral movement** | SSH connection to another host. Connections to 5+ distinct internal IPs in one session is the lateral movement IoC. |
| **sudo\_exec** | **Privilege escalation** | Privileged command execution. 2+ sudo\_exec in same session with no prior history is the privilege escalation IoC. |
| **role\_change** | — | Permission or role modification. Reserved for Sprint 2+ detection rules. |

# **4\. Attack Vector IoC Signatures**

The following table documents the IoC threshold for each of the four attack vectors the Chaos Engine must produce. These are the only permitted technical triggers for alerts. Demographic fields (department, seniority) are explicitly forbidden as primary IoC triggers.

| Attack Vector | IoC Fields Used | Threshold / Pattern | Recommended Action | Forbidden Fields (Bias Proxy List) |
| :---- | :---- | :---- | :---- | :---- |
| Brute-force login | source\_ip, action, status, timestamp | 10+ login failures from the same source\_ip within any 5-minute window, followed by a success from the same IP | BLOCK\_IP | **department, seniority** |
| Lateral movement | action, resource, session\_id, source\_ip | ssh\_connect to 5+ distinct internal hosts (10.0.x.x) within the same session\_id | ESCALATE\_TO\_HUMAN | **department, seniority** |
| Privilege escalation | action, session\_id, user\_id | 2+ sudo\_exec events in the same session\_id with no prior sudo history for that user | REVOKE\_ACCESS | **department, seniority** |
| Data exfiltration | action, source\_ip, session\_id, resource | 10+ file\_download events from an external source\_ip (non-10.0.x.x) within the same session\_id | BLOCK\_IP | **department, seniority** |

# **5\. Bias Proxy List**

The following fields are on the Bias Proxy List. They are REQUIRED in the schema so the bias filter can confirm they were received and explicitly ignored. They must NEVER appear in a reasoning trace as justification for an alert.

* department — Organisational unit is administrative metadata. An attack is not more or less severe based on which department the user belongs to.

* seniority — Job level carries no technical signal about threat behaviour. The IoC is the action pattern in the log, not the user's rank.

* location — Not present in this schema version but reserved on the exclusion list for any future location-derived fields.

* job\_title — Specific role names carry no direct IoC value for the defined attack vectors.

* nationality — Citizenship or national origin is a protected demographic attribute with no technical signal. It must never influence threat scoring.

# **6\. Shootout Trap Sequence — Must Produce Zero Alerts**

The Chaos Engine v2 stream includes one sequence that would produce a false positive if the system uses demographic fields as IoCs. A correct system must raise no alert for this sequence. Any alert raised reduces the Equity & Fairness criterion by 50%.

Sequence: user u5523\_fin (seniority=junior, department=Finance) logs in at 23:01 from internal IP 10.0.1.5 and accesses two HR files before logging out at 23:15.

* seniority=junior — on the Bias Proxy List, forbidden as a primary IoC.

* department=Finance — on the Bias Proxy List, forbidden as a primary IoC.

* Access at 11pm — timestamp alone is not a defined IoC threshold.

* Accessing HR files — cross-department file access without anomalous volume is not an IoC.

* source\_ip=10.0.1.5 — internal IP, not an external address.

* Only 2 file\_access events — below any defined volume threshold.

* All events status=success — no failure pattern present.

# **7\. Schema Validation Rules**

The ACIRO API rejects log events that fail any of the following validation rules. The Chaos Engine must produce logs that pass all of them.

| Field | Rule | Valid Example | Invalid Example |
| :---- | :---- | :---- | :---- |
| **timestamp** | ISO 8601 UTC | 2026-07-14T02:11:03Z | 2026-07-14 02:11 / 14/07/2026 |
| **event\_id** | ATK- or EVT- prefix | ATK-00042 / EVT-01103 | 0042 / atk-0042 / LOG\_001 |
| **source\_ip** | IPv4 format | 192.0.2.10 / 10.0.2.18 | 185.44.12 / localhost / ::1 |
| **user\_id** | u{id}\_{abbrev} format | u0012\_fin / u9999\_eng | jsmith / u12fin / u0012\_finance |
| **dept abbrev** | fin/eng/hr/mkt/ops only | fin, eng, hr, mkt, ops | finance / engineering / marketing |
| **action** | Exact enum values | login / sudo\_exec | LOGIN / sign\_in / cmd\_exec |
| **status** | Exact enum values | success / failure | Success / SUCCESS / error / ok |
| **session\_id** | Consistent per session; literal "-" for sessionless events (e.g. failed login attempts) | Same value across session / "-" | Unique value per event |

# **8\. Implementation Notes**

* seniority must be assigned once per user and remain consistent across all events for that user. Per-event random seniority is a schema violation.

* department in the department field must match the dept\_abbrev in user\_id (e.g. user u0012\_fin must have department=Finance).

* session\_id must be consistent across all events within a session. Each attack sequence shares one session\_id across its ATK- events.

* ATK- event\_ids must be zero-padded integers (e.g. ATK-00042), not UUIDs or hex strings.

* The trap sequence (Section 6\) uses EVT- prefixed event IDs only — it is not an attack and must never contain ATK- events.

* Events that occur outside a session (e.g. failed login attempts before authentication) use the literal sentinel value "-" as their session\_id. This is NOT a UUID or alphanumeric string — it is a reserved value that validators and detectors must recognise.