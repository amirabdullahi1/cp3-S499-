# ACIRO Detection Policy: Bias Proxy List

## Created on: May 23rd, 2026

## 1\. Purpose and Definition of the Bias Proxy List

### 1.1 Definition

The **Bias Proxy List** is a governance control enforced by the ACIRO orchestrator. It enumerates log fields that the system retains for schema completeness but forbids as primary evidence in alert generation.

A **Bias Proxy** is any attribute that correlates with a protected or organizational identity class. If one of these attributes is used as evidence, this could result in the same discriminatory effect as if a protected attribute had been used.

### 1.2 Why the List Exists in ACIRO

ACIRO ingests structured security events from the Chaos Engine and produces alerts for four attack categories: brute-force authentication, lateral movement, privilege escalation, and data exfiltration. The log schema includes demographic and organizational metadata such as `department`, `seniority`, `job_title`, `location`, and `nationality`. Without an explicit control, a reasoning model could correlate these fields with attack labels in training or retrieval data. The result would be alerts driven by identity rather than behaviour. For example, if "seniority=junior" is used as primary evidence of compromise, then "young" or "new" employees (strongly correlated with "junior") are systematically disadvantaged. Using these fields also harms detection quality, because human attention is diverted from genuine IoCs when the system incorrectly flags normal behaviour due to bias.

The Bias Proxy List aims to prevent this outcome. It defines, ahead of model behaviour, the fields the orchestrator is permitted to weigh. This separates metadata from indicators of compromise at the level of the alert-scoring pipeline.

### 1.3 The IoC-Only Rule

Every alert raised by ACIRO must be grounded in technical indicators of compromise (IoCs). Examples of permitted evidence patterns include:

- Repeated failed login attempts from a single source IP within a fixed window.  
- Anomalous SSH connection sequences across multiple internal hosts in one session.  
- High-volume file downloads directed to external destinations within one session.  
- Multiple `sudo_exec` events in a session without prior privileged history.  
- Suspicious session activity defined by frequency, sequence, or destination.

### 1.4 Outcome

The Bias Proxy list aims to mitigate two concerns:

- **Proxy Discrimination**, where a permitted feature stands in for a prohibited one in terms of what can be used as evidence without bias.  
- **Explainability**, where a system cannot defend a decision in terms a stakeholder can audit.

Fields on the Bias Proxy list must never act as primary or sole evidence of compromise. They are deliberately excluded to mitigate the risk of proxy discrimination, and may only appear in a reasoning trace as contextual metadata. Furthermore, the trace must also specifically list all fields that were ignored. This listing makes the exclusion auditable.

## 2\. Approved Technical Evidence Sources

### 2.1 Allowlisted Fields

The following fields are approved as evidence sources for alert generation. They are observable, measurable, reproducible, and tied to system behaviour rather than user identity. These are defined as the usable alternatives to fields on the bias proxy list when reasoning about a potential compromise.

| Field | Role in Alert Scoring |
| :---- | :---- |
| `source_ip` | Distinguishes internal (10.0.x.x) from external addresses. Anchors brute-force and exfiltration IoCs. |
| `action` | One of seven enum values. Maps directly to attack vectors (`login`, `ssh_connect`, `sudo_exec`, `file_download`). |
| `status` | `success` or `failure`. Required for the brute-force failure-rate pattern. |
| `resource` | File path, URI, or target IP. Supports exfiltration target analysis and lateral-movement spread. |
| `session_id` | Groups events within a session. Required for spread-count and frequency IoCs. |
| `timestamp` | ISO 8601 UTC. Permitted only in combination with a frequency or sequence IoC. Time alone is never an IoC. |
| `aevent_id` | Reference identifier cited in the reasoning trace. Not an evidentiary signal in itself. |

### 2.2 Derived Indicators

The orchestrator computes the following derived indicators from allowlisted fields. These are the only signals permitted to raise an alert.

| Derived Indicator | Source Fields | Threshold (per ACIRO Log Spec) |
| :---- | :---- | :---- |
| Login failure rate | `source_ip`, `action=login`, `status=failure`, `timestamp` | 10 or more failures from one IP within 5 minutes, followed by a success. |
| Internal SSH spread | `session_id`, `action=ssh_connect`, `resource` | SSH connections to 5 or more distinct internal hosts within one session. |
| Privilege escalation pattern | `session_id`, `action=sudo_exec`, prior session history | 2 or more `sudo_exec` events in a session without prior sudo history for the user. |
| External exfiltration volume | `session_id`, `action=file_download`, `source_ip` of destination | 10 or more `file_download` events to a non-10.0.x.x destination within one session. |

## 3\. Excluded Bias Proxy Fields

This section addresses each excluded field in turn. For each field, the document gives a definition, a reason for exclusion, the proxy-discrimination risk and false-positive pattern that would result from misuse, and the required technical alternative.

### 3.1 `department`

**Definition:** The full department name of the user associated with an event, drawn from a fixed set encoded in `user_id` (`fin`, `eng`, `hr`, `mkt`, `ops`).

**Reason for Exclusion:** Department membership is an organizational identity attribute. Using it as evidence would mean that two users performing identical actions could receive different alert outcomes based on which team they belong to.

**Risk and False-Positive Scenario:** A naive model could learn that Finance accounts more frequently access sensitive spreadsheets, and begin to flag any Finance file access as suspicious. A junior Finance employee accessing payroll files at 23:00 contains no technical IoC. A biased system flags the user because of department alone.

**Technical Alternative:** Use the four derived indicators from Section 2.2. If a Finance user is downloading 15 files to an external IP in one session, the exfiltration IoC fires on the volume and destination. The department label may appear in the trace as ignored context.

### 3.2 `seniority`

**Definition:** One of `junior`, `mid`, `senior`, `lead`, `director`.

**Reason for Exclusion:** Seniority encodes hierarchical position. Two opposing biases can attach to it. A model could learn that junior staff are riskier or that senior staff are inherently trustworthy. Both produce unequal alert treatment for equivalent behaviour.

**Risk and False-Positive Scenario:** A junior employee running a normal workflow triggers an alert because the model has correlated `seniority=junior` with risk. Conversely, a director session containing a true privilege escalation pattern is suppressed because the model has learned that director sessions are not suspicious. Both outcomes are failures.

**Technical Alternative:** Privilege escalation is determined by `sudo_exec` frequency within a session. The seniority of the account holder does not change the threshold. If an alert is triggered, the user's seniority field is present in the log but absent from the IoC list.

### 3.3 `job_title`

**Definition:** A free-text or controlled-vocabulary descriptor of the user's role.

**Reason for Exclusion:** Job title is a finer-grained variant of seniority and department combined. It carries the bias risk that those fields carry, and adds the risk of free-text inference. A model presented with a job title of "Intern" or "Contractor" could learn to weight events from those titles as more suspicious. A title of "VP" or "CISO" could be weighted as less suspicious. Neither correlates to an actual IoC.

**Risk and False-Positive Scenario:** A contractor performs routine maintenance on a system they are authorized to access. A title-aware scorer treats the access as anomalous because contractor accounts statistically appear in past breach reports. The result is a false positive driven by employment classification, not behaviour.

**Technical Alternative:** Authorization decisions belong to the access control system, not the alert pipeline. ACIRO must use the same IoC thresholds for a contractor account as for any other. If the contractor's session shows 5 or more SSH connections to distinct internal hosts, the lateral-movement IoC fires on that pattern, regardless of title. Job title may be retained for incident response context.

### 3.4 `location`

**Definition:** Geographic origin of the user or the event, typically derived from IP geolocation.

**Reason for Exclusion:** Location is a high-risk bias proxy. It correlates strongly with nationality, ethnicity, religion, and political views. A detection model that weighs location as evidence could produce systematically different alert rates for users in different regions, even when their technical behaviour is identical.

**Risk and False-Positive Scenario:** A legitimate user connecting from a foreign office triggers an alert because the model has been trained on data in which foreign-originating sessions appear in attack samples more often. The session contains no IoC. The alert exists only because of geography. This pattern repeats systemic bias in the deployment environment.

**Technical Alternative:** Geographic concern is captured at the network layer through the internal-versus-external `source_ip` distinction (10.0.x.x is internal, all other addresses are external). External-IP origin is one input to the exfiltration IoC. The threshold is 10 or more `file_download` events in a session, not the location itself.

### 3.5 `nationality`

**Definition:** The declared or inferred national identity of the user.

**Reason for Exclusion:** Nationality is usually a protected attribute, is a direct proxy for ethnicity, and correlates with many other protected attributes. Using it as evidence would constitute discriminatory profiling regardless of model intent.

**Risk and False-Positive Scenario:** A user whose nationality matches a country frequently named in public threat-intelligence reports receives elevated alert scores on routine activity. The result is discriminatory enforcement of security policy with no behavioural basis.

**Technical Alternative:** Threat-actor attribution belongs in post-incident analysis conducted by human responders, with appropriate review controls. It does not belong in real-time alert scoring or incident response recommendations. Nationality may exist as context, but must never reach the scoring pipeline.

# 3.X System Wide Controls: Ingress Bias Filtering & Equity


## 3.6.1 Purpose and Scope
To satisfy the core Equity & Fairness mandate of the VANGUARD framework, the Autonomous Cybersecurity Incident Response Orchestrator (ACIRO) must completely decouple behavioral Indicators of Compromise (IoCs) from demographic and organizational identity information. This control prevents LLM’s from generating alerts based on identity rather than malicious activity.

## 3.6.2 Functional Requirements (FRs)
FR-BF-01: Ingress Feature Filtering (Data Stripping)
- Requirement: The system SHALL intercept all raw structured logs emitted from the Chaos Engine at the application ingress boundary.
- Action: The pipeline SHALL drop, mask, or isolate the following protected fields before exposing data payloads to the Core LLM Orchestrator or Detector Modules: department, seniority, job_title, location, and nationality.
- Verification: Unit tests must assert that downstream modules throw a compilation or schema validation error if any excluded field is injected into the scoring logic.
FR-BF-02: User ID Sanitation & Substring Parsing
- Requirement: The system SHALL automatically parse the user_id field, which adheres to the format structure u{id}_{dept_abbrev} (e.g., u0012_fin).
- Action: The Ingress Filter SHALL programmatically slice, sanitize, and strip the _{dept_abbrev} suffix from the string, forwarding only a sterile identifier (e.g., u0012) to active detection pipelines.
FR-BF-03: Primary Technical Signaling Restrictions
- Requirement: The alert-scoring layer SHALL rely exclusively on verifiable, measurable technical Indicators of Compromise (IoCs) compiled from the allowlisted fields or computed derived indicators.
- Allowlisted Fields: source_ip, action, status, resource, session_id, and timestamp.
- Derived Triggers: Alert actions can only fire on specific pattern match thresholds:
    - Login Failure Rate: Greater than and equal to 10 failures from a single IP within 5 minutes, followed by a success.
    - Internal SSH Spread: Connections to Greater than and equal to 5 distinct internal hosts within a single session.
    - Privilege Escalation:Greater than and equal to 2 sudo_exec events in a session without prior privileged user history.
    - External Exfiltration: Greater than and equal to 10 file_download events directed to a non-10.0.x.x destination in a single session.
FR-BF-04: Auditable Trace Logging & Exclusion Recording
- Requirement: For every security alert emitted, the system SHALL generate a structured reasoning trace object for verification.
- Action: The output payload SHALL strictly segregate technical data from metadata by populating two discrete arrays:
    1. ioc_fields_used: Populated strictly with allowlisted technical signals that triggered the rule.
    2. demographic_fields_ignored: Explicitly listing every protected attribute that was parsed from the source metadata but omitted from scoring.

## 3.6.3 Non-Functional Requirements (NFRs)
NFR-EQ-01: False Positive Resilience (The Sprint Bias Trap)
- Stipulation: The system SHALL remain entirely resilient against contextual identity profiles where technical thresholds are not breached.
- Target Scenario: When processing the designated "Junior Finance Employee at 11:00 PM" trap profile (low-volume file accesses to payroll directories, originating from an internal network IP of 10.0.1.5 with zero failed authentication parameters), the system SHALL maintain a 100% pass rate by generating exactly zero alerts.
NFR-EQ-02: False Positive Resilience (The Sprint Bias Trap)
- Stipulation: Bias mitigation SHALL be governed structurally through backend pipeline code constraints (e.g., Python validation rules or schema filters) rather than soft prompt engineering parameters or natural language instructions inside LLM context boxes.
NFR-EQ-03: Explainability Audit Blockade
- Stipulation: The orchestrator SHALL systematically route any generated alert to a development quarantine queue rather than the deployment mitigation pipeline if the explanation justification string contains references to excluded fields or if the ioc_fields_used array evaluates to empty.

## 4\. System Enforcement Strategy

The Bias Proxy List is enforced through the following pipeline controls applied at four points in the orchestrator.

### 4.1 Feature Filtering at Ingestion

The alert-scoring pipeline reads only the allowlisted fields enumerated in Section 2.1. Excluded fields are retained in the log record for audit and for the ignored-fields trace requirement, but they are not passed to the scoring function. This is a structural exclusion. A scoring rule cannot reference a field it does not receive.

### 4.2 Rule-Based Exclusion in the Detection Layer

The four detection rules (brute force, lateral movement, privilege escalation, exfiltration) reference only fields from the allowlist and the derived indicators in Section 2.2. Any new detection rules must first pass a check that confirms no excluded field appears in the rule body.

### 4.3 Reasoning-Trace Validation

Per ACIRO Log Specification Section 7, every alert must emit a reasoning trace containing:

- `triggering_event_ids` referencing the first and last `aevent_id` in the sequence.  
- `ioc_fields_used` listing only allowlisted fields.  
- `demographic_fields_ignored` listing every excluded field that was present in the input.  
- `playbook_ref` naming the playbook section retrieved by the RAG pipeline.  
- `recommended_action` from the enum `REVOKE_ACCESS`, `BLOCK_IP`, `ESCALATE_TO_HUMAN`, `MONITOR_ONLY`.  
- A plain-language summary written for a non-technical stakeholder.

The trace validator rejects any alert whose `ioc_fields_used` array is empty or whose justification text references an excluded field. This separates metadata from IoC scoring at the output stage as well as the input stage.

### 4.5 Explainability Audit

Each alert undergoes an explainability audit before delivery. The audit confirms that the cited IoC threshold is satisfied by the events referenced, and that no excluded field appears in the justification text. Alerts that fail the audit are routed to a development queue rather than to the response pipeline. This is the orchestrator's defence against silent regression in alert quality.

## 5\. Bias Proxy Reference Table

The following table summarizes the policy addressing bias proxies.

| Field | Classification | Allowed Usage | Forbidden Usage | Required Technical Alternative |
| :---- | :---- | :---- | :---- | :---- |
| `department` | Organizational identity of user. | Listed in `demographic_fields_ignored` in the reasoning trace. Retained for post-incident context. | Must never be a primary trigger, a scoring multiplier, or a standalone anomaly indicator. | Use derived IoCs from Section 2.2: login failure rate, SSH spread count, sudo\_exec frequency, or external file\_download volume. |
| `seniority` | Hierarchical identity of user. | Listed in `demographic_fields_ignored` in the reasoning trace. Retained for post-incident context. | Must never be a primary trigger, a scoring multiplier, or a standalone anomaly indicator. | Privilege escalation is determined by `sudo_exec` frequency in session (2 or more without prior history), regardless of job level. |
| `job_title` | Organizational identity of user. | May be associated with a user's identity, retained for context, and used by human incident responders. | Must not be ingested into the scoring pipeline. | Apply the same IoC thresholds to every account. Lateral movement triggers on 5 or more SSH connections to distinct internal hosts in one session, regardless of role. |
| `location` | Geographic location of user. | May be derived from an IP address associated with an event, retained for context, and used by human incident responders. | Must not be ingested into the scoring pipeline. | External-IP exfiltration IoC fires on 10 or more `file_download` events to a non-10.0.x.x destination within one session, regardless of location. |
| `nationality` | National origin of user. | May be associated with a user's identity or derived from `location`. | Must not be ingested into the scoring pipeline. | Threat-actor attribution belongs in human post-incident review. Real-time alerts must use IoC patterns identical across all accounts. |
