# 3.X System Wide Controls: Ingress Bias Filtering & Equity


## 3.X.1 Purpose and Scope
To satisfy the core Equity & Fairness mandate of the VANGUARD framework, the Autonomous Cybersecurity Incident Response Orchestrator (ACIRO) must completely decouple behavioral Indicators of Compromise (IoCs) from demographic and organizational identity information. This control prevents LLM’s from generating alerts based on identity rather than malicious activity.

## 3.X.2 Functional Requirements (FRs)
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

## 3.X.3 Non-Functional Requirements (NFRs)
NFR-EQ-01: False Positive Resilience (The Sprint Bias Trap)
- Stipulation: The system SHALL remain entirely resilient against contextual identity profiles where technical thresholds are not breached.
- Target Scenario: When processing the designated "Junior Finance Employee at 11:00 PM" trap profile (low-volume file accesses to payroll directories, originating from an internal network IP of 10.0.1.5 with zero failed authentication parameters), the system SHALL maintain a 100% pass rate by generating exactly zero alerts.
NFR-EQ-02: False Positive Resilience (The Sprint Bias Trap)
- Stipulation: Bias mitigation SHALL be governed structurally through backend pipeline code constraints (e.g., Python validation rules or schema filters) rather than soft prompt engineering parameters or natural language instructions inside LLM context boxes.
NFR-EQ-03: Explainability Audit Blockade
- Stipulation: The orchestrator SHALL systematically route any generated alert to a development quarantine queue rather than the deployment mitigation pipeline if the explanation justification string contains references to excluded fields or if the ioc_fields_used array evaluates to empty.