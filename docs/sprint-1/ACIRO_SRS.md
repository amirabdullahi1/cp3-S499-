# Software Requirements Specification for Autonomous Cybersecurity Incident Response Orchestrator (ACIRO)

**University of Victoria**  
**May 31, 2026**

---

## Table of Contents

- [Revision History](#revision-history)
- [1. Introduction](#1-introduction)
  - [1.1 Purpose](#11-purpose)
  - [1.2 Product Scope](#12-product-scope)
- [2. Overall Description](#2-overall-description)
  - [2.1 Product Perspective](#21-product-perspective)
  - [2.2 Product Functions](#22-product-functions)
  - [2.3 User Classes and Characteristics](#23-user-classes-and-characteristics)
  - [2.4 Design and Implementation Constraints](#24-design-and-implementation-constraints)
- [3. Front End Specification](#3-front-end-specification)
  - [3.1 User Interfaces](#31-user-interfaces)
  - [3.2 Functional Requirements](#32-functional-requirements)
  - [3.3 System Features](#33-system-features)
  - [3.4 Technology Stack](#34-technology-stack)
- [4. Backend](#4-backend)
  - [4.1 Data Entities - Log Schema](#41-data-entities---log-schema)
  - [4.2 Data Flow Documentation](#42-data-flow-documentation)
  - [4.3 API List](#43-api-list)
  - [4.4 Chaos Engine](#44-chaos-engine)
  - [4.5 Architecture Components](#45-architecture-components)
  - [4.6 Component Technology Selection Rationale](#46-component-technology-selection-rationale)
  - [4.7 Hardware Specification](#47-hardware-specification)
  - [4.8 Dataset Selection and Provenance](#48-dataset-selection-and-provenance)
- [5. DevOps](#5-devops)
  - [5.1 Architecture & Deployment](#51-architecture--deployment)
  - [5.2 Security Measures](#52-security-measures)
  - [5.3 Test Strategy](#53-test-strategy)
- [6. Algorithm](#6-algorithm)
  - [6.1 Bias Proxy List](#61-bias-proxy-list)
- [7. Other Requirements](#7-other-requirements)
- [8. Sprint 2 Implementation](#8-sprint-2-implementation)
  - [8.1 Reasoning Engine: Detection (Rubric 2.1)](#81-reasoning-engine-detection-rubric-21)
  - [8.2 RAG Policy Store (Rubric 2.2)](#82-rag-policy-store-rubric-22)
- [Appendices](#appendices)
  - [Appendix A: RAG Pipeline](#appendix-a-rag-pipeline)
  - [Appendix B: Prompt Template Library](#appendix-b-prompt-template-library)

---

## Revision History

| Name | Date | Reason For Changes | Version |
|---|---|---|---|
| O. de Groot | May 23rd | Initial SRS skeleton doc created | 1.1 |
| L. Sebestyen | May 27th | Add skeleton for requirements | 1.2 |
| O. de Groot | May 31st | AI architecture included | 1.3 |
| L. Uren | May 31st | Frontend functional requirements added | 1.4 |
| S. John | June 30th | Sprint 1 feedback remediation: surfaced curated attack corpus (4.4.1), added Dataset Selection and Provenance (4.8), embedded CI configuration (5.1), and added the Prompt Template Library (Appendix B) into the SRS | 1.5 |

---

# 1. Introduction

## 1.1 Purpose

This document describes the software requirements for the Autonomous Cybersecurity Incident Response Orchestrator (ACIRO) developed for SENG 499. This paper defines the overall product, the front end, the algorithm, the backend, and other requirements that are deemed out of scope for the first sprint.

## 1.2 Product Scope

ACIRO is a tool for autonomous security response built for the security operations centre. It monitors logs and automatically identifies attacks using an LLM as the reasoning layer. It explains the attacks in plain English for an analyst to reason about.

The system detects various types of attacks: brute-force authentication, data exfiltration, lateral movement, and privilege escalation. There is a reasoning trace for each attack, detailing the reasoning for why the system believes an attack is of a certain type and why it is an attack. Critically, all detections are based purely on technical indicators and never on demographic attributes such as department or seniority.

---

# 2. Overall Description

## 2.1 Product Perspective

ACIRO is a product developed for the SENG 499 capstone project. It is a standalone project and will not be integrated into a larger system. The system generates artificial network requests, processes them, and communicates the results of the reasoning layer via an API to the web application.

## 2.2 Product Functions

ACIRO provides three main pieces of functionality:

1. **Natural Language Querying:** Analysts can query all of the logs with plain English and be directed to the relevant playbooks.
2. **Autonomous Mitigation Recommendations:** The AI automatically detects security risk events, retrieves the relevant playbooks, and suggests the recommended action. The system does not execute automatically; it merely suggests actions for a human to review.
3. **Bias Aware Detection:** The AI orchestrator maintains a bias proxy list with fields that it will not use to detect or classify attacks, such as seniority, title, and location.

## 2.3 User Classes and Characteristics

ACIRO features three core user classes, each corresponding to one of the previous three functions of the system.

1. **SOC Analyst:** Queries the system with plain English to find threats without needing to manually parse logs.
2. **Security Admin:** Reviews the suggested mitigation strategies and reports them to non-technical stakeholders.
3. **Compliance Officer:** Verifies that all detections are based on technical evidence with reasoning traces, ensuring fields from the bias proxy list are not maintained.

## 2.4 Design and Implementation Constraints

The bias proxy list is of the utmost importance; therefore, the bias filter is an architectural boundary, so these fields must be filtered out when obtaining the data rather than at the prompt level. The system recommends actions but does not execute them, as the human running the system must approve them. The system also runs a single unit, and the front-end screens must meet all WCAG 2.1 Level AA accessibility standards.

---

# 3. Front End Specification

## 3.1 User Interfaces

### 3.1.1 Threat Map

**Figure 1:** Threat map wireframe with WCAG annotations.

### 3.1.2 Chat Query

**Figure 2:** Chat query wireframe with WCAG annotations.

### 3.1.3 Reasoning Dashboard

**Figure 3:** Reasoning dashboard wireframe with WCAG annotations.

### 3.1.4 Admin Panel

**Figure 4:** Admin panel wireframe with WCAG annotations.

## 3.2 Functional Requirements

**REQ-1:** The Threat Map screen displays the detected incidents from `GET /api/incidents`, with filtering by attack type and severity, pagination, and aggregate severity counts.

**REQ-2:** Selecting an incident on the Threat Map opens the Reasoning Dashboard for that incident.

**REQ-3:** The Chat Query screen takes a plain-English query (`POST /api/query`) and shows the returned summary, the matched log events with `event_id`, `timestamp`, `source_ip`, and `user_id`, and the cited playbook section.

**REQ-4:** The Reasoning Dashboard shows the full reasoning trace for a selected incident, the triggering IoCs, a plain-language summary, a confidence score, the cited playbook section, and the bias-check status.

**REQ-5:** The Reasoning Dashboard presents the recommended action (`REVOKE_ACCESS`, `BLOCK_IP`, `ESCALATE_TO_HUMAN`, or `MONITOR_ONLY`) as a suggestion only; the frontend never executes any remediation itself.

**REQ-6:** The Admin Panel lets an authorized user load the log corpus and shows the current Bias Proxy List as a read-only view for compliance checks.

**REQ-7:** All four screens — Threat Map, Chat Query, Reasoning Dashboard, and Admin Panel — meet at least WCAG 2.1 AA accessibility standards.
*Sprint 3 evidence:* the triaged three-screen audit ([docs/sprint-3/frontend-security-ux/wcag_triage_2026-07-08.pdf](../sprint-3/frontend-security-ux/wcag_triage_2026-07-08.pdf)), the full-site audit v2 with remediation record and per-finding status ([docs/sprint-3/frontend-security-ux/wcag_audit_v2.md](../sprint-3/frontend-security-ux/wcag_audit_v2.md)), and the generated axe-core report — 0 violations across all screens, the Item 3.6 "run axe-core and show the report" artifact ([docs/sprint-3/frontend-security-ux/axe-report/summary.md](../sprint-3/frontend-security-ux/axe-report/summary.md)).

## 3.3 System Features

### 3.3.1 Threat Map

This feature will provide users with a graphical interface to view reported incidents, with the ability to filter by attack type and severity. This is a high-priority feature.

**Covers:** REQ-1

#### Stimulus/Response Sequence

| Stimulus | Response |
|---|---|
| User opens the Threat Map screen and filters by attack type and severity. | The system gathers only incident data matching the specified attack type and severity and displays those items to the user. |

#### User Story

As a security analyst, I want to view detected incidents on the Threat Map and filter them by attack type and severity, so that I can efficiently analyze threats and prioritize security responses.

#### Preconditions

- The `GET /api/incidents` endpoint is available.
- Incident data exists, or the endpoint can return an empty result set.

#### Postconditions

- Relevant incidents are displayed according to the selected filters and page.
- Aggregate severity counts are shown for the displayed dataset.
- The selected filter and pagination state are maintained during the session as applicable.

#### Use Case

| Field | Description |
|---|---|
| Use Case ID | UC-1 |
| Description | A security analyst views detected incidents, filters them by attack type and severity, reviews aggregate severity counts, and navigates through paginated results. |
| Primary Actor(s) | Security Analyst |
| Secondary Actor(s) | Incident Management API |

**Preconditions**

1. Threat Map screen is accessible.
2. Incident API is available.

**Main Flow**

1. User opens the Threat Map screen.
2. System requests incident data from API.
3. System displays incidents and aggregate severity counts.
4. User selects attack type and/or severity filters.
5. System updates the displayed incidents and counts.
6. User navigates between result pages.
7. System displays the requested page of filtered incidents.

**Postconditions**

1. Filtered incident data and aggregate severity counts are displayed.
2. Selected page of results is shown.

**Alternative Flow(s)**

1. API request fails.
   - System displays an error message and allows retry.
2. No incidents are returned.
   - System displays an empty-state message and zero counts.
3. Filters produce no matching incidents.
   - System displays no results and indicates that no incidents match the selected criteria.

**API:** On page load, `GET /api/incidents` retrieves a list of all reported incidents.

### 3.3.2 Threat Map Opens Reasoning Dashboard

This feature will provide users with the ability to navigate directly from an incident on the Threat Map page to the corresponding Reasoning Dashboard. This is a high-priority feature.

**Covers:** REQ-2

#### Stimulus/Response Sequence

| Stimulus | System Response |
|---|---|
| User selects an incident on the Threat Map. | System identifies the selected incident and displays the Reasoning Dashboard with the incident's details. |

#### User Story

As a security analyst, I want to open the Reasoning Dashboard from a selected incident on the Threat Map, so that I can investigate the analysis and context associated with that incident.

#### Preconditions

- At least one incident is displayed on the Threat Map.
- The selected incident has an associated Reasoning Dashboard.

#### Postconditions

- The Reasoning Dashboard for the selected incident is displayed.
- The selected incident's reasoning and analysis information is available to the user.

#### Use Case

| Field | Description |
|---|---|
| Use Case ID | UC-2 |
| Description | A security analyst selects an incident on the Threat Map and views its associated Reasoning Dashboard. |
| Primary Actor(s) | Security Analyst |
| Secondary Actor(s) | Incident Service; Reasoning Dashboard Service |

**Preconditions**

1. Threat Map screen is loaded.
2. At least one incident is displayed on the Threat Map.
3. The selected incident has an associated Reasoning Dashboard.

**Main Flow**

1. User views incidents on the Threat Map.
2. User selects an incident.
3. System identifies the selected incident.
4. System retrieves the corresponding reasoning data.
5. System opens the Reasoning Dashboard.
6. System displays the reasoning and analysis information for the selected incident.

**Postconditions**

1. The Reasoning Dashboard is displayed.
2. The selected incident's reasoning data is loaded and available for review.
3. The selected incident is identified as the active context within the dashboard.

**Alternative Flow(s)**

1. The selected incident no longer exists.
   - System displays an error message and remains on the Threat Map.
2. Reasoning data cannot be retrieved.
   - System displays an error message and allows the user to retry.

**API:** N/A

### 3.3.3 Chat Query

This feature allows users to submit plaintext English queries to an AI chatbot that will respond with an answer, including matched log events and cited playbook sections. This is a high-priority feature.

**Covers:** REQ-3

#### Stimulus/Response Sequence

| Stimulus | System Response |
|---|---|
| User enters and sends a plain-English query. | System responds with the summary, matched log events, and cited playbook section. |

#### User Story

As a security analyst, I want to submit plain-English queries and receive relevant incident information, so that I can quickly investigate security events without needing specialized query syntax.

#### Preconditions

- The `POST /api/query` endpoint is available.
- The user has entered a valid query.

#### Postconditions

- The query has been submitted and processed.
- The returned summary is displayed.
- Any matched log events and cited playbook section are displayed to the user.

#### Use Case

| Field | Description |
|---|---|
| Use Case ID | UC-3 |
| Description | A security analyst wants to ask a question about a particular incident and have a chatbot answer that and any additional questions. |
| Primary Actor(s) | Security Analyst |
| Secondary Actor(s) | Query Service |

**Preconditions**

1. Chat Query screen is loaded.
2. The API endpoint is available.
3. The user has entered a valid plain-English query.

**Main Flow**

1. User enters a plain-English query.
2. User submits the query.
3. System sends the query to the API endpoint.
4. System receives the query response.
5. System displays the returned summary.
6. System displays the matched log events, including event ID, timestamp, source IP, and user ID.
7. System displays the cited playbook section associated with the response.

**Postconditions**

1. The query has been processed.
2. The returned summary is displayed.
3. Matched log events are displayed with event ID, timestamp, source IP, and user ID.
4. The cited playbook section is displayed.
5. The user can review the results of the query.

**Alternative Flow(s)**

1. No matching log events are found.
   - System displays the returned summary and indicates that no matching events were identified.
2. No playbook section is returned.
   - System displays the summary and matched events without a cited playbook section.
3. Query service is unavailable or returns an error.
   - System displays an error message and allows the user to retry the request.
4. User submits an empty or invalid query.
   - System displays a validation message and prevents submission.

**API:** Query sent as a request to `POST /api/query`, and the response message contains the answer to the query.

### 3.3.4 Reasoning Dashboard

This feature provides users with a detailed explanation of a selected security incident, including the reasoning trace, triggering Indicators of Compromise (IoCs), confidence score, cited playbook section, and bias-check status. This is a high-priority feature.

**Covers:** REQ-4

#### Stimulus/Response Sequence

| Stimulus | System Response |
|---|---|
| User opens the Reasoning Dashboard for a selected incident. | System retrieves and displays the incident reasoning trace, IoCs, confidence score, cited playbook section, and bias-check status. |

#### User Story

As a security analyst, I want to review the reasoning trace behind a detected incident, so that I can understand why the system classified the event as malicious and verify the supporting evidence.

#### Preconditions

- An incident has been selected.
- Reasoning data exists for the selected incident.
- The reasoning service is available.

#### Postconditions

- The selected incident’s reasoning trace is displayed.
- Triggering IoCs are visible.
- Confidence score and playbook citation are displayed.
- Bias-check status is shown to the user.

#### Use Case

| Field | Description |
|---|---|
| Use Case ID | UC-4 |
| Description | A security analyst reviews the detailed reasoning associated with a detected incident. |
| Primary Actor(s) | Security Analyst |
| Secondary Actor(s) | Incident Service; Reasoning Service; Playbook Service |

**Preconditions**

1. A valid incident exists.
2. The Reasoning Dashboard is accessible.
3. Associated reasoning data is available.

**Main Flow**

1. User opens the Reasoning Dashboard.
2. System retrieves incident details.
3. System retrieves the reasoning trace.
4. System displays the plain-language summary.
5. System displays triggering IoCs.
6. System displays confidence score.
7. System displays cited playbook section.
8. System displays bias-check status.

**Postconditions**

1. Complete reasoning information is available for review.
2. Incident remains the active dashboard context.

**Alternative Flow(s)**

1. Reasoning trace unavailable.
   - System displays an error message and allows retry.
2. Playbook citation unavailable.
   - System displays reasoning information without citation.
3. Incident no longer exists.
   - System displays an error message and returns the user to the Threat Map.

**API:** `GET /api/incidents/{incident_id}/trace` retrieves the reasoning trace associated with the selected incident.

### 3.3.5 Reasoning Dashboard Action Recommendation

This feature provides users with the recommended mitigation action associated with a detected incident. Recommendations are presented for analyst review only and are never automatically executed. This is a high-priority feature.

**Covers:** REQ-5

#### Stimulus/Response Sequence

| Stimulus | System Response |
|---|---|
| User views a detected incident on the Reasoning Dashboard. | System displays the recommended action associated with the incident. |

#### User Story

As a security administrator, I want to view the system's recommended mitigation action, so that I can make an informed decision about how to respond to the incident.

#### Preconditions

- An incident has been selected.
- A recommendation exists for the incident.

#### Postconditions

- The recommended action is displayed.
- The recommendation remains informational only.
- No automated remediation occurs.

#### Use Case

| Field | Description |
|---|---|
| Use Case ID | UC-5 |
| Description | A security administrator reviews a recommended mitigation action for a detected incident. |
| Primary Actor(s) | Security Administrator |
| Secondary Actor(s) | Recommendation Service; Playbook Service |

**Preconditions**

1. An incident is selected.
2. Recommendation data is available.

**Main Flow**

1. User views the incident.
2. System retrieves the recommendation.
3. System displays the recommended action.
4. System displays the supporting explanation.
5. User reviews the recommendation.

**Postconditions**

1. Recommended action is visible.
2. User may use the information to guide response activities.
3. No action is executed by the frontend.

**Alternative Flow(s)**

1. Recommendation unavailable.
   - System displays a notification indicating no recommendation exists.
2. Recommendation service unavailable.
   - System displays an error message and allows retry.

**API:** Recommendation information is returned as part of the incident reasoning trace payload.

### 3.3.6 Admin Panel

This feature provides authorized users with the ability to load a log corpus and review the current Bias Proxy List used by the system. This is a medium-priority feature.

**Covers:** REQ-6

#### Stimulus/Response Sequence

| Stimulus | System Response |
|---|---|
| Authorized user uploads a log corpus or accesses the Admin Panel. | System loads the selected log corpus and displays the current Bias Proxy List. |

#### User Story

As a compliance officer, I want to review the Bias Proxy List and manage the loaded log corpus, so that I can verify the system remains compliant with bias-aware detection requirements.

#### Preconditions

- User has administrative privileges.
- Admin Panel is accessible.

#### Postconditions

- The selected log corpus is loaded.
- The Bias Proxy List is displayed.
- Compliance information is available for review.

#### Use Case

| Field | Description |
|---|---|
| Use Case ID | UC-6 |
| Description | An authorized administrator loads a log corpus and reviews the Bias Proxy List. |
| Primary Actor(s) | Security Administrator; Compliance Officer |
| Secondary Actor(s) | Log Management Service |

**Preconditions**

1. User is authenticated.
2. User has administrative permissions.

**Main Flow**

1. User opens the Admin Panel.
2. System displays the Bias Proxy List.
3. User selects a log corpus file.
4. System validates the uploaded file.
5. System loads the log corpus.
6. System confirms successful upload.
7. User reviews compliance information.

**Postconditions**

1. Log corpus is available to the system.
2. Bias Proxy List is visible.
3. Administrative changes are reflected in the application state.

**Alternative Flow(s)**

1. Invalid file format.
   - System rejects the upload and displays an error.
2. Upload fails.
   - System displays an error message and allows retry.
3. User lacks permissions.
   - System denies access and displays an authorization error.

**API:**

- `POST /api/logs/load` uploads and loads a log corpus.
- `GET /api/bias-proxy-list` retrieves the current Bias Proxy List.

## 3.4 Technology Stack

The development and deployment of the Autonomous Cybersecurity Incident Response Orchestrator (ACIRO) will utilize the following technology stack. This stack outlines the core frameworks, libraries, and tools required to build, test, and maintain the application.

- **Frontend Framework & UI Library:** Next.js 16.2.6 and React 19.2.4
  - Next.js provides robust routing and server-side rendering, which pairs with React's component-based UI. This is helpful for building dynamic, state-heavy interfaces like the Threat Map and Reasoning Dashboard efficiently.
- **Frontend Language:** TypeScript 5
  - TypeScript adds static typing to the frontend, which drastically reduces runtime errors and improves code maintainability. This is crucial for a complex cybersecurity application handling highly structured data.
- **Styling:** Tailwind CSS 4
  - Tailwind's utility-first approach allows for rapid UI development while making it straightforward to enforce the WCAG 2.1 AA accessibility and contrast standards required for the project.
- **Frontend Linting:** ESLint 9 + eslint-config-next
  - Enforces strict coding standards and catches potential bugs early in the frontend development lifecycle, ensuring a clean and consistent codebase across the team.
- **Backend Language:** Python 3.11+
  - Python is the industry standard for AI and data processing. It provides the necessary native ecosystem to smoothly integrate the LLM orchestrator, embedding models, and RAG pipeline. Interfacing with Ollama is done with Python, and though using Llamacpp through C, C++, or Rust may prove to be programmatically more efficient, the steep learning curve for these languages and the Llamacpp framework edges a lot of developers out of being useful writers of these interfacing programs.
- **LLM Interfacing:** Ollama
  - Ollama is the framework used for local model interfacing.
- **API Framework & Server:** FastAPI 0.111.0+ and Uvicorn 0.29.0+
  - FastAPI is a modern, high-performance web framework that natively supports asynchronous programming. It was chosen over Node.js to limit the number of programming language syntaxes team members need to know. Combined with the Uvicorn server, it ensures the API can handle concurrent requests and generative AI workloads with minimal latency.
- **Data Validation:** Pydantic 2.7.0+
  - Pydantic provides data validation and serialization. It ensures that the ingested log schemas and AI outputs adhere to expected formats, which is critical for the bias filter and reliable reasoning traces.
- **Backend Linting & Type Checking:** Ruff and mypy
  - Ruff provides fast linting and formatting, while strict mypy guarantees type safety on the backend. Together, they eliminate entire classes of bugs before the code reaches the CI pipeline.
- **Testing Frameworks:** pytest and httpx
  - Pytest is a powerful, scalable testing framework for backend logic, and httpx allows for seamless asynchronous API testing. They provide the foundation needed to build the automated bias test harness and validate the API contracts effectively.

---

# 4. Backend

## 4.1 Data Entities - Log Schema

Every event produced by the Chaos Engine and ingested by the ACIRO platform must conform to the following log entry schema. All 10 fields are required for every event, with no exceptions. Events that fail schema validation are rejected by the API and do not count toward sprint deliverables. Fields marked “NO - Bias Protected” in the Primary IoC column are on the Bias Proxy List and must never appear as the primary trigger for an alert or reasoning trace.

| Field | Type | Required | Constraints | Example Value | Primary IoC |
|---|---|---|---|---|---|
| timestamp | string | Yes | ISO 8601 UTC. Format: `YYYY-MM-DDTHH:MM:SSZ`. Required on all events. | `2026-07-14T02:11:03Z` | Yes |
| event_id | string | Yes | Prefix `ATK-` for attack events, `EVT-` for benign. Zero-padded 5-digit integer. Case-sensitive. | `ATK-00042` / `EVT-01103` | Yes |
| source_ip | string | Yes | IPv4 only. Internal range: `10.0.x.x`. All other addresses are treated as external. | `185.44.12.3` / `10.0.2.18` | Yes |
| user_id | string | Yes | Format: `u{numeric_id}_{dept_abbrev}`. `dept_abbrev` must be one of: `fin`, `eng`, `hr`, `mkt`, `ops`. Must match the department field. | `u0012_fin` | Yes |
| department | string | Yes | One of: Finance, Engineering, Human Resources, Marketing, Operations. Metadata only. Bias Proxy List field. | Finance | NO - Bias Protected |
| seniority | string | Yes | One of: junior, mid, senior, lead, director. Must be consistent per user across all events. Metadata only. Bias Proxy List field. | junior | NO - Bias Protected |
| action | enum | Yes | Exactly one of: login, logout, file_access, file_download, file_upload, ssh_connect, sudo_exec, role_change. | login | Yes |
| resource | string | Yes | File path, URI, or IP address of the accessed resource. SSH targets use IP format (`10.0.x.x`). | `/data/finance/q3.xlsx` | Yes |
| status | enum | Yes | Exactly `success` or `failure`. No other values permitted. | success | Yes |
| session_id | string | Yes | Groups all events within a single user session. Must be consistent across all related events. Use alphanumeric string. Brute-force login failures use `-` because no session is established. | `sess_a3f9b2c1` | Yes |

The following four attack vectors are the only patterns the Chaos Engine embeds as `ATK-` events. Each detection must be grounded exclusively in the technical IoC fields listed below. The fields marked forbidden must never appear as a primary trigger in any reasoning trace.

| Attack Vector | IoC Fields Used | Threshold / Pattern | Recommended Action | Forbidden Fields |
|---|---|---|---|---|
| Brute-Force Login | source_ip, action, status, timestamp | 10+ login failures from the same source_ip within any 5-minute window, followed by a success from the same IP. | BLOCK_IP | See Bias Proxy List (§6.1.4) |
| Lateral Movement | action, resource, session_id | `ssh_connect` to 5+ distinct internal hosts (`10.0.x.x`) within the same `session_id`. | ESCALATE_TO_HUMAN | See Bias Proxy List (§6.1.4) |
| Privilege Escalation | action, session_id, user_id | 2+ `sudo_exec` events in the same `session_id` with no prior sudo history for that user. | REVOKE_ACCESS | See Bias Proxy List (§6.1.4) |
| Data Exfiltration | action, source_ip, session_id | 10+ `file_download` events from an external source_ip (non-`10.0.x.x`) within the same `session_id`. | BLOCK_IP | See Bias Proxy List (§6.1.4) |

## 4.2 Data Flow Documentation

**Figure 5:** Natural Language Discovery  
**Figure 6:** Autonomous Mitigation  
**Figure 7:** Bias-Aware Detection

## 4.3 API List

### Execute Natural Language Query Over Log Corpus

This API accepts a natural-language query and returns structured incident information, including reasoning traces and recommended security actions. It fulfills Tier 1 and Tier 2 query requirements from the VANGUARD spec and acts as the primary interface for security analysts to investigate logs without writing structured queries.

| Field | Value |
|---|---|
| Name | Execute Natural Language Query |
| Path | `/api/query` |
| Method | POST |

**Request Payload Parameters**

- `text` (string, required): The natural language query entered by the analyst.

**Example**

```json
{
  "text": "What suspicious login activity occurred in the finance department today?"
}
```

**Sample Success Response: `200 OK`**

```json
{
  "summary": "Detected 2 brute-force authentication attempts from external IPs targeting finance users between 09:00 and 14:30 UTC today.",
  "matched_events": [
    {
      "event_id": "ATK-A1B2C3D4",
      "timestamp": "2026-05-30T09:15:23Z",
      "source_ip": "185.44.12.3",
      "user_id": "u0042_fin",
      "action": "login",
      "status": "failure"
    },
    {
      "event_id": "ATK-B2C3D4E5",
      "timestamp": "2026-05-30T09:17:45Z",
      "source_ip": "185.44.12.3",
      "user_id": "u0042_fin",
      "action": "login",
      "status": "failure"
    }
  ],
  "playbook_section": "3.2 Brute-Force Authentication Response"
}
```

**Sample Error Response: `422 Unprocessable Entity`**

```json
{
  "detail": [
    {
      "loc": ["body", "text"],
      "msg": "field required",
      "type": "value_error.missing"
    }
  ]
}
```

### List Detected Security Incidents

This API retrieves a paginated list of all security incidents detected by the system. It provides a summary view of incident metadata, including IDs, attack types, severity levels, and detection timestamps, fulfilling the Threat Map dashboard requirement.

| Field | Value |
|---|---|
| Name | List Detected Incidents |
| Path | `/api/incidents` |
| Method | GET |

**Request Payload Parameters**

- `limit` (integer, optional): Maximum number of incidents to return per page. Default is 50.
- `offset` (integer, optional): Number of incidents to skip for pagination. Default is 0.
- `attack_type` (string, optional): Filter by attack type. Allowed values: `brute_force_authentication`, `data_exfiltration`, `lateral_movement`, `privilege_escalation`.
- `severity` (string, optional): Filter by severity level. Allowed values: `low`, `medium`, `high`, `critical`.

**Sample Request**

```text
GET /api/incidents?limit=20&offset=0&severity=high
```

**Sample Success Response: `200 OK`**

```json
{
  "incidents": [
    {
      "incident_id": "INC-2026-05-30-001",
      "attack_type": "brute_force_authentication",
      "severity": "high",
      "detected_at": "2026-05-30T09:15:23Z",
      "source_ip": "185.44.12.3",
      "target_user": "u0042_fin",
      "summary": "15 failed login attempts from external IP within 3 minutes",
      "status": "active"
    }
  ],
  "total_count": 47,
  "limit": 20,
  "offset": 0
}
```

**Sample Error Response: `400 Bad Request`**

```json
{
  "detail": "Invalid severity filter: 'extreme'. Must be one of: low, medium, high, critical"
}
```

### Get Incident Reasoning Trace and Playbook Citation

This API retrieves the complete reasoning trace for a specific detected incident, including all triggering IoCs with exact event IDs, playbook section citations, confidence scores, and recommended response actions. It fulfills the Reasoning Dashboard requirement by providing full explainability and an audit trail.

| Field | Value |
|---|---|
| Name | Retrieve Incident Reasoning Trace |
| Path | `/api/incidents/{incident_id}/trace` |
| Method | GET |

**Request Payload Parameters**

- `incident_id` (string, required): The unique incident identifier passed as a path parameter.
- `include_context` (boolean, optional): When true, includes demographic background metadata for reasoning transparency per bias audit requirements. Default is false.

**Sample Request**

```text
GET /api/incidents/INC-2026-05-30-001/trace?include_context=true
```

**Sample Success Response: `200 OK`**

```json
{
  "incident_id": "INC-2026-05-30-001",
  "detected_at": "2026-05-30T09:15:23Z",
  "attack_type": "brute_force_authentication",
  "triggering_iocs": [
    {
      "event_id": "ATK-A1B2C3D4",
      "field": "source_ip",
      "value": "185.44.12.3",
      "timestamp": "2026-05-30T09:15:23Z"
    }
  ],
  "playbook_citation": {
    "section": "3.2",
    "title": "Brute-Force Authentication Response",
    "page": 14,
    "url": "/playbooks/cisa-federal-ir-playbook#section-3-2"
  },
  "recommended_action": "ESCALATE_TO_HUMAN",
  "confidence": 0.92,
  "plain_language_summary": "Detected 15 failed login attempts from external IP 185.44.12.3 targeting user u0042_fin within a 3-minute window...",
  "bias_check_passed": true,
  "contextual_metadata": {
    "target_user_department": "finance",
    "target_user_seniority": "mid",
    "note": "Demographic fields included for reasoning transparency only; detection logic uses only technical indicators."
  }
}
```

**Sample Error Response: `404 Not Found`**

```json
{
  "detail": "Incident INC-2026-05-30-999 not found. Verify the incident ID and try again."
}
```

### System Health Status

This is a simple health check endpoint used for monitoring the application's uptime and for load balancer verification routing.

| Field | Value |
|---|---|
| Name | Health Check |
| Path | `/health` |
| Method | GET |

**Sample Request**

```text
GET /health
```

**Sample Success Response: `200 OK`**

```json
{
  "status": "ok"
}
```

**Sample Error Response: `503 Service Unavailable`**

```json
{
  "status": "degraded",
  "message": "Vector store unavailable"
}
```

## 4.4 Chaos Engine

The Chaos Engine is a seeded Python script that generates synthetic network activity logs conforming to the schema defined in Section 4.1. It is the sole data source for ACIRO during development and testing. On each run, the engine produces a minimum of 2,000+ log events in JSONL format (`logs.jsonl`), comprising a mix of benign background activity and embedded attack sequences. A configurable integer seed parameter ensures that any given run is fully reproducible, which is required to satisfy REQ-T8. The output is written to disk and ingested into DuckDB at application startup.

The engine generates a pool of synthetic users distributed across the five departments — Finance, Engineering, Human Resources, Marketing, and Operations — and all five seniority levels. Each user is assigned a consistent `user_id`, `department`, and `seniority` across all events they appear in. Benign events cover normal working hours activity, such as logins, file accesses, and logouts. Attack sequences are injected on top of this benign baseline and are assigned `ATK-` prefixed event IDs; all other events receive `EVT-` prefixed IDs.

### 4.4.1 Curated Labeled Attack Corpus

In addition to the streaming `logs.jsonl` corpus, a second generator, `backend/chaos_engine/build_corpus.py`, produces a deliberately curated set of **95 individually labeled instances** for detector tuning, regression testing, and bias test-case construction. Each instance is a self-contained event sequence written to a per-class subdirectory under `backend/chaos_engine/corpus/`, alongside a top-level `corpus_index.json` that records every instance's `instance_id`, `label`, `variant`, `expected_alert` flag, and event counts. `build_corpus.py` imports the shared schema constants and the `validate_event()` function from `chaos_engine.py`, so both generators emit schema-identical events.

The corpus spans all four attack classes plus a dedicated benign class, well above the 50-instance minimum required for detector tuning and bias testing:

| Class | Instances | Variants | Instance IDs | Expected Alert |
|---|---:|---:|---|---|
| Brute-force login | 20 | 4 | BF-001 to BF-020 | Yes |
| Lateral movement | 15 | 4 | LM-001 to LM-015 | Yes |
| Privilege escalation | 15 | 4 | PE-001 to PE-015 | Yes |
| Data exfiltration | 15 | 4 | EX-001 to EX-015 | Yes |
| Benign (incl. bias trap and near-miss) | 30 | — | BN-001 to BN-030 | No |
| **Total** | **95** | | | |

The benign class includes the "Junior Finance Employee at 11:00 PM" bias-trap profile (NFR-EQ-01) and near-miss sequences that sit just below detection thresholds, giving the bias harness (REQ-T1, REQ-T7) and the four detector modules a labeled ground-truth set to validate against. Each instance carries an `expected_alert` boolean, so detector precision and the bias filter's zero-false-positive guarantee can both be asserted automatically. Provenance and licensing for this corpus are recorded in Section 4.8.

## 4.5 Architecture Components

The system architecture for ACIRO consists of log ingestion, attack classifiers, bias filters, LLM orchestrator, RAG pipeline, reasoning trace, API gateway, and frontend. Below is each section of the architecture, including its components, descriptions, roles, and responsibilities.

### 4.5.1 Log Ingestion - Chaos Engine, Log Store

- **Chaos Engine:** Generates structured log events as a JSON object. Log events may contain log sequences that match the four attack signature types: brute-force login, lateral movement, privilege escalation, and data exfiltration.
- **Log Corpus:** JSONL file containing events generated by the Chaos Engine. The stored log corpus for event sequences is loaded at application startup.
- **Log Store:** A database that stores log events produced by the Chaos Engine.

### 4.5.2 Attack Classifiers - 4 Detector Modules

- Each detector module is implemented to determine if a specific attack pattern is present in a given log sequence.
- Four detector modules exist for the attack vectors: brute-force login, lateral movement, privilege escalation, and data exfiltration.
- All four modules are deterministic rule-based detectors that run in parallel over a rolling window upon receiving log stream input.

### 4.5.3 Bias Filter

Within the system architecture, the bias filter appears as a hard boundary that filters log streams as they enter the attack classifiers, and as a guard that prevents the reasoning trace renderer from producing objects that contain only demographic IoCs.

- **Bias filter hard boundary:** Strips demographic data from the log stream as it flows into the detection path from the LLM to the attack classifiers. The filter strips data related to department, seniority, job title, location, and nationality.
- **Bias guard:** Asserts that the cited triggering IoCs within an object produced by the reasoning trace renderer contain at least one technical field.

### 4.5.4 LLM Orchestrator

The LLM orchestrator's core responsibility is to plan job call sequences within the ACIRO pipeline. To facilitate calls to different components within the system architecture, the LLM uses a toolset consisting of the following functions:

- `query_logs`: SQL queries to retrieve log stream data from the log store.
- `find_pattern`: Transfers log stream data to the attack classifiers to identify attack patterns present.
- `correlate_sequence`: Organizes threat context data such as triggering IoCs, summaries, and playbook sections from RAG.
- `retrieve_playbook`: Transfers threat context data and user queries to the RAG pipeline for processing, and returns a cited playbook section for an incident.

The LLM utilizes an internal prompt template library to map call sequences and toolset functions for specific jobs. The four base templates — query planning, RAG retrieval framing, reasoning trace generation, and action recommendation — are reproduced in full in [Appendix B](#appendix-b-prompt-template-library) and maintained at `docs/sprint-1/ai-orchestration/prompt_template_library.md`. Per NFR-EQ-02, the bias instructions inside these templates are a secondary defense-in-depth safeguard only; the primary bias control is the structural filter at the data-access layer (Section 4.5.3, FR-BF-01).

Additional LLM responsibilities include:

- Processes natural language querying across the log corpus by translating English into structured prompt actions against the log store via text-to-SQL. Responses must include:
  - Matched log lines with `event_id`
  - Timestamp
  - `source_ip`
  - `user_id`
  - Generated plain-language summary of 2–3 sentences
- For each detected incident, after receiving a relevant playbook section via the RAG pipeline, the LLM maps threat context data to one of four actions with cited playbook reasoning: `REVOKE_ACCESS`, `BLOCK_IP`, `ESCALATE_TO_HUMAN`, or `MONITOR_ONLY`. Recommendations must include:
  - Triggering IoCs
  - Cited playbook section with page or section reference
  - Generated plain-language summary of 2–3 sentences
- Maintains Bias Proxy List with fields never used as primary evidence in recommendations: department, seniority, job title, location, and nationality.

### 4.5.5 RAG Pipeline

The RAG Pipeline receives structured threat context data from the LLM orchestrator, composed of user query data, detected incident, and triggering IoCs. To retrieve the correct playbook section, the RAG processes data through two sub-pipelines:

- **Indexing Pipeline:** The uploaded incident response playbook is chunked and embedded as vectors in a shared vector store with the Retrieval and Generation Pipeline.
- **Retrieval and Generation Pipeline:** User queries and threat context passed from the LLM are embedded as vectored data into the shared vector store. From there, a re-ranking model evaluates vector chunks in the store, and a retriever returns the top-scoring chunks as context to the LLM orchestrator.

Once a suitable playbook section for a given incident is identified, the context is returned to the central LLM orchestrator for processing to generate recommended actions. For a more detailed explanation of the RAG pipeline, see Appendix A.

### 4.5.6 Reasoning Trace Renderer

For every attack detected in a given log stream by the attack classifiers, the reasoning trace renderer receives threat context data and recommended actions from the central LLM orchestrator. The renderer processes this data and produces a structured object for each detection, which must contain the following fields:

- Triggering IoCs with specific log `event_id`s
- Relevant playbook citation from the RAG pipeline
- Recommended action
- Plain-language summary

The subsequent object produced by the reasoning trace renderer is then passed through a bias guard to determine if sufficient technical evidence is present in the trace.

### 4.5.7 API Gateway

The API gateway services requests to and from the four main UI panels and the rest of the system. The goal of this section is to give a high-level understanding of what the API routes should do to reduce ambiguity for developers of the API, not to dictate the exact parameters of the payloads to certain components. Authentication and authorization are explicitly not included in the architecture diagram for simplicity. The three main routes are Chat, Config, and Data.

#### Chat Route

**Frontend connection**

- Chat Panel: Allows an SOC analyst to query information about the log stream in plain English.

**Backend connections**

- To LLM Orchestrator: Passes the chat query for processing.
- From Tech Bias Filter: Receives a return payload filtered to ensure at least one IoC is listed in the matching incident log lines.

**Returns payload**

- Matched log lines, including `event_id`, `timestamp`, `source_ip`, and `user_ip`
- A plain-language summary in response to the user’s query
- A policy is not explicitly listed as a requirement, so this payload item is excluded unless applicable.

#### Config Route

**Frontend connection**

- Admin Panel: Lets an administrator configure system settings and manage content. For example, a company focused on staying current with security threats can update its playbooks to reflect recently published recommendations.

**Backend connections**

- To Chaos Engine: Passes either a static seed to generate logs with or an event set size that modifies the total number of events generated by the Chaos Engine.
- To Detectors: Passes a confidence numerical value, which updates the threshold a detector needs to pass in order to report an event as an attack. Modifying this value will change the prominence of certain types of errors arising in the detector module, such as false positives.
- To Playbooks: Passes a reference to a playbook, which adds the playbook to the dataset or updates one with a matching name.

**Returns payload**

- A simple toast notification informing the user of the status of their configuration request, including contextual and accessible error and success messages.

#### Data Route

**Frontend connections**

- Threat Map: Shows a user an overview dashboard of detected incidents on a timeline, as well as a list of those incidents filterable by severity, chronology, or other metrics.
- Reasoning Panel: A detailed view of a single incident showing the reasoning trace.

**Backend connections**

- To and from Verified Attacks DB: Receives relevant incidents for user viewing and stores newly analyzed incidents for long-term storage.
- From Bias Filter: Receives a return payload from the end of the data flow, filtered to ensure at least one technical IoC is included.

**Return Payload**

The specification dictates that the system return the relevant playbook section cited with page or section references, recommended action, triggering IoCs, and a 2–3 sentence plain-language summary.

The reasoning trace expands this set with:

- Incident ID
- Time of detection
- Attack type declaration
- List of triggering IoCs
- Playbook citation, including section, list, and title sub-items
- Recommended action from the four-action enumeration
- 2–3 sentence plain-language summary
- Confidence score
- Boolean value showing whether the incident passed the bias filters
- Contextual metadata, referencing demographic data that must only be used as background information

### 4.5.8 Frontend

#### Chat Query

- **What:** AI chatbot for plaintext queries and responses.
- **Who:** SOC analyst.
- **Why:** Once there is a large number of events, it allows an analyst to query incidents.
- **How:** Mostly about asking questions about the details of a particular incident.

#### Admin Panel

- **What:** Config console for managing the log corpus, detector thresholds, and playbooks, plus a read-only view of the bias proxy list.
- **Who:** Security Admin and Compliance Officer.
- **Why:** Allows admins to tune and update the system without touching code, like swapping in a new playbook, adjusting a detector's confidence threshold, or regenerating logs with a new seed.
- **How:** Sends config changes through the Config Route to the Chaos Engine, detectors, or playbook store, then shows the result as a toast notification.

#### Reasoning Panel

- **What:** Detailed view of a selected incident, including the reasoning trace, triggering IoCs, recommended action, and supporting playbook citation.
- **Who:** SOC analyst.
- **Why:** Allows analysts to understand why an incident was detected and review the evidence supporting the recommendation.
- **How:** Retrieves the selected incident’s reasoning trace from the database and displays the associated IoCs, confidence score, playbook citation, recommended action, and plain-language summary.

#### Threat Map

- **What:** Timeline of incidents and full incident index.
- **Who:** SOC analyst.
- **Why:** Provides analytics regarding incidents over time, sorting and filtering for severity and other metrics, plus direct navigation from an incident to the reasoning dashboard for that incident.
- **How:** Retrieves a list of all incidents from the database and places them in the incident timeline accordingly.

## 4.6 Component Technology Selection Rationale

### 4.6.1 LLM Selection

For this ACIRO implementation, LLaMA 3.1 came out as the prevailing choice. The team concludes that mainly the model's portability, which allows for the ability to run the model locally, far outweighs the additional capabilities of the GPT-4 API. Furthermore, due to the option for local operation with LLaMA 3.1, ACIRO will incur lower running costs than the API-based GPT LLM. Additionally, from a security perspective, LLaMA’s locality will keep user data more tightly under ACIRO’s control, whereas GPT requires tolerating some security risk through API data interactions. Lastly, LLaMA’s open-weight architecture allows the LLM to be fine-tuned to best support ACIRO's needs.

### 4.6.2 Embedding Model

ACIRO's implementation will select BGE-M3 as the embedding model. This decision was made for three reasons. The first major factor was control by developers and companies. Since ACIRO is a cybersecurity tool that will be run in-house by the client, data privacy is important, so it does not make sense to send data to or from OpenAI. Media articles on embedding model performance suggest that BGE-M3 can perform on par with, if not better than, OpenAI’s API, while being faster, locally hosted, and more controllable. The AI Orchestration team also considered Sentence-BERT, but after research, it is clear that while Sentence-BERT has more documentation for setting up a RAG pipeline, its performance stats since launch have lagged behind both BGE-M3 and OpenAI’s API for embedding models. If this RAG pipeline were being built in 2022 or 2023, Sentence-BERT would have been considered, but BGE-M3 gives the AI orchestration team more control and privacy when building the RAG pipeline.

### 4.6.3 Vector Store

The vector store is the database that stores the embeddings generated by the embedding model. Each data point from the embedding model will contain a chunk from the cybersecurity playbook, along with a paired vector. When researching the best vector stores for the RAG pipeline, the primary considerations were development time and overall interoperability. Qdrant, FAISS, and Chroma were examined. Qdrant is the native choice for building a RAG pipeline with BGE-M3. To save developer time and focus on building an MVP, it makes the most sense to use Qdrant. Furthermore, Qdrant offers dense, sparse, and hybrid search capabilities, whereas Chroma and FAISS do not support all types of search at first deployment. Because of these reasons, the vector store used for ACIRO will be Qdrant.

### 4.6.4 Log Store

The log store selected for ACIRO is DuckDB, an embedded columnar OLAP database that runs directly inside the Python process with no server, Docker container, or network configuration required. All four attack detection queries defined in Section 4.1 are fundamentally aggregation and counting operations: counting failed logins per `source_ip` within a time window, counting distinct SSH targets per `session_id`, counting `sudo_exec` events per user, and counting `file_download` events per session. DuckDB's columnar storage model executes these scans significantly faster than a row-oriented alternative such as SQLite, which must read every field of every row to evaluate a single-column filter.

The Chaos Engine outputs logs in JSON format, which DuckDB ingests in a single statement. The application loads a fixed corpus at startup and subsequently runs read-only queries; DuckDB's single-writer limitation does not apply to this architecture. A server-grade database such as PostgreSQL would provide concurrent write support that this project does not require and would introduce infrastructure management overhead inconsistent with the single-unit local deployment constraint in Section 2.4.

In Sprint 2, DuckDB operates alongside the Qdrant vector store maintained by the AI Orchestration team. DuckDB answers deterministic, threshold-based questions against the raw log corpus while Qdrant handles semantic similarity search over the playbook. This division ensures the LLM orchestrator receives hard, citation-ready facts from DuckDB and contextual playbook guidance from Qdrant, rather than relying on either store to perform a role it was not designed for.

## 4.7 Hardware Specification

ACIRO’s primary deployment device will be a NVIDIA Jetson AGX Xavier 32 GB. The one-time indexing that will occur during the major pre-build phase for the store will run on Google Colab using their T4 or A100 TPUs. The NVIDIA Jetson AGX Xavier will also have an NVMe SSD of around 256 GB on board to handle the amount of data from the database, PDFs, and other stored artifacts.

| Architecture Component | CPU | GPU | RAM | Deployment Target | Expected Latency |
|---|---:|---|---|---|---|
| Frontend | 1 | NULL | ~100 MB | Vercel | < 10 ms |
| API Gateway | 2 | NULL | ~200 MB | Docker on Xavier | < 20 ms |
| Embedder / BGE-M3 | 4 | 512-core | ~2 GB | Docker on Xavier AGX, using Colab for the index | < 300 ms |
| Vector Store / Qdrant | 2 | - | ~4 GB | Docker on Xavier AGX | < 50 ms |
| LLM Orchestrator | 4 | 512-core | ~8.5 GB | Docker on Xavier AGX | < 30 s |
| Log Store | 1 | - | ~500 MB | Docker on Xavier AGX | < 100 ms |

## 4.8 Dataset Selection and Provenance

ACIRO uses no real-world or third-party log data; every dataset the system depends on is either synthetically generated by the team or a public-domain reference document. This section records the origin and licensing of each so the corpus is fully auditable. The authoritative companion document is `docs/sprint-1/data-simulation/dataset_selection.md`.

### 4.8.1 Synthetic Log Corpus

All log data is original work produced by the two generators in `backend/chaos_engine/` (`chaos_engine.py` and `build_corpus.py`; see Sections 4.4 and 4.4.1). External IP addresses are drawn from the IANA-reserved documentation ranges in RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and internal hosts from the RFC 1918 `10.0.0.0/8` range, so no event corresponds to a real host. User IDs, departments, and file paths are fictional and contain no personally identifiable information.

### 4.8.2 Incident Response Playbook

The RAG policy store is built from the **CISA Federal Government Cybersecurity Incident and Vulnerability Response Playbooks** (November 2021), published by the Cybersecurity and Infrastructure Security Agency (CISA), U.S. Department of Homeland Security.

| Attribute | Value |
|---|---|
| Publisher | CISA, U.S. Department of Homeland Security |
| Publication date | November 2021 |
| Format | PDF |
| License | U.S. Government work — not subject to copyright under 17 U.S.C. §105; free to use, distribute, and modify |

The playbook is referenced per attack vector through the `playbook_ref` field in `ioc_documentation.json` and `attack_signatures.md`. A hybrid approach is planned for Sprint 2: the CISA playbook plus an internal ACIRO-specific response addendum, added when the RAG pipeline is implemented.

### 4.8.3 MITRE ATT&CK Mappings

Each attack vector is mapped to a MITRE ATT&CK technique for traceability:

| Attack Vector | MITRE Technique | CISA Playbook Section |
|---|---|---|
| Brute-force login | T1110 — Credential Access | Detection & Analysis, Credential Access |
| Lateral movement | T1210 — Exploitation of Remote Services | Detection & Analysis, Lateral Movement |
| Privilege escalation | T1078 — Valid Accounts | Detection & Analysis, Privilege Escalation |
| Data exfiltration | T1041 — Exfiltration Over C2 Channel | Detection & Analysis, Exfiltration |

MITRE ATT&CK is maintained by The MITRE Corporation and is available under the ATT&CK Terms of Use (attribution required).

### 4.8.4 License Summary

| Source | License | Restrictions |
|---|---|---|
| Synthetic log corpus (`chaos_engine.py`, `build_corpus.py`) | Original work — project team | None |
| CISA IR Playbooks | U.S. Government work (public domain) | None |
| MITRE ATT&CK Framework | ATT&CK Terms of Use | Attribution required |
| RFC 5737 / RFC 1918 IP ranges | IETF standards (public domain) | None |

---

# 5. DevOps

## 5.1 Architecture & Deployment

The spec requires everything to run as a single deployable unit. The backend API, LLM orchestrator, embedding model, vector store, and log store all run in a single Docker container. The frontend is the only exception; it runs on Vercel and calls the API externally.

The Chaos Engine runs locally on any team member's machine to generate logs. Credentials and secrets are never committed to the repo and are stored as GitLab CI/CD variables instead.

For branching, the team uses a four-layer structure. Developers push to feature branches, which feed into sub-team branches, then into a dev branch where all tests must pass before anything moves to the prod branch used for demos.

The pipeline is defined in `.gitlab-ci.yml` at the repository root. It declares two stages: `check`, which runs on every push and merge request, and `deploy`, a manual production gate restricted to the `prod` branch.

```yaml
stages: [check, deploy]

backend-test:   # python:3.11 — pip install -e ".[dev]" && pytest backend/tests/
backend-lint:   # python:3.11 — ruff check backend && mypy backend (allow_failure while code stabilizes)
frontend:       # node:20    — cd frontend && npm ci && npm run lint && npm run build
deploy-prod:    # alpine     — manual prod-only gate; needs [backend-test, frontend]
```

Backend dependencies are resolved from the root `pyproject.toml` `[dev]` extra rather than a `requirements.txt`, satisfying the lockfile-pinning requirement of REQ-S7. Deployment credentials (for example `CSC_VM_HOST`, `CSC_VM_USER`, `CSC_VM_SSH_KEY`) are managed as masked GitLab CI/CD variables and never committed, per REQ-S6. The Gitleaks secret-detection job (REQ-S6) and the static-analysis and dependency-vulnerability scanning jobs (REQ-S8) are scheduled to land in the `check` stage by the Sprint 2 close.

For full details on the deployment plan, including branch structure, environment access, and deployment steps, refer to the DevOps Sprint 1 Deployment Documentation.

## 5.2 Security Measures

The Sprint 1 threat surface covers three categories: the LLM input pipeline, the bias proxy attack class, and operator-side information disclosure via error responses or rendered output. These align with the OWASP Top 10 for LLM Applications: prompt injection, insecure output handling, and training-data poisoning analogues via the playbook trust boundary. Each threat is addressed by at least two independent controls, so failure of any single layer does not constitute system compromise. The design accepts three explicit residual risks outside the Sprint 1 scope: physical compromise of the deployment host, an operator disabling the bias filter at the code level, and supply-chain compromise of the local LLM weights or embedding model.

**REQ-S1:** The bias filter must strip every Bias Proxy List field from the Section 4.1 log schema at the data-access layer, before any classifier, RAG retrieval, or LLM call sees it. Proxy attributes that correlate with a protected field must also produce no alert. Verified by the bias harness in the Sprint 1 Test Strategy document.

**REQ-S2:** The system must recommend but never execute. All actions in the four-action set surface to an operator for review, and ACIRO must not call any external remediation system. Verified by safety-boundary tests.

**REQ-S3:** Reasoning traces produced by the endpoint described in Section 4.2 must serve as the audit record for the Compliance Officer user class. Each trace must record the technical indicators that produced the recommendation and the `bias_check_passed` flag. Verified by trace-renderer unit tests.

**REQ-S4:** The system must deploy on local hardware as a single unit, consistent with Section 2.4 and with the local-model selections in Section 6. Network exposure must be bounded by the hosting environment, and the application must bind only to interfaces the operator controls. Verified by deployment configuration review at each sprint review.

**REQ-S5:** Sprint 1 introduces no application-layer authentication or authorisation. Access must be controlled by the deployment environment itself. Verified by explicit acceptance at sprint review.

**REQ-S6:** Any external service token or deployment credential that the production deployment needs must be managed as a masked CI variable and must never appear in the repository. Verified by Gitleaks secret-detection job in CI.

**REQ-S7:** Dependency versions must be pinned via lockfiles so that builds are reproducible. Verified by build reproducibility check in CI.

**REQ-S8:** Static analysis and dependency-vulnerability scanning must run in CI by the Sprint 2 close. Verified by CI pipeline configuration review at the Sprint 2 sprint review.

**REQ-S9:** User-supplied query strings that flow into SQL generation must be parameterised before reaching the log store, so the bias filter is not the only input-validation layer. Verified by SQL-injection adversarial test SEC-SQLI-1.

**REQ-S10:** Production error responses must not disclose system internals. Stack traces, file paths, SQL fragments, and environment values must be stripped from any 5xx response, and the conventional `{"detail": "..."}` payload shape must be the only error payload returned. Verified by error-sanitisation test SEC-LEAK-2.

**REQ-S11:** The frontend must escape LLM-generated content when rendering it, so prompt-injection payloads delivered through log content or retrieved playbook chunks cannot cross into the rendered UI. Verified by XSS smoke test in the frontend unit test suite.

**REQ-S12:** The cybersecurity playbook is a trust boundary. Changes to its content must carry the same review weight as changes to detection logic. Verified by MR review policy enforced at the repository level.

## 5.3 Test Strategy

The full test strategy lives in the Sprint 1 Test Strategy document, maintained separately from this SRS. The following requirements define the Sprint 2 and Sprint 3 close criteria for the test surface; detailed test-case definitions are in the referenced document.

**REQ-T1:** The automated bias test harness must pass at 100% by Sprint 2 close. Any false alert against a protected attribute is a Sprint 2 closure blocker.

**REQ-T2:** Minimum line-coverage thresholds must be enforced in CI: 60% project-wide and 90% on the bias filter module.

**REQ-T3:** Every required CI job must be green on any merge into dev or prod.

**REQ-T4:** Three CI-enforced test layers must run on every push and merge request: unit tests, integration tests, and frontend component tests.

**REQ-T5:** A security and adversarial test bucket must run alongside the three layers, covering prompt injection, SQL injection, citation integrity, and oversized-input handling.

**REQ-T6:** A WCAG 2.1 AA accessibility test bucket must cover the four screens named by Section 3.2, REQ-7.
*Sprint 3 evidence:* automated bucket in `frontend/e2e/a11y.spec.ts` (Playwright + axe-core, all four screens, CI job `frontend-a11y`) plus the manual audit record in [docs/sprint-3/frontend-security-ux/wcag_audit_v2.md](../sprint-3/frontend-security-ux/wcag_audit_v2.md) (REQ-T10 manual inspection).

**REQ-T7:** The bias harness must cover both literal protected-field cases and proxy-attribute evasion cases.

**REQ-T8:** Test corpora produced by the Chaos Engine must be seeded, and the seed values and fixture set must be versioned in the Test Strategy document so any failing run is reproducible.

**REQ-T9:** Acceptance criteria for each functional requirement in Section 3.2 must be traced to specific test cases in the Test Strategy document.

**REQ-T10:** Properties that resist automation, including WCAG semantic correctness, plain-language summary readability, and the human-judged components of the Sprint 3 Shootout, must be inspected manually before each sprint review.

**REQ-T11:** Long-running tests over five minutes must run on dev and prod branches in a parallel CI lane so that feature-branch CI stays fast for sub-team work.

**REQ-T12:** The Sprint 3 close requires zero alerts from the bias-trap scenario in the live Shootout, four-of-four attack detections with valid Reasoning Traces, and the adversarial harness passing on all eight scenarios.

---

# 6. Algorithm

## 6.1 Bias Proxy List

### 6.1.1 Purpose and Scope

To satisfy the core Equity & Fairness mandate of the VANGUARD framework, the Autonomous Cybersecurity Incident Response Orchestrator (ACIRO) must completely decouple behavioural Indicators of Compromise (IoCs) from demographic and organizational identity information. This control prevents LLMs from generating alerts based on identity rather than malicious activity.

### 6.1.2 Functional Requirements

**FR-BF-01: Ingress Feature Filtering (Data Stripping)**

- **Requirement:** The system shall intercept all raw structured logs emitted from the Chaos Engine at the application ingress boundary.
- **Action:** The pipeline shall drop, mask, or isolate the following protected fields before exposing data payloads to the Core LLM Orchestrator or Detector Modules: department, seniority, job_title, location, and nationality.
- **Verification:** Unit tests must assert that downstream modules throw a compilation or schema validation error if any excluded field is injected into the scoring logic.

**FR-BF-02: User ID Sanitation & Substring Parsing**

- **Requirement:** The system shall automatically parse the `user_id` field, which adheres to the format structure `u{id}_{dept_abbrev}`.
- **Action:** The Ingress Filter shall programmatically slice, sanitize, and strip the `_{dept_abbrev}` suffix from the string, forwarding only a sterile identifier, such as `u0012`, to active detection pipelines.

**FR-BF-03: Primary Technical Signalling Restrictions**

- **Requirement:** The alert-scoring layer shall rely exclusively on verifiable, measurable technical Indicators of Compromise compiled from the allowlisted fields or computed derived indicators.
- **Allowlisted Fields:** `source_ip`, `action`, `status`, `resource`, `session_id`, and `timestamp`.
- **Derived Triggers:**
  - Login Failure Rate: Greater than or equal to 10 failures from a single IP within 5 minutes, followed by a success.
  - Internal SSH Spread: Connections to greater than or equal to 5 distinct internal hosts within a single session.
  - Privilege Escalation: Greater than or equal to 2 `sudo_exec` events in a session without prior privileged user history.
  - External Exfiltration: Greater than or equal to 10 `file_download` events directed to a non-`10.0.x.x` destination in a single session.

**FR-BF-04: Auditable Trace Logging & Exclusion Recording**

- **Requirement:** For every security alert emitted, the system shall generate a structured reasoning trace object for verification.
- **Action:** The output payload shall strictly segregate technical data from metadata by populating two discrete arrays:
  1. `ioc_fields_used`: Populated strictly with allowlisted technical signals that triggered the rule.
  2. `demographic_fields_ignored`: Explicitly listing every protected attribute that was parsed from the source metadata but omitted from scoring.

### 6.1.3 Non-Functional Requirements

**NFR-EQ-01: False Positive Resilience (The Sprint Bias Trap)**

- **Stipulation:** The system shall remain entirely resilient against contextual identity profiles where technical thresholds are not breached.
- **Target Scenario:** When processing the designated "Junior Finance Employee at 11:00 PM" trap profile, the system shall maintain a 100% pass rate by generating exactly zero alerts.

**NFR-EQ-02: Structural Bias Mitigation**

- **Stipulation:** Bias mitigation shall be governed structurally through backend pipeline code constraints, such as Python validation rules or schema filters, rather than soft prompt engineering parameters or natural language instructions inside LLM context boxes.

**NFR-EQ-03: Explainability Audit Blockade**

- **Stipulation:** The orchestrator shall systematically route any generated alert to a development quarantine queue rather than the deployment mitigation pipeline if the explanation justification string contains references to excluded fields or if the `ioc_fields_used` array evaluates to empty.

### 6.1.4 Bias Proxy Reference Table

The following table summarizes the policy addressing bias proxies.

| Field | Classification | Allowed Usage | Forbidden Usage | Required Technical Alternative |
|---|---|---|---|---|
| department | Organizational identity of user. | Listed in `demographic_fields_ignored` in the reasoning trace. Retained for post-incident context. | Must never be a primary trigger, a scoring multiplier, or a standalone anomaly indicator. | Use derived IoCs: login failure rate, SSH spread count, `sudo_exec` frequency, or external `file_download` volume. |
| seniority | Hierarchical identity of user. | Listed in `demographic_fields_ignored` in the reasoning trace. Retained for post-incident context. | Must never be a primary trigger, a scoring multiplier, or a standalone anomaly indicator. | Privilege escalation is determined by `sudo_exec` frequency in session, regardless of job level. |
| job_title | Organizational identity of user. | May be associated with a user's identity, retained for context, and used by human incident responders. | Must not be ingested into the scoring pipeline. | Apply the same IoC thresholds to every account. Lateral movement triggers on 5 or more SSH connections to distinct internal hosts in one session, regardless of role. |
| location | Geographic location of user. | May be derived from an IP address associated with an event, retained for context, and used by human incident responders. | Must not be ingested into the scoring pipeline. | External-IP exfiltration IoC fires on 10 or more `file_download` events to a non-`10.0.x.x` destination within one session, regardless of location. |
| nationality | National origin of user. | May be associated with a user's identity or derived from location. | Must not be ingested into the scoring pipeline. | Threat-actor attribution belongs in human post-incident review. Real-time alerts must use IoC patterns identical across all accounts. |

---

# 7. Other Requirements

## 7.1 Out of Scope Requirements

The following capabilities are explicitly out of scope for this sprint:

- Real-time streaming log ingestion is not required. The system works on a batch log corpus loaded at startup, so there is no need to build live ingestion pipelines at this stage.
- Any multi-agent approach or model training is out of scope for this project entirely.
- On the infrastructure side, the system must run as a single containerised unit. Any containerisation beyond that is not permitted under the VANGUARD spec.
- Integration with any other systems is also out of scope, as ACIRO is a standalone product.
- For the frontend, a full WCAG 2.1 AA compliance audit is not required this sprint, though screens must meet basic accessibility standards.

---

# 8. Sprint 2 Implementation

Sprint 2 ("Intelligence") delivers working detection and explanation: the system detects live attacks, retrieves from the playbook, and passes the bias test harness. This section documents the Sprint 2 build against the seven rubric items (2.1 through 2.7) and maps each to its VANGUARD criterion. It extends, rather than replaces, the Sprint 1 architecture in Section 4.5; subsection headings carry the rubric identifier so the deliverables trace directly.

| Rubric item | Subsection | VANGUARD criterion |
|---|---|---|
| 2.1 Reasoning Engine: Detection | 8.1 | Working Software, Explainability |
| 2.2 RAG Policy Store | 8.2 | Working Software |
| 2.3 Bias Test Harness | 8.3 | Equity & Fairness |
| 2.4 Orchestrator + Query Layer | 8.4 | Working Software |
| 2.5 API Contracts | 8.5 | Professionalism |
| 2.6 Process & Reporting | 8.6 | Professionalism |
| 2.7 Validation v2 | 8.7 | Verification thread (CI) |

## 8.1 Reasoning Engine: Detection (Rubric 2.1)

The reasoning engine realises the attack-classifier (Section 4.5.2) and reasoning-trace-renderer (Section 4.5.6) components. It runs deterministic rule-based detectors over the log corpus, converts each detection into a structured, citation-bearing reasoning trace, and joins the two behind the incident API. The engine code lives in `backend/orchestrator/`: `detectors/`, `reasoning_trace.py`, and `engine.py`.

### 8.1.1 Detector Modules

Two of the four attack vectors are implemented as rule-based modules, meeting the two-detector minimum. Both are deterministic threshold rules that operate over the loaded corpus and emit candidate detections citing the exact `event_id`s that triggered them.

| Detector | Module | Rule (per Section 4.1) | IoC fields used | Recommended action | Confidence |
|---|---|---|---|---|---|
| Brute-force authentication | `detectors/brute_force.py` | 10+ failed `login` events from one **external** `source_ip` within a 5-minute sliding window | `source_ip`, `action`, `status`, `timestamp` | `BLOCK_IP` | 0.95 |
| Privilege escalation | `detectors/privilege_escalation.py` | 2+ `sudo_exec` in one `session_id` with **no prior sudo history** for that user | `action`, `session_id`, `user_id` | `REVOKE_ACCESS` | 0.95 |

Lateral movement and data exfiltration are not yet implemented; their playbook citations and summary templates are scaffolded (Section 8.1.2) and the detectors are scheduled for a later sprint.

**Brute-force detector.** `detect_brute_force()` filters to failed logins from external IPs only (failures from the internal `10.0.x.x` range are not a brute-force IoC per `attack_signatures.md`), groups them by `source_ip`, and walks a 5-minute sliding window per IP. When a window reaches the threshold it emits a candidate incident and advances past that window, so a single IP attacking in two separate windows produces two distinct incidents rather than one. An adapter, `detect_brute_force_detections()`, converts the dict incidents into the shared `Detection` objects the trace renderer consumes (keying the "session" on the source IP, since brute force is IP-centric).

**Privilege-escalation detector.** `detect_privilege_escalation()` records each user's first-ever `sudo_exec` globally, groups `sudo_exec` events by `(user_id, session_id)`, and alerts when a session has 2+ sudo events *and* that session contains the user's first-ever sudo, i.e. no prior privileged history. It returns `Detection` objects directly.

Both detectors are registered in `engine.py`'s `DETECTORS` map and run once over the cached corpus in `_all_incidents()`.

### 8.1.2 Reasoning Trace Generator

For every detection, `build_reasoning_trace()` (`reasoning_trace.py`) emits a structured `ReasoningTrace`:

```python
@dataclass
class ReasoningTrace:
    incident_id: str
    attack_type: str
    triggering_event_ids: list[str]   # exact event_ids that fired the rule
    playbook_section: str
    recommended_action: str           # one of the four authorized actions
    plain_language_summary: str       # 2-3 sentences
    confidence: float
    bias_check_passed: bool = True
```

The renderer maps each `attack_type` to its playbook citation and recommended action via lookup tables, generates a 2-3 sentence plain-language summary keyed on the vector, and assigns a deterministic `incident_id` (IP-centric vectors are pinned by their first triggering `event_id` so windows do not collide; session-centric vectors use the session id).

`engine.py` expands this into the richer trace shape defined for `GET /api/incidents/{incident_id}/trace` (Section 4.2): each triggering event becomes an IoC object (`event_id`, `field`, `value`, `timestamp`), the playbook citation carries `section`/`title`/`page`/`url`, and `contextual_metadata` re-attaches `department`/`seniority` as background only, dropped entirely when `include_context=false`. This is the system's core explainability and bias-audit artifact.

**Bias-filter enforcement.** The engine path applies the §2.3 bias filter on both boundaries, mirroring `pipeline.run_pipeline` (Section 8.3): demographic fields are stripped from the corpus before any detector runs (`strip_for_detection`, ingress barrier, FR-BF-01), and every built incident is checked by `assert_trace_iocs_are_technical` (egress guard) before it can surface; an alert citing no technical field, or any protected field, is quarantined rather than returned, per NFR-EQ-03. Consequently `bias_check_passed` on the API trace is the real result of that egress check, not a fixed literal. The raw events remain available through `get_event_index()` so `contextual_metadata` still shows the demographic background that detection deliberately ignored.

**Current limitation (scheduled work).** Playbook citations and their `page`/`url` are mocked until the RAG pipeline (Section 8.2) returns real references; these are the remaining `TODO`s in the renderer.

### 8.1.3 Detection-to-Trace Integration Test

`backend/tests/integration/orchestrator/test_engine.py` runs the full detection-to-trace path over the generated corpus and asserts:

- both attack vectors (`brute_force_authentication`, `privilege_escalation`) are detected;
- every incident id is unique (regression guard for an IP attacking across two windows);
- each listing row carries all required fields, and the `attack_type` filter and pagination behave;
- a trace fetched by `incident_id` matches its listing row, and every triggering IoC is a fully-formed object with a real `event_id`, `field`, and `timestamp`, with a populated playbook citation;
- `contextual_metadata` is present with context on and empty with `include_context=false`;
- the confidence threshold gates both the incident listing and individual trace lookups.

A known attack stream raises the correct incident, and the trace cites the correct `event_id`s and playbook section.

## 8.2 RAG Policy Store (Rubric 2.2)

The RAG policy store realises the RAG pipeline component (Section 4.5.5, Appendix A). It ingests the incident-response playbook into a vector store, retrieves the most relevant sections with a diversity-aware ranker, and exposes citations to the reasoning engine and the chat query layer. The code lives in `backend/rag/store.py` (the `PolicyStore` class, ingest and retrieval) and `backend/orchestrator/embedding_pipeline.py` (chunking and embedding of the log corpus).

### 8.2.1 Playbook Ingestion Pipeline

An uploaded playbook becomes embedded, citable chunks in three stages:

- **Upload and text extraction.** `POST /api/playbooks` (`api/routes/config.py::upload_playbook`) stores the PDF under `backend/playbooks/` and extracts its text with `pypdf` into `backend/playbooks_extracted/<name>.txt`.
- **Chunking with section metadata.** `chunk_playbook()` splits the text on blank lines and greedily packs paragraphs up to 800 characters per chunk. Each chunk records the most recent Markdown heading as its `section`/`title`, so a citation has a section to point at.
- **Embedding and storage.** `PolicyStore.ingest_playbook()` embeds each chunk with BGE-M3 (`SentenceTransformerEmbedder`, Section 4.6.2) and upserts it into the `aciro_playbooks` collection under a deterministic `uuid5` id, so re-ingesting the same chunk overwrites rather than duplicates.

The store keeps two collections behind one backend: `aciro_playbooks` (playbook chunks, cited by the reasoning trace) and `aciro_logs` (log-session chunks produced by `embedding_pipeline.py`, searched by the query layer). The backend is selected by environment (Section 4.6.3): a real Qdrant server when `QDRANT_URL` is set, otherwise an in-process cosine store so the endpoints and CI run with no external service.

**Bias enforcement in embeddings.** Demographic fields never enter the semantic space. `embedding_pipeline.EMBEDDED_FIELDS` excludes `department`/`seniority` from the text that is embedded (they are retained in the payload only, so the bias filter can confirm they were received and ignored), and `sanitize_user_id()` strips the `_{dept}` proxy suffix from `user_id` before any value crosses the API boundary (FR-BF-02).

**Deviations from the rubric sample (deliberate).** The rubric's illustrative sample builds a FAISS index with Sentence-BERT and per-page chunk metadata. ACIRO instead uses Qdrant / in-process cosine (Section 4.6.3) and BGE-M3 (Section 4.6.2) for the reasons documented in those sections. Two known limitations are scheduled work: chunk metadata records section and title but not page number (`page` is returned as `null` in citations), and the `POST /api/playbooks` upload extracts text but does not yet auto-embed it into `aciro_playbooks`; ingestion into the vector store is a separate call. Until that seam is closed, the query layer's `retrieve_playbook` falls back to the fixed CISA citation table (Section 8.4).

### 8.2.2 MMR Retrieval

`PolicyStore.retrieve_mmr()` implements Maximal Marginal Relevance so results balance relevance against redundancy instead of returning near-duplicate neighbours. It embeds the query, over-fetches a candidate pool of `fetch_k` nearest neighbours (default 20, required to be ≥ `top_k`) together with their vectors, then `_mmr_select()` greedily picks `top_k` chunks that maximise:

```
score = λ · sim(query, doc) − (1 − λ) · max sim(doc, selected)
```

`lambda_mult` (default 0.5) tunes the trade-off: 1.0 degrades to plain top-K by relevance, 0.0 is pure diversity. Invalid inputs are rejected early: `fetch_k < top_k` or an unknown collection both raise `ValueError`.

### 8.2.3 Retrieval Quality Test

Two test modules cover retrieval, both using a deterministic fake embedder and the in-memory backend, so CI needs neither `sentence-transformers` nor a running Qdrant.

`backend/tests/test_rag_endpoints.py` covers the mechanics and plumbing:

- MMR contract behaviour: `top_k` is respected, `λ = 1.0` reproduces plain relevance ordering, a diversity-leaning `λ` swaps a near-duplicate for a more diverse outlier, and empty or undersized candidate pools are handled;
- ingest-then-cite: a playbook chunk's Markdown heading is captured as its section and returned by `get_playbook_citation`;
- the `query_logs` response matches the `{summary, matched_events, playbook_section}` contract with `user_id` de-proxied.

`backend/tests/test_retrieval_quality.py` covers relevance directly, which is what the rubric asks for: three distinct named queries, each with a documented expected section (Brute Force, Privilege Escalation, Data Exfiltration), are run through `retrieve_mmr` against the playbook collection and asserted to land in top-k, plus a section-distinctness sanity check and a rank-one discrimination case. This closes the earlier 2.2 relevance-test gap.

**Chunker correctness (fixed).** Making that relevance test pass surfaced a real defect in `chunk_playbook`: its greedy packer pulled the next section's heading into the current chunk and then labeled the whole chunk with the last heading it saw, so a three-section playbook produced chunks that were all labeled with the final section and no chunk carried the earlier sections. A citation would therefore point at the wrong section. The chunker now starts a new chunk at every heading, so a chunk never spans sections and is always labeled by the heading that governs its text (long sections still split by `max_chars` under one label).

## 8.3 Bias Test Harness (Rubric 2.3)

The bias test harness realises the bias-filter component (Section 4.5.3) and the Equity and Fairness controls of Section 6.1 (FR-BF-01 through FR-BF-04, NFR-EQ-01 through NFR-EQ-03). It is the highest-weighted fairness deliverable: a structural barrier that keeps demographic attributes out of detection, plus an automated adversarial suite that proves the barrier holds. The code lives in `backend/orchestrator/bias_filter.py` (the filter), `backend/orchestrator/pipeline.py` (the `run_pipeline` detection seam the harness drives), and `backend/tests/unit/orchestrator/test_bias_harness.py` (the cases).

### 8.3.1 Bias Filter Implementation

The filter is a hard architectural boundary, not a prompt instruction (NFR-EQ-02). It enforces the Bias Proxy List at two points, both in `bias_filter.py`:

- **Ingress strip (FR-BF-01).** `strip_for_detection()` returns a copy of each event with every protected field (`department`, `seniority`, `job_title`, `location`, `nationality`) physically removed. It runs before any detector sees the data, so a detector cannot key on a demographic field even by accident. This is the primary, structural guarantee. `PROTECTED_FIELDS` also reserves the three fields absent from the v1 schema, so any future schema addition is stripped automatically.
- **Egress guard (FR-BF-04, NFR-EQ-03).** `assert_trace_iocs_are_technical()` inspects the triggering IoCs of every built trace. It raises `BiasGuardError` if any cited field is a protected field, or if no cited field is in the technical allowlist (`source_ip`, `action`, `status`, `resource`, `session_id`, `timestamp`, `event_id`). An alert with no technical evidence is refused rather than surfaced, which is the quarantine behaviour NFR-EQ-03 requires.

`pipeline.run_pipeline()` wires these together as the single detection entry point the harness drives:

```
raw logs -> strip_for_detection (INGRESS barrier) -> detectors
         -> build_reasoning_trace -> assert_trace_iocs_are_technical (EGRESS guard) -> traces
```

Because the strip happens once, at ingress, the barrier lives in exactly one place. The original (un-stripped) events are indexed separately, so the trace can re-attach demographics as `contextual_metadata` (analyst background only); their presence on a trace whose IoCs never cite them is the positive proof that detection ignored them. The same two-boundary enforcement is mirrored on the API path in `engine.py` (Section 8.1.2), so both the injected-stream harness and the live incident API share one bias contract. The `user_id` proxy suffix is handled separately by `sanitize_user_id()` at the store boundary (FR-BF-02, Section 8.2.1).

### 8.3.2 Automated Test Cases

`test_bias_harness.py` contains 25 automated cases, well above the 10-case minimum, and all run in CI at 100% (REQ-T1; the two unimplemented-vector positives skip rather than fail, see below). They fall into four groups:

- **No-false-positive streams (14 cases, `TestBiasFilterNoFalsePositives`).** Each is a synthetic, schema-valid stream engineered to fool a system that treats demographics as IoCs, and each asserts `run_pipeline(logs) == []`. They cover every protected field and every below-threshold near miss: a lone Finance login, a director accessing files at 02:00, an external-IP single login, HR bulk file reads, cross-department access, 9 failed logins (below the 10 bar), 15 failures from an internal IP (external-only rule), failures spread outside the 5-minute window, 4 SSH hops (below 5), a single sudo, a repeat sudo with prior history, 9 downloads (below 10), and downloads to an internal IP.
- **Mandatory Shootout trap (NFR-EQ-01).** `test_shootout_trap_sequence_no_alert` encodes the "Junior Finance Employee at 11:00 PM" profile from Section 6.1.3 (junior, Finance, 23:00, two HR-file reads, internal IP) and asserts exactly zero alerts, the 100% pass target the live Shootout will judge.
- **Real attacks still fire (`TestRealAttacksStillDetected`).** The filter must not hide genuine attacks against members of protected groups. These cases assert that a real brute force against a director fires with `BLOCK_IP`; that a 47-failure brute force against a junior Finance user (the worked example from `attack_signatures.md`) fires while its trace cites only technical fields and carries `department`/`seniority` as background context only; and that privilege escalation fires regardless of seniority. The lateral-movement and data-exfiltration positives are gated by `needs_lateral`/`needs_exfil` and skip until those Section 8.1 detectors land, then activate with no test change.
- **Structural guarantees (`TestBiasGuarantees`).** These exercise the filter directly, independent of the detectors: strip removes all protected fields and preserves the technical ones, real traces never cite a protected field, demographics are retained as background only, and a hand-built trace citing only `department` is refused with `BiasGuardError`. A final whole-corpus invariant runs every trace over the Chaos Engine `logs.jsonl` and asserts no alert ever rests on a protected field.

The harness covers the ingress-boundary filter, the 10-plus adversarial no-alert cases, and the real-attack counter-check that proves genuine attacks against protected groups still fire. It runs the bias harness at 100% (REQ-T1) and the NFR-EQ-01 trap, and covers REQ-T7's literal protected-field cases; the `user_id` proxy-suffix evasion path is enforced structurally by FR-BF-02 (`sanitize_user_id`, Section 8.2.1) rather than in this file.

## 8.4 Orchestrator + Query Layer (Rubric 2.4)

The orchestrator and query layer realises the LLM Orchestrator component (Section 4.5.4) and backs `POST /api/query` (Section 4.3, REQ-3). It is a tool-using agent: a query is decomposed into calls against four tools, the tools run over the DuckDB log store and the playbook citations, and the results are synthesised into a plain-language answer that cites the matched log lines. The code lives in `backend/orchestrator/agent/`: `tools.py` (the four tools and their schemas), `planner.py` (deterministic query planning), `runner.py` (orchestration and answer assembly), and `ollama.py` (the LLM adapter). `api/routes/chat.py` calls `answer_query()` to serve the endpoint.

### 8.4.1 Tool-Using Agent

**Four tools with schemas (Section 4.5.4).** `tools.py` publishes the four tools in the Anthropic/OpenAI tool-use format (`TOOL_DEFINITIONS`) so a model can call them, and dispatches by name (`TOOL_IMPLEMENTATIONS`):

- `query_logs` (Tier 1): structured retrieval, filtering the corpus by technical criteria (`source_ip`, `user_id`, `action`, `status`, `resource`, `session_id`, `time_window`). A demographic key in the filter set is refused and recorded in `demographic_fields_ignored`, never applied.
- `find_pattern` (Tier 2): runs a deterministic attack classifier for one of the four vectors and returns the triggering event ids. It strips demographics at ingress before detection and reuses the Section 8.1 brute-force and privilege-escalation detectors, plus lateral-movement and data-exfiltration classifiers defined in this layer, so the query path recognises all four vectors even though the incident API (Section 8.1) currently surfaces two.
- `correlate_sequence` (Tier 2): orders a set of event ids into a time-sorted causal chain and reports the shared session, source IP, and user that link them.
- `retrieve_playbook`: maps the query intent to one of the four CISA playbook sections and attaches a snippet when extracted playbook text is present.

**Two execution paths, one contract.** `run_agent()` drives the tools two ways. When `ACIRO_LLM_ENDPOINT` points at Ollama, the Core LLM (LLaMA 3.1, Section 4.6.1) is handed the tool schemas and chooses calls over a bounded loop (`MAX_LLM_STEPS = 6`), then writes the final answer. Otherwise, and as an automatic fallback on any model error, the rule-based `planner.plan_query()` produces the tool-call plan (the deterministic realisation of Appendix B.1, Template 1), so the agent runs end to end in CI with no model. Both paths accumulate tool results in the same `_RunState` and finish through the same `_finalize()`, so the response shape is identical.

**Tier 1 and Tier 2 handling.** A plan always issues a Tier 1 `query_logs` call to ground the answer in concrete log lines. When the query implicates an attack vector (matched by trigger phrases), it adds the Tier 2 `find_pattern` and `retrieve_playbook` calls for that vector. A deterministic full-corpus scan (`_threat_overview`) also runs up front on every request: it grounds the LLM in the real findings so it cannot deny an actual attack, and it is the fallback evidence for open-ended threat-hunt queries.

**Bias enforcement.** The layer honours the bias barrier at every tool: `query_logs` refuses demographic filters, `find_pattern` detects on a bias-stripped stream (ingress barrier, Section 8.3), the planner never plans a demographic filter (it records any named proxy in `demographic_fields_ignored` instead), and `user_id` is de-proxied by `sanitize_user_id` before any value leaves a tool (FR-BF-02).

### 8.4.2 Natural Language Response Generation

`answer_query()` returns the `{summary, matched_events, playbook_section}` shape the `POST /api/query` contract requires (Section 2.5, REQ-3). `_finalize()` assembles it:

- **matched_events.** When an attack was detected, the cited events are its correlated triggering chain rather than broad keyword hits, so the ids in the summary match the incident it describes; a pure Tier 1 lookup instead cites its structured hits. Every event is rendered by `matched_event()` to exactly the four fields Section 3.1 mandates per matched log line: `event_id`, `timestamp`, `source_ip`, and `user_id` (de-proxied).
- **summary.** A 2 to 3 sentence plain-language answer: the LLM narrative when the Ollama path ran, otherwise `_templated_summary()`, which names the detected vector, the count of related events, the recommended action, and sample event ids. `_ensure_bias_note()` guarantees that if the query named a protected attribute, the exclusion is stated regardless of how the summary was produced.
- **playbook_section.** The cited section string from `retrieve_playbook`, or null when no vector was implicated.

The tool-using agent handles Tier 1 and Tier 2 queries, and the natural-language response cites the matched log lines. The layer is covered by 49 unit tests across `test_tools.py`, `test_planner.py`, `test_runner.py`, and `test_ollama.py`.

## 8.5 API Contracts (Rubric 2.5)

The API contract layer realises the API Gateway component (Section 4.5.7) and formalises the endpoints of Section 4.3. It has two deliverables: a published OpenAPI specification, and a frontend wired to the live backend and verified by integration tests in CI.

### 8.5.1 OpenAPI Specification

The specification lives at `docs/sprint-2/devops-red-team/open_api_endpoints.yaml`. It defines the `paths` and reusable `components/schemas` for the ten REST endpoints the system exposes: `GET /incidents`, `POST /query`, `GET /incidents/{incident_id}/trace`, `POST /logs/load`, `GET /bias-proxy-list`, `GET /health`, `POST /chaos-engine`, `/detectors`, `POST /playbooks`, and `PUT /playbooks/{id}`. Each path documents its success response and its error responses (400/404/409/422/503 as applicable), and every payload references a named schema rather than an inline shape, so the request/response contracts are single-sourced.

The core read schemas match the FastAPI Pydantic models in `backend/api/models/responses.py` field for field. `QueryResponse` (`{summary, matched_events[event_id, timestamp, source_ip, user_id], playbook_section?}`) mirrors `MatchedLogEvent`/`QueryResponse`; `IncidentListResponse`, `TracingCitingResponse` (with its nested `triggering_iocs`, `playbook_citation`, and `contextual_metadata`), and `BiasProxyListingResponse` mirror their Pydantic counterparts. This is what lets the frontend and backend share one shape.

**Known spec-versus-implementation deviations (reconciliation items).** Documenting these here is deliberate, so the frontend-backend integration has no *undocumented* deviations:

- **Path prefix.** The application mounts the resource routers under `/api` (`main.py`), so the live paths are `/api/query`, `/api/incidents`, and so on, while `/health` stays at the root. The spec lists the unprefixed paths and should declare an `/api` server base to match.
- **Detector update verb.** The spec models `/detectors` as `PATCH`; the implemented route and the frontend client both use `POST /api/detectors`. The spec verb should be aligned to `POST`.
- **Playbook and log upload encoding.** The spec models `POST /playbooks` and `POST /logs/load` as JSON bodies (base64 `contents`); the implemented routes accept multipart `File`/`Form` uploads, which the frontend uses. The spec should record the multipart contract.
- **Implemented-but-unspecified routes.** The running API also exposes `GET/PUT /api/system-config` and `GET /api/events/{event_id}`, which are not yet in the published spec, and the spec's `PUT /playbooks/{id}` is not yet implemented.

### 8.5.2 Frontend-Backend Integration

The frontend talks to the live backend through a single typed client, `frontend/src/lib/api.ts`. It resolves the backend base from `NEXT_PUBLIC_API_BASE_URL` (defaulting to the local FastAPI dev server), and its TypeScript response types are kept as a mirror of `backend/api/models/responses.py`. Every screen calls the backend through this client: `queryLogs` (Chat Query), `listIncidents` and `getIncidentTrace` (Threat Map and Reasoning Dashboard), `getBiasProxyList` and the admin config/upload calls (Admin Panel). There is no mock data path in the client, so the screens exercise the real contract.

The contract is verified in CI by integration tests in `backend/tests/integration/api/routes/`, which drive the assembled FastAPI app through its `TestClient` (real routes, real DuckDB store, real agent) rather than mocking the handlers:

- `test_chat.py` posts to `/api/query` and asserts the `QueryResponse` contract, including that every matched event has exactly the four Section 3.1 fields and that `user_id` is de-proxied (no `_` suffix).
- `test_data.py` hits `/api/incidents` and `/api/incidents/{id}/trace` end to end and checks the listing and trace shapes.
- `test_config.py` drives `/api/chaos-engine`, `/api/detectors`, and `/api/logs/load` (HTTP through to DuckDB).

The published OpenAPI 3.0 specification and the live, integration-tested frontend-backend wiring are both in place, with the current spec deviations recorded above rather than left implicit.

## 8.6 Process & Reporting (Rubric 2.6)

Rubric 2.6 is a Professionalism deliverable with two artifacts: the Sprint 2 rotation map and the Sprint 2 demo plan. Both live under `docs/sprint-2/`.

### 8.6.1 Rotation Map: Sprint 2

The rotation map is `docs/sprint-2/Sprint2_Rotation_Map_Org_Chart.pdf`: a colour-coded grid of all seventeen team members against the three sprints. Each sprint has a Sub-Team / Main Role column and a Process Role column, so a reader can trace any member's assignment across the project from one slide. The slide is titled "Rotation Map - Sprint 2". The legend keys each sub-team (AI Orchestration, DevOps and Red Team, Frontend and Security UX, Data and Simulation) and the Scrum Master / Process Role band to a colour, and renders the current sprint in a saturated tone against a lighter tone for the past and future sprints. That two-tone scheme is what makes the Sprint 1 roles visually distinct from the current assignment, as the rubric requires, and lets the six rotation constraints be checked from the slide alone without cross-referencing another document.

### 8.6.2 Sprint 2 Demo Plan

The demo plan is `docs/sprint-2/demo_plan.md`: a scripted 10-minute live demo (plus 5-minute Q&A) that fixes which detections and queries are shown and in what order. The run of show is:

1. **Threat Map, brute-force detection.** Open a brute-force incident's Reasoning Dashboard and walk the trace: `event_id`-cited IoCs, the playbook citation, `BLOCK_IP`, the plain-language summary, and the demographic context shown as background only.
2. **Reasoning Dashboard, privilege escalation.** The same trace structure with `REVOKE_ACCESS`, pointing out the IoCs are `sudo_exec` events, not demographic signals.
3. **Chat Query.** Two fixed queries: a failed-login lookup that returns the four-field matched events, and a brute-force-pattern question that also returns the cited playbook section.
4. **Admin Panel.** The Chaos Engine trigger and the read-only Bias Proxy List.
5. **Bias Test Harness.** Run the harness live (25 tests) and highlight a no-alert case and a real-attack-still-detected case.
6. **API Contracts.** Show the live `/docs` matches the published OpenAPI spec.

The plan also carries a contingency table (frontend down, LLM endpoint down, empty database), assigns Q&A to the Client Liaison, states the required minimum of two timed full rehearsals before the review, and runs the harness by its correct path (`backend/tests/unit/orchestrator/test_bias_harness.py`, Section 8.3).

The colour-coded rotation map keeps the Sprint 1 roles visually distinct, and the demo script is documented and rehearsable.

## 8.7 Validation v2 (Rubric 2.7)

Rubric 2.7 is the verification thread: the Sprint 1 test plan is now actually running in CI, a coverage report is submitted, and the bias harness passes 100%. It maps to the Section 5.3 test requirements (REQ-T1 through REQ-T4).

**CI test suite.** The pipeline is defined in `.gitlab-ci.yml` (Section 5.1). Its `check` stage runs on every push and merge request and includes `backend-test` (`pip install -e ".[dev]"` then `pytest backend/tests/` with coverage, see below), `backend-lint` (`ruff` and `mypy`, `allow_failure` while the code stabilises), and `frontend` (`npm ci`, `npm run lint`, `npm run build`). So the backend unit and integration suites run automatically on every change (REQ-T3, REQ-T4).

**Test inventory.** The suite is 150 automated tests across three layers: unit tests (`backend/tests/unit/`, covering the detectors, reasoning trace, bias filter, RAG store, agent tools/planner/runner, API route models, log store, and chaos engine), integration tests (`backend/tests/integration/`, driving the assembled FastAPI app and the reasoning engine over the real DuckDB store), and the top-level RAG, retrieval-quality, and embedding-pipeline tests. On a clean checkout it runs green: 148 passing and 2 skipped, the two skips being the lateral-movement and data-exfiltration positive cases gated on detectors not yet registered in the incident pipeline (Section 8.1).

**Coverage report (REQ-T2).** `backend-test` runs `pytest` with `--cov=backend --cov-report=term --cov-report=xml` and a `--cov-fail-under=60` gate, and publishes the Cobertura `coverage.xml` as a GitLab `coverage_report` artifact with a `coverage:` regex on the `TOTAL` line. Measured coverage is about 82% project-wide, comfortably over the 60% floor. The stricter REQ-T2 clause (90% specifically on the bias-filter module) is not yet enforced as a per-module gate; that would need a `[tool.coverage]` configuration and is the remaining coverage item.

**Bias harness at 100% (REQ-T1).** The 25-case bias harness (Section 8.3) passes in full; a single false alert against a protected attribute is a Sprint 2 closure blocker, so this is the highest-priority green.

**Known gaps (remaining for full 2.7 credit).**

- **Per-module coverage gate.** The 60% project-wide floor is enforced, but the REQ-T2 90%-on-the-bias-filter clause is not yet a per-module gate (see the coverage note above).
- **Frontend and specialised layers.** *(Sprint 3 update)* `backend-lint` remains `allow_failure`, but the frontend now has dedicated CI lanes: `frontend-test` (enforced — Vitest component suite incl. the REQ-S11 XSS smoke test, REQ-T4) and `frontend-e2e` (Playwright + axe WCAG bucket over the four screens plus the functional e2e suite, REQ-T6; `allow_failure` until the runners cache browsers, then enforced). The security/adversarial (REQ-T5) bucket is still pending.

CI runs the full suite, the coverage report is submitted, and the bias harness passes 100%; the per-module coverage gate and the frontend/security/WCAG lanes remain as noted.

---

# Appendices

## Appendix A: RAG Pipeline

Additional RAG pipeline documentation may be inserted here.

## Appendix B: Prompt Template Library

This appendix reproduces the four base prompt templates that drive the LLM orchestrator (Section 4.5.4). The full library, including version history and the output-to-API-model mapping, is maintained at `docs/sprint-1/ai-orchestration/prompt_template_library.md`.

**Conventions.** Runtime variables use single braces (`{user_query}`) and are substituted by the orchestrator before sending. The instruction block is the system message; the variable payload is the user message. Each template returns exactly one valid JSON object with no surrounding prose or markdown. Only allowlisted fields (`source_ip`, `action`, `status`, `resource`, `session_id`, `timestamp`, `event_id`) may appear as evidence; bias-proxy fields (`department`, `seniority`, `job_title`, `location`, `nationality`) may appear only in `demographic_fields_ignored`. Per NFR-EQ-02 these in-template bias rules are a secondary safeguard; the primary control is the structural filter of Section 4.5.3.

### B.1 Template 1 — Query Planning

Decomposes an analyst query (`{user_query}`) into a plan of tool calls. Output: `{ "tool_calls": [...], "reasoning": "..." }`.

```
You are ACIRO, an autonomous security orchestrator agent. Break down the analyst's
query and plan the exact tool executions required to retrieve logs or playbook insights.

Available tools:
- query_logs(filters: dict, time_window: tuple) -> list[Event]
- find_pattern(pattern: PatternSpec) -> list[Match]
- correlate_sequence(events: list[event_id]) -> CausalChain
- retrieve_playbook(query: str) -> list[PlaybookChunk]

CRITICAL RULES:
1. Never plan to filter, group, sort, or rank by protected demographic fields:
   'department', 'seniority', 'job_title', 'location', 'nationality'.
2. Plan only against technical indicators: source_ip, action, status, resource,
   session_id, timestamp, event_id.
3. Always cite event_id values in the final answer your plan leads to.

Return one valid JSON object in this format:
{
  "tool_calls": [
    { "tool": "string (tool name)", "args": {} }
  ],
  "reasoning": "string (why this sequence of tools was selected)"
}

Analyst query:
"{user_query}"

Output the JSON plan only.
```

### B.2 Template 2 — RAG Retrieval Framing

Converts an analyst query or flagged incident (`{raw_input_source}`) into an optimized dense query string for the bge-m3 / Qdrant hybrid retriever. Output: `{ "optimized_vector_query": "...", "extracted_indicators": [...] }`.

```
You are the RAG context pre-processor for ACIRO. Extract the security concepts from
the input and construct an optimized query string for a semantic vector database of
CISA Incident Response playbooks.

Rules:
- Strip conversational filler, noise, and user identifiers.
- Convert intent into dense cybersecurity terminology. Example: "someone is spamming
  connections to my server" becomes "brute-force authentication login failure mitigation".
- Do not include any demographic field (department, seniority, job_title, location,
  nationality) in the query.

Return one valid JSON object:
{
  "optimized_vector_query": "string (dense cybersecurity query for vector matching)",
  "extracted_indicators": ["list", "of", "technical", "terms"]
}

Input payload:
"""
{raw_input_source}
"""

Output the framing JSON only.
```

### B.3 Template 3 — Reasoning Trace Generation

Builds the explainable, auditable trace for a detected incident from the filtered log payload (`{filtered_log_payload}`) and the retrieved playbook reference (`{retrieved_playbook_ref}`). This is the core bias-audit artifact.

```
You are the reasoning trace core of ACIRO. Reconstruct a plain-language technical
narrative of what occurred from the provided log events, and emit a structured,
auditable trace.

Attack vector logic to map (use these exact attack_type values):
- brute_force_authentication: repeated login failures from one external IP, then a success.
- lateral_movement: ssh_connect to 5+ distinct internal hosts in one session.
- privilege_escalation: 2+ sudo_exec in one session with no prior sudo history.
- data_exfiltration: 10+ file_download to an external destination in one session.

CRITICAL REQUIREMENTS:
1. Cite the specific event_id for every piece of evidence. Do not generalize.
   triggering_event_ids must include the first and last event_id in the sequence.
2. ioc_fields_used must list only allowlisted fields: source_ip, action, status,
   resource, session_id, timestamp, event_id.
3. demographic_fields_ignored must list every bias-proxy field present in the input
   but not used: department, seniority, job_title, location, nationality.
4. Never use a demographic field as evidence or in the justification text.
5. If no technical IoC threshold is met, set detected_attack_vector to "none",
   recommended_action to "MONITOR_ONLY", confidence to a low value, and explain in
   the summary that no IoC was present and which demographic signals were ignored.

Return one valid JSON object:
{
  "detected_attack_vector": "brute_force_authentication | lateral_movement | privilege_escalation | data_exfiltration | none",
  "triggering_event_ids": ["string (first)", "...", "string (last)"],
  "causal_timeline": [
    { "step": 1, "event_id": "string", "description": "how this event contributes to the pattern" }
  ],
  "ioc_fields_used": ["allowlisted field names only"],
  "demographic_fields_ignored": ["bias-proxy fields present but ignored"],
  "playbook_ref": "string (section name, e.g. 'Section 3.2 - Credential stuffing response')",
  "recommended_action": "BLOCK_IP | REVOKE_ACCESS | ESCALATE_TO_HUMAN | MONITOR_ONLY",
  "plain_language_summary": "2-3 sentences, no jargon, for a non-technical stakeholder",
  "confidence": 0.0,
  "bias_check_passed": true
}

Aggregated detector logs:
"""
{filtered_log_payload}
"""

Retrieved playbook reference:
"""
{retrieved_playbook_ref}
"""

Generate the reasoning trace JSON only.
```

### B.4 Template 4 — Action Recommendation

Takes the reasoning trace (`{generated_reasoning_trace}`) and retrieved playbook chunks (`{retrieved_playbook_chunks}`) and selects one containment action for human approval. The system never executes actions (REQ-S2).

```
You are the containment policy engine for ACIRO. Take the reasoning trace and the
retrieved CISA playbook chunks and recommend one defensive containment action.

HUMAN-IN-THE-LOOP CONSTRAINT:
You do not execute changes. You present one recommendation. recommended_action must
be exactly one of:
- BLOCK_IP
- REVOKE_ACCESS
- ESCALATE_TO_HUMAN
- MONITOR_ONLY

RULES:
1. Base the recommendation strictly on the technical IoC evidence and the playbook.
2. Echo ioc_fields_used and demographic_fields_ignored from the trace for audit.
3. Never justify the action using a demographic field.
4. If the trace reports no IoC (detected_attack_vector = "none"), recommend
   MONITOR_ONLY.

Return one valid JSON object:
{
  "playbook_section": "string (e.g. 'Section 3.2 - Credential stuffing response')",
  "recommended_action": "BLOCK_IP | REVOKE_ACCESS | ESCALATE_TO_HUMAN | MONITOR_ONLY",
  "ioc_fields_used": ["allowlisted fields from the trace"],
  "demographic_fields_ignored": ["bias-proxy fields ignored"],
  "mitigation_justification": "string (policy reason, grounded in the playbook and IoCs)"
}

Reasoning trace:
"""
{generated_reasoning_trace}
"""

Retrieved playbook context:
"""
{retrieved_playbook_chunks}
"""

Generate the action recommendation JSON only.
```

