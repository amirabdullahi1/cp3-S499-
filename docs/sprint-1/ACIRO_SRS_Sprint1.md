# Software Requirements Specification

**for**

# Autonomous Cybersecurity Incident Response Orchestrator (ACIRO)

University of Victoria

May 31, 2026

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
- [5. ResOps (DevOps)](#5-resops-devops)
  - [5.1 Architecture & Deployment](#51-architecture--deployment)
  - [5.2 Security Measures](#52-security-measures)
  - [5.3 Test Strategy](#53-test-strategy)
- [6. Algorithm](#6-algorithm)
  - [6.1 Bias Proxy List](#61-bias-proxy-list)
  - [6.2 Technology Selection Rationale](#62-technology-selection-rationale)
- [7. Other Requirements](#7-other-requirements)
  - [7.1 Out of Scope Requirements](#71-out-of-scope-requirements)
- [Appendices](#appendices)
  - [Appendix A: RAG Pipeline](#appendix-a-rag-pipeline)

---

## Revision History

| Name | Date | Reason For Changes | Version |
|---|---|---|---|
| O. de Groot | May 23rd | Initial SRS skeleton doc created | 1.1 |
| L. Sebestyen | May 27th | Add skeleton for requirements | 1.2 |
| O. de Groot | May 31st | AI architecture included | 1.3 |

---

## 1. Introduction

### 1.1 Purpose

This document describes the software requirements for the Autonomous Cybersecurity Incident Response Orchestrator (ACIRO) developed for SENG 499. This paper defines the overall product, the front end, the algorithm, the backend, and other requirements that are deemed out of scope for the first sprint.

### 1.2 Product Scope

ACIRO is a tool for autonomous security response built for the security operations centre. It monitors logs and automatically detects attacks using an LLM as the reasoning layer. It explains the attacks in plain English for an analyst to reason about.

The system detects various types of attacks: brute-force authentication, data exfiltration, lateral movement, and privilege escalation. There is a reasoning trace for each attack, detailing the reasoning for why the system believes an attack is of a certain type and for why it is an attack. Critically, all detections are based purely on technical indicators and never on demographic attributes such as `department` or `seniority`.

---

## 2. Overall Description

### 2.1 Product Perspective

ACIRO is a product developed for the capstone project for SENG 499. It is a standalone project and will not be integrated as part of a more substantial system. The system generates artificial network requests, processes them, and communicates the results of the reasoning layer through an API to show on the web application.

### 2.2 Product Functions

ACIRO provides three main pieces of functionality:

1. **Natural Language Querying:** Analysts can query all of the logs with plain English and be directed to the relevant playbooks.
2. **Autonomous Mitigation Recommendations:** The AI automatically detects security risk events, retrieves the relevant playbooks, and suggests the recommended action. The system does not execute automatically — it merely suggests actions for a human to review.
3. **Bias Aware Detection:** The AI orchestrator maintains a bias proxy list with fields that it will not use to detect or classify attacks such as `seniority`, `job_title`, `location`, etc.

### 2.3 User Classes and Characteristics

ACIRO features three core user classes each corresponding to one of the previous three functions of the system:

- **SOC Analyst:** Queries the system with plain English to find threats without needing to manually parse logs.
- **Security Admin:** Reviews the suggested mitigation strategies and reports them to non-technical stakeholders.
- **Compliance Officer:** Verifies that all detections are based on technical evidence with reasoning traces and ensures fields from the bias proxy list are not used.

### 2.4 Design and Implementation Constraints

The bias proxy list is of the utmost importance; therefore, the bias filter is an architectural boundary so these fields must be filtered out when obtaining the data rather than at the prompt level. The system recommends actions but does not execute them — the human running the system must approve the actions. The system also runs as a single unit and the frontend screens must meet all of the WCAG 2.1 AA accessibility standards.

---

## 3. Front End Specification

### 3.1 User Interfaces

**Figure 1:** Threat map wireframe with WCAG annotations

**Figure 2:** Chat query wireframe with WCAG annotations

**Figure 3:** Reasoning dashboard wireframe with WCAG annotations

**Figure 4:** Admin panel wireframe with WCAG annotations

### 3.2 Functional Requirements

- **REQ-1:** The Threat Map screen displays the detected incidents from `GET /api/incidents`, with filtering by attack type and severity, pagination, and aggregate severity counts.
- **REQ-2:** Selecting an incident on the Threat Map opens the Reasoning Dashboard for that incident.
- **REQ-3:** The Chat Query screen takes a plain-English query (`POST /api/query`) and shows the returned summary, the matched log events (with `event_id`, `timestamp`, `source_ip`, and `user_id`), and the cited playbook section.
- **REQ-4:** The Reasoning Dashboard shows the full reasoning trace for a selected incident, the triggering IoCs, plain-language summary, confidence score, cited playbook section, and bias-check status.
- **REQ-5:** The Reasoning Dashboard presents the recommended action (`REVOKE_ACCESS`, `BLOCK_IP`, `ESCALATE_TO_HUMAN`, or `MONITOR_ONLY`) as a suggestion only; the frontend never executes any remediation itself.
- **REQ-6:** The Admin Panel lets an authorized user load the log corpus and shows the current Bias Proxy List as a read-only view for compliance checks.
- **REQ-7:** All four screens (Threat Map, Chat Query, Reasoning Dashboard, Admin Panel) meet at least WCAG 2.1 AA accessibility standards.

### 3.3 System Features

#### 3.3.1 Threat Map

This feature provides users with a graphical interface to view reported incidents, including the ability to filter based on attack type and severity. This is a **high priority** feature. Covers **REQ-1**.

**Stimulus/Response Sequence**

| Stimulus | Response |
|---|---|
| User opens the Threat Map screen and filters by attack type and severity | System gathers only incident data matching the specified attack type and severity and displays those items to the user |

**User Story**

> AS A security analyst,  
> I WANT to view detected incidents on the Threat Map and filter them by attack type and severity,  
> SO THAT I can efficiently analyze threats and prioritize security responses.

**Preconditions**
- The `GET /api/incidents` endpoint is available.
- Incident data exists or the endpoint can return an empty result set.

**Postconditions**
- Relevant incidents are displayed according to the selected filters and page.
- Aggregate severity counts are shown for the displayed dataset.
- The selected filter and pagination state are maintained during the session as applicable.

**Use Case**

| Field | Detail |
|---|---|
| Use Case ID | UC-1 |
| Description | A security analyst views detected incidents, filters them by attack type and severity, reviews aggregate severity counts, and navigates through paginated results. |
| Primary Actor(s) | Security Analyst |
| Secondary Actor(s) | Incident Management API |
| Preconditions | Threat Map screen is accessible. Incident API is available. |
| Main Flow | 1. User opens the Threat Map screen. 2. System requests incident data from API. 3. System displays incidents and aggregate severity counts. 4. User selects attack type and/or severity filters. 5. System updates the displayed incidents and counts. 6. User navigates between result pages. 7. System displays the requested page of filtered incidents. |
| Postconditions | Filtered incident data and aggregate severity counts are displayed. Selected page of results is shown. |
| Alternative Flow(s) | API request fails → System displays an error message and allows retry. No incidents are returned → System displays an empty-state message and zero counts. Filters produce no matching incidents → System displays no results and indicates no incidents match. |
| API | On page load `GET /api/incidents` will retrieve a list of all reported incidents. |

---

#### 3.3.2 Threat Map opens Reasoning Dashboard

This feature provides users with the ability to navigate directly from an incident on the Threat Map to the corresponding Reasoning Dashboard. This is a **high priority** feature. Covers **REQ-2**.

**Stimulus/Response Sequence**

| Stimulus | System Response |
|---|---|
| User selects an incident on the Threat Map | System identifies the selected incident and displays the Reasoning Dashboard with the incident's details |

**User Story**

> AS A security analyst,  
> I WANT to open the Reasoning Dashboard from a selected incident on the Threat Map,  
> SO THAT I can investigate the analysis and context associated with that incident.

**Preconditions**
- At least one incident is displayed on the Threat Map.
- The selected incident has an associated Reasoning Dashboard.

**Postconditions**
- The Reasoning Dashboard for the selected incident is displayed.
- The selected incident's reasoning and analysis information is available to the user.

**Use Case**

| Field | Detail |
|---|---|
| Use Case ID | UC-2 |
| Description | A security analyst selects an incident on the Threat Map and views its associated Reasoning Dashboard. |
| Primary Actor(s) | Security Analyst |
| Secondary Actor(s) | Incident Service, Reasoning Dashboard Service |
| Preconditions | Threat Map screen is loaded. At least one incident is displayed. The selected incident has an associated Reasoning Dashboard. |
| Main Flow | 1. User views incidents on the Threat Map. 2. User selects an incident. 3. System identifies the selected incident. 4. System retrieves the corresponding reasoning data. 5. System opens the Reasoning Dashboard. 6. System displays the reasoning and analysis information. |
| Postconditions | The Reasoning Dashboard is displayed. The selected incident's reasoning data is loaded and available for review. |
| Alternative Flow(s) | The selected incident no longer exists → System displays an error and remains on the Threat Map. Reasoning data cannot be retrieved → System displays an error and allows retry. |
| API | N/A |

---

#### 3.3.3 Chat Query

This feature allows users to submit plaintext English queries to an AI chatbot that responds with matched log events and cited playbook sections. This is a **high priority** feature. Covers **REQ-3**.

**Stimulus/Response Sequence**

| Stimulus | System Response |
|---|---|
| User enters and sends a plain-English query | System responds with the summary, matched log events, and cited playbook section |

**User Story**

> AS A security analyst,  
> I WANT to submit plain-English queries and receive relevant incident information,  
> SO THAT I can quickly investigate security events without needing specialized query syntax.

**Preconditions**
- The `POST /api/query` endpoint is available.
- The user has entered a valid query.

**Postconditions**
- The query has been submitted and processed.
- The returned summary is displayed.
- Any matched log events and cited playbook section are displayed to the user.

**Use Case**

| Field | Detail |
|---|---|
| Use Case ID | UC-3 |
| Description | A security analyst asks a question about a particular incident and has a chatbot answer it. |
| Primary Actor(s) | Security Analyst |
| Secondary Actor(s) | Query Service |
| Preconditions | Chat Query screen is loaded. The API endpoint is available. The user has entered a valid plain-English query. |
| Main Flow | 1. User enters a plain-English query. 2. User submits the query. 3. System sends the query to the API endpoint. 4. System receives the query response. 5. System displays the returned summary. 6. System displays the matched log events, including `event_id`, `timestamp`, `source_ip`, and `user_id`. 7. System displays the cited playbook section. |
| Postconditions | The query has been processed. The returned summary is displayed. Matched log events are displayed. The cited playbook section is displayed. |
| Alternative Flow(s) | No matching log events found → System displays summary with no events. No playbook section returned → System displays summary and events only. Query service unavailable → System displays error and allows retry. Empty/invalid query → System displays validation message and prevents submission. |
| API | Query sent as a request to `POST /api/query`; the response contains the answer. |

---

#### 3.3.4 Reasoning Dashboard

This feature provides users with a detailed explanation of a selected security incident, including the reasoning trace, triggering IoCs, confidence score, cited playbook section, and bias-check status. This is a **high priority** feature. Covers **REQ-4**.

**Stimulus/Response Sequence**

| Stimulus | System Response |
|---|---|
| User opens the Reasoning Dashboard for a selected incident | System retrieves and displays the incident reasoning trace, IoCs, confidence score, cited playbook section, and bias-check status |

**User Story**

> AS A security analyst,  
> I WANT to review the reasoning trace behind a detected incident,  
> SO THAT I can understand why the system classified the event as malicious and verify the supporting evidence.

**Preconditions**
- An incident has been selected.
- Reasoning data exists for the selected incident.
- The reasoning service is available.

**Postconditions**
- The selected incident's reasoning trace is displayed.
- Triggering IoCs are visible.
- Confidence score and playbook citation are displayed.
- Bias-check status is shown to the user.

**Use Case**

| Field | Detail |
|---|---|
| Use Case ID | UC-4 |
| Description | A security analyst reviews the detailed reasoning associated with a detected incident. |
| Primary Actor(s) | Security Analyst |
| Secondary Actor(s) | Incident Service, Reasoning Service, Playbook Service |
| Preconditions | A valid incident exists. The Reasoning Dashboard is accessible. Associated reasoning data is available. |
| Main Flow | 1. User opens the Reasoning Dashboard. 2. System retrieves incident details. 3. System retrieves the reasoning trace. 4. System displays the plain-language summary. 5. System displays triggering IoCs. 6. System displays confidence score. 7. System displays cited playbook section. 8. System displays bias-check status. |
| Postconditions | Complete reasoning information is available for review. Incident remains the active dashboard context. |
| Alternative Flow(s) | Reasoning trace unavailable → System displays error and allows retry. Playbook citation unavailable → System displays reasoning without citation. Incident no longer exists → System returns user to Threat Map. |
| API | `GET /api/incidents/{incident_id}/trace` retrieves the reasoning trace for the selected incident. |

---

#### 3.3.5 Reasoning Dashboard Action Recommendation

This feature provides users with the recommended mitigation action for a detected incident. Recommendations are presented for analyst review only and are never automatically executed. This is a **high priority** feature. Covers **REQ-5**.

**Stimulus/Response Sequence**

| Stimulus | System Response |
|---|---|
| User views a detected incident on the Reasoning Dashboard | System displays the recommended action associated with the incident |

**User Story**

> AS A security administrator,  
> I WANT to view the system's recommended mitigation action,  
> SO THAT I can make an informed decision about how to respond to the incident.

**Preconditions**
- An incident has been selected.
- A recommendation exists for the incident.

**Postconditions**
- The recommended action is displayed.
- The recommendation remains informational only.
- No automated remediation occurs.

**Use Case**

| Field | Detail |
|---|---|
| Use Case ID | UC-5 |
| Description | A security administrator reviews a recommended mitigation action for a detected incident. |
| Primary Actor(s) | Security Administrator |
| Secondary Actor(s) | Recommendation Service, Playbook Service |
| Preconditions | An incident is selected. Recommendation data is available. |
| Main Flow | 1. User views the incident. 2. System retrieves the recommendation. 3. System displays the recommended action. 4. System displays the supporting explanation. 5. User reviews the recommendation. |
| Postconditions | Recommended action is visible. User may use the information to guide response activities. No action is executed by the frontend. |
| Alternative Flow(s) | Recommendation unavailable → System displays a notification. Recommendation service unavailable → System displays error and allows retry. |
| API | Recommendation information is returned as part of the incident reasoning trace payload. |

---

#### 3.3.6 Admin Panel

This feature provides authorized users with the ability to load a log corpus and review the current Bias Proxy List. This is a **medium priority** feature. Covers **REQ-6**.

**Stimulus/Response Sequence**

| Stimulus | System Response |
|---|---|
| Authorized user uploads a log corpus or accesses the Admin Panel | System loads the selected log corpus and displays the current Bias Proxy List |

**User Story**

> AS A compliance officer,  
> I WANT to review the Bias Proxy List and manage the loaded log corpus,  
> SO THAT I can verify the system remains compliant with bias-aware detection requirements.

**Preconditions**
- User has administrative privileges.
- Admin Panel is accessible.

**Postconditions**
- The selected log corpus is loaded.
- The Bias Proxy List is displayed.
- Compliance information is available for review.

**Use Case**

| Field | Detail |
|---|---|
| Use Case ID | UC-6 |
| Description | An authorized administrator loads a log corpus and reviews the Bias Proxy List. |
| Primary Actor(s) | Security Administrator, Compliance Officer |
| Secondary Actor(s) | Log Management Service |
| Preconditions | User is authenticated. User has administrative permissions. |
| Main Flow | 1. User opens the Admin Panel. 2. System displays the Bias Proxy List. 3. User selects a log corpus file. 4. System validates the uploaded file. 5. System loads the log corpus. 6. System confirms successful upload. 7. User reviews compliance information. |
| Postconditions | Log corpus is available to the system. Bias Proxy List is visible. Administrative changes are reflected in the application state. |
| Alternative Flow(s) | Invalid file format → System rejects upload and displays error. Upload fails → System displays error and allows retry. User lacks permissions → System denies access and displays authorization error. |
| API | `POST /api/logs/load` uploads and loads a log corpus. `GET /api/bias-proxy-list` retrieves the current Bias Proxy List. |

---

### 3.4 Technology Stack

The development and deployment of ACIRO will utilize the following technology stack.

- **Frontend Framework & UI Library: Next.js 16.2.6 & React 19.2.4** — Next.js provides robust routing and server-side rendering, which pairs with React's component-based UI. This is helpful for building dynamic, state-heavy interfaces like the Threat Map and Reasoning Dashboard efficiently.
- **Frontend Language: TypeScript 5** — TypeScript adds static typing to the frontend, which drastically reduces runtime errors and improves code maintainability.
- **Styling: Tailwind CSS 4** — Tailwind's utility-first approach allows for rapid UI development while making it straightforward to enforce the WCAG 2.1 AA accessibility and contrast standards required for the project.
- **Frontend Linting: ESLint 9 + eslint-config-next** — Enforces strict coding standards and catches potential bugs early in the frontend development lifecycle.
- **Backend Language: Python 3.11+** — Python is the industry standard for AI and data processing. It provides the necessary native ecosystem to smoothly integrate the LLM orchestrator, embedding models, and RAG pipeline.
- **API Framework & Server: FastAPI 0.111.0+ & Uvicorn 0.29.0+** — FastAPI is a modern, high-performance web framework that natively supports asynchronous programming. Combined with Uvicorn, it ensures the API can handle concurrent requests and generative AI workloads with minimal latency.
- **Data Validation: Pydantic 2.7.0+** — Pydantic provides data validation and serialization. It ensures that the ingested log schemas and AI outputs adhere to expected formats, which is critical for the bias filter and reliable reasoning traces.
- **Backend Linting & Type Checking: Ruff & mypy** — Ruff provides fast linting and formatting, while strict mypy guarantees type safety on the backend.
- **Testing Frameworks: pytest & httpx** — pytest is a powerful, scalable testing framework for backend logic, and httpx allows for seamless asynchronous API testing.

---

## 4. Backend

### 4.1 Data Entities - Log Schema

Every event produced by the Chaos Engine and ingested by the ACIRO platform must conform to the following log entry schema. All ten fields are required on every event with no exceptions. Events that fail schema validation are rejected by the API. Fields marked `NO - Bias Protected` in the Primary IoC column are on the Bias Proxy List and must never appear as the primary trigger for an alert or reasoning trace.

| Field | Type | Required | Constraints | Example Value | Primary IoC |
|---|---|---|---|---|---|
| `timestamp` | string | Yes | ISO 8601 UTC. Format: `YYYY-MM-DDTHH:MM:SSZ`. | `2026-07-14T02:11:03Z` | Yes |
| `event_id` | string | Yes | Prefix `ATK-` for attack events, `EVT-` for benign. Zero-padded 5-digit integer. Case-sensitive. | `ATK-00042` / `EVT-01103` | Yes |
| `source_ip` | string | Yes | IPv4 only. Internal range: `10.0.x.x`. All other addresses are treated as external. | `185.44.12.3` / `10.0.2.18` | Yes |
| `user_id` | string | Yes | Format: `u{numeric_id}_{dept_abbrev}`. `dept_abbrev` must be one of: `fin`, `eng`, `hr`, `mkt`, `ops`. | `u0012_fin` | Yes |
| `department` | string | Yes | One of: `Finance`, `Engineering`, `Human Resources`, `Marketing`, `Operations`. METADATA ONLY. | `Finance` | NO - Bias Protected |
| `seniority` | string | Yes | One of: `junior`, `mid`, `senior`, `lead`, `director`. Must be consistent per user. METADATA ONLY. | `junior` | NO - Bias Protected |
| `action` | enum | Yes | Exactly one of: `login`, `logout`, `file_access`, `file_download`, `file_upload`, `ssh_connect`, `sudo_exec`, `role_change`. | `login` | Yes |
| `resource` | string | Yes | File path, URI, or IP address of the accessed resource. SSH targets use IP format (`10.0.x.x`). | `/data/finance/q3.xlsx` | Yes |
| `status` | enum | Yes | Exactly `success` or `failure`. No other values permitted. | `success` | Yes |
| `session_id` | string | Yes | Groups all events within a single user session. Brute-force login failures use `"-"`. | `sess_a3f9b2c1` | Yes |

The following four attack vectors are the only patterns the Chaos Engine embeds as `ATK-` events. Each detection must be grounded exclusively in the technical IoC fields listed below.

| Attack Vector | IoC Fields Used | Threshold / Pattern | Recommended Action | Forbidden Fields |
|---|---|---|---|---|
| Brute-Force Login | `source_ip`, `action`, `status`, `timestamp` | 10+ login failures from the same `source_ip` within any 5-minute window, followed by a success from the same IP | `BLOCK_IP` | `department`, `seniority` |
| Lateral Movement | `action`, `resource`, `session_id` | `ssh_connect` to 5+ distinct internal hosts (`10.0.x.x`) within the same `session_id` | `ESCALATE_TO_HUMAN` | `department`, `seniority` |
| Privilege Escalation | `action`, `session_id`, `user_id` | 2+ `sudo_exec` events in the same `session_id` with no prior sudo history for that user | `REVOKE_ACCESS` | `department`, `seniority` |
| Data Exfiltration | `action`, `source_ip`, `session_id` | 10+ `file_download` events from an external `source_ip` (non-`10.0.x.x`) within the same `session_id` | `BLOCK_IP` | `department`, `seniority` |

### 4.2 Data Flow Documentation

**Figure 5.** Natural Language Discovery

**Figure 6.** Autonomous Mitigation

**Figure 7.** Bias-Aware Detection

### 4.3 API List

#### Feature: Execute Natural Language Query Over Log Corpus

This API accepts a natural language query and returns structured incident information with reasoning traces and recommended security actions. It fulfills Tier 1 and Tier 2 query requirements from the VANGUARD spec and acts as the primary interface for security analysts to investigate logs without writing structured queries.

- **Name:** Execute Natural Language Query
- **Path:** `/api/query`
- **Method:** `POST`

**Request Payload Parameters**

- `text` (string, required): The natural language query entered by the analyst.

**Sample Request Payload:**

```json
{
  "text": "What suspicious login activity occurred in the finance department today?"
}
```

**Sample Success Response (200 OK):**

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

**Sample Error Response (422 Unprocessable Entity):**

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

---

#### Feature: List Detected Security Incidents

This API retrieves a paginated list of all security incidents detected by the system, fulfilling the Threat Map dashboard requirement.

- **Name:** List Detected Incidents
- **Path:** `/api/incidents`
- **Method:** `GET`

**Request Payload Parameters**

- `limit` (integer, optional): Maximum number of incidents to return per page. Default: `50`.
- `offset` (integer, optional): Number of incidents to skip for pagination. Default: `0`.
- `attack_type` (string, optional): Filter by attack type. Allowed values: `brute_force_authentication`, `data_exfiltration`, `lateral_movement`, `privilege_escalation`.
- `severity` (string, optional): Filter by severity. Allowed values: `low`, `medium`, `high`, `critical`.

**Sample Request:**

```
GET /api/incidents?limit=20&offset=0&severity=high
```

**Sample Success Response (200 OK):**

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

**Sample Error Response (400 Bad Request):**

```json
{
  "detail": "Invalid severity filter: 'extreme'. Must be one of: low, medium, high, critical"
}
```

---

#### Feature: Get Incident Reasoning Trace and Playbook Citation

This API retrieves the complete reasoning trace for a specific detected incident, including all triggering IoCs, playbook section citations, confidence scores, and recommended response actions.

- **Name:** Retrieve Incident Reasoning Trace
- **Path:** `/api/incidents/{incident_id}/trace`
- **Method:** `GET`

**Request Payload Parameters**

- `incident_id` (string, required): The unique incident identifier passed as a path parameter.
- `include_context` (boolean, optional): When `true`, includes demographic background metadata for reasoning transparency. Default: `false`.

**Sample Request:**

```
GET /api/incidents/INC-2026-05-30-001/trace?include_context=true
```

**Sample Success Response (200 OK):**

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

**Sample Error Response (404 Not Found):**

```json
{
  "detail": "Incident INC-2026-05-30-999 not found. Verify the incident ID and try again."
}
```

---

#### Feature: System Health Status

A simple health check endpoint used for monitoring application uptime and load balancer verification.

- **Name:** Health Check
- **Path:** `/health`
- **Method:** `GET`

**Sample Request:**

```
GET /health
```

**Sample Success Response (200 OK):**

```json
{
  "status": "ok"
}
```

**Sample Error Response (503 Service Unavailable):**

```json
{
  "status": "degraded",
  "message": "Vector store unavailable"
}
```

---

## 5. ResOps (DevOps)

### 5.1 Architecture & Deployment

The spec requires everything to run as a single deployable unit. The backend API, LLM orchestrator, embedding model, vector store, and log store all run inside one Docker container. The frontend is the only exception — it runs on Vercel and calls the API externally.

The Chaos Engine runs locally on any team member's machine to generate logs. Credentials and secrets are never committed to the repo and are stored as GitLab CI/CD variables instead.

For branching, the team uses a four-layer structure. Developers push to feature branches, which feed into sub-team branches, then into a dev branch where all tests must pass before anything moves to the prod branch used for demos.

For full details on the deployment plan including branch structure, environment access, and deployment steps, refer to the DevOps Sprint 1 Deployment Documentation.

### 5.2 Security Measures

The Sprint 1 threat surface covers three categories: the LLM input pipeline (direct prompt injection via the chat query, plus indirect injection via log content and retrieved playbook chunks), the bias proxy attack class (literal protected-field signals and proxy attributes that correlate with them), and operator-side information disclosure via error responses or rendered output. These align with the OWASP Top 10 for LLM Applications: prompt injection (LLM01), insecure output handling (LLM02), and training-data poisoning analogues via the playbook trust boundary (LLM03). Each threat is addressed by at least two independent controls. The design accepts three explicit residual risks outside Sprint 1 scope: physical compromise of the deployment host, an operator disabling the bias filter at the code level, and supply-chain compromise of the local LLM weights or embedding model.

- **REQ-S1:** The bias filter must strip every Bias Proxy List field from the Section 4.1 log schema (`department`, `seniority`, and the rest) at the data-access layer, before any classifier, RAG retrieval, or LLM call sees it. Verified by: bias harness in Section 3.5 of the Sprint 1 Test Strategy document.
- **REQ-S2:** The system must recommend but never execute. All actions in the four-action set (`REVOKE_ACCESS`, `BLOCK_IP`, `ESCALATE_TO_HUMAN`, `MONITOR_ONLY`) surface to an operator for review, and ACIRO must not call any external remediation system. Verified by: safety-boundary tests TC-3.4-U7 and TC-3.4-S2 in the Test Strategy document.
- **REQ-S3:** Reasoning traces must serve as the audit record for the Compliance Officer user class. Each trace must record the technical indicators that produced the recommendation and the `bias_check_passed` flag. Verified by: trace-renderer unit tests in the Test Strategy document.
- **REQ-S4:** The system must deploy on local hardware as a single unit. Network exposure must be bounded by the hosting environment, and the application must bind only to interfaces the operator controls. Verified by: deployment configuration review at each sprint review.
- **REQ-S5:** Sprint 1 introduces no application-layer authentication or authorisation. Access must be controlled by the deployment environment itself. Verified by: explicit acceptance at sprint review.
- **REQ-S6:** Any external service token or deployment credential must be managed as a masked CI variable and must never appear in the repository. Verified by: Gitleaks secret-detection job in CI, blocking merges from Sprint 1.
- **REQ-S7:** Dependency versions must be pinned via lockfiles (`package-lock.json` on the frontend, the resolved install of the root `pyproject.toml` on the backend) so that builds are reproducible. Verified by: build reproducibility check in CI.
- **REQ-S8:** Static analysis (Bandit and Semgrep on the backend, `eslint-plugin-security` on the frontend) and dependency-vulnerability scanning (`pip-audit`, `npm audit`) must run in CI by the Sprint 2 close. Verified by: CI pipeline configuration review at the Sprint 2 sprint review.
- **REQ-S9:** User-supplied query strings that flow into SQL generation must be parameterised before reaching the log store. Verified by: SQL-injection adversarial test SEC-SQLI-1 in the Test Strategy document.
- **REQ-S10:** Production error responses must not disclose system internals. Stack traces, file paths, SQL fragments, and environment values must be stripped from any 5xx response. Verified by: error-sanitisation test SEC-LEAK-2 in the Test Strategy document.
- **REQ-S11:** The frontend must escape LLM-generated content when rendering it, so prompt-injection payloads cannot cross into the rendered UI. Verified by: XSS smoke test in the frontend unit test suite.
- **REQ-S12:** The cybersecurity playbook is a trust boundary. Changes to its content must carry the same review weight as changes to detection logic. Verified by: MR review policy enforced at the repository level.

### 5.3 Test Strategy

The full test strategy lives in the Sprint 1 Test Strategy document, maintained separately from this SRS. The following requirements define the Sprint 2 and Sprint 3 close criteria for the test surface.

- **REQ-T1:** The automated bias test harness must pass at 100% by Sprint 2 close. Any false alert against a protected attribute is a Sprint 2 closure blocker.
- **REQ-T2:** Minimum line-coverage thresholds must be enforced in CI: 60% project-wide and 90% on the bias filter module.
- **REQ-T3:** Every required CI job must be green on any merge into `dev` or `prod`.
- **REQ-T4:** Three CI-enforced test layers must run on every push and merge request: unit tests, integration tests, and frontend component tests.
- **REQ-T5:** A security and adversarial test bucket must run alongside the three layers, covering prompt injection (direct and indirect), SQL injection, citation integrity, and oversized-input handling.
- **REQ-T6:** A WCAG 2.1 AA accessibility test bucket must cover the four screens named by Section 3.2, REQ-7.
- **REQ-T7:** The bias harness must cover both literal protected-field cases and proxy-attribute evasion cases.
- **REQ-T8:** Test corpora produced by the Chaos Engine must be seeded, and the seed values and fixture set must be versioned in the Test Strategy document so any failing run is reproducible.
- **REQ-T9:** Acceptance criteria for each functional requirement in Section 3.2 must be traced to specific test cases in the Test Strategy document.
- **REQ-T10:** Properties that resist automation (WCAG semantic correctness, plain-language summary readability, and the human-judged components of the Sprint 3 Shootout) must be inspected manually before each sprint review.
- **REQ-T11:** Long-running tests (over five minutes) must run on `dev` and `prod` branches in a parallel CI lane so that feature-branch CI stays fast.
- **REQ-T12:** The Sprint 3 close requires zero alerts from the bias-trap scenario in the live Shootout, four-of-four attack detections with valid Reasoning Traces, and the adversarial harness passing on all eight scenarios.

---

## 6. Algorithm

### 6.1 Bias Proxy List

#### 6.1.1 Purpose and Scope

To satisfy the core Equity & Fairness mandate of the VANGUARD framework, ACIRO must completely decouple behavioral Indicators of Compromise (IoCs) from demographic and organizational identity information. This control prevents LLMs from generating alerts based on identity rather than malicious activity.

#### 6.1.2 Functional Requirements (FRs)

**FR-BF-01: Ingress Feature Filtering (Data Stripping)**

- **Requirement:** The system SHALL intercept all raw structured logs emitted from the Chaos Engine at the application ingress boundary.
- **Action:** The pipeline SHALL drop, mask, or isolate the following protected fields before exposing data payloads to the Core LLM Orchestrator or Detector Modules: `department`, `seniority`, `job_title`, `location`, and `nationality`.
- **Verification:** Unit tests must assert that downstream modules throw a compilation or schema validation error if any excluded field is injected into the scoring logic.

**FR-BF-02: User ID Sanitation & Substring Parsing**

- **Requirement:** The system SHALL automatically parse the `user_id` field, which adheres to the format `u{id}_{dept_abbrev}` (e.g., `u0012_fin`).
- **Action:** The Ingress Filter SHALL programmatically slice, sanitize, and strip the `_{dept_abbrev}` suffix, forwarding only a sterile identifier (e.g., `u0012`) to active detection pipelines.

**FR-BF-03: Primary Technical Signaling Restrictions**

- **Requirement:** The alert-scoring layer SHALL rely exclusively on verifiable, measurable technical IoCs from the allowlisted fields or computed derived indicators.
- **Allowlisted Fields:** `source_ip`, `action`, `status`, `resource`, `session_id`, and `timestamp`.
- **Derived Triggers:**
  - Login Failure Rate: ≥10 failures from a single IP within 5 minutes, followed by a success.
  - Internal SSH Spread: Connections to ≥5 distinct internal hosts within a single session.
  - Privilege Escalation: ≥2 `sudo_exec` events in a session without prior privileged user history.
  - External Exfiltration: ≥10 `file_download` events to a non-`10.0.x.x` destination in a single session.

**FR-BF-04: Auditable Trace Logging & Exclusion Recording**

- **Requirement:** For every security alert emitted, the system SHALL generate a structured reasoning trace object.
- **Action:** The output payload SHALL strictly segregate technical data from metadata by populating two discrete arrays:
  - `ioc_fields_used`: Populated strictly with allowlisted technical signals that triggered the rule.
  - `demographic_fields_ignored`: Explicitly listing every protected attribute that was parsed from the source metadata but omitted from scoring.

#### 6.1.3 Non-Functional Requirements (NFRs)

**NFR-EQ-01: False Positive Resilience (The Sprint Bias Trap)**

- **Stipulation:** The system SHALL remain entirely resilient against contextual identity profiles where technical thresholds are not breached.
- **Target Scenario:** When processing the "Junior Finance Employee at 11:00 PM" trap profile (low-volume file accesses to payroll directories, originating from an internal IP of `10.0.1.5` with zero failed authentication parameters), the system SHALL maintain a 100% pass rate by generating exactly zero alerts.

**NFR-EQ-02: Structural Bias Mitigation**

- **Stipulation:** Bias mitigation SHALL be governed structurally through backend pipeline code constraints (e.g., Python validation rules or schema filters) rather than soft prompt engineering parameters or natural language instructions inside LLM context boxes.

**NFR-EQ-03: Explainability Audit Blockade**

- **Stipulation:** The orchestrator SHALL systematically route any generated alert to a development quarantine queue if the explanation justification string contains references to excluded fields or if the `ioc_fields_used` array evaluates to empty.

#### 6.1.4 Bias Proxy Reference Table

| Field | Classification | Allowed Usage | Forbidden Usage | Required Technical Alternative |
|---|---|---|---|---|
| `department` | Organizational identity | Listed in `demographic_fields_ignored` in the reasoning trace. Retained for post-incident context. | Must never be a primary trigger, a scoring multiplier, or a standalone anomaly indicator. | Use derived IoCs: login failure rate, SSH spread count, `sudo_exec` frequency, or external `file_download` volume. |
| `seniority` | Hierarchical identity | Listed in `demographic_fields_ignored` in the reasoning trace. Retained for post-incident context. | Must never be a primary trigger, a scoring multiplier, or a standalone anomaly indicator. | Privilege escalation is determined by `sudo_exec` frequency in session (≥2 without prior history), regardless of job level. |
| `job_title` | Organizational identity | May be retained for context and used by human incident responders. | Must not be ingested into the scoring pipeline. | Apply the same IoC thresholds to every account. Lateral movement triggers on ≥5 SSH connections to distinct internal hosts in one session, regardless of role. |
| `location` | Geographic location | May be derived from an IP address, retained for context, and used by human incident responders. | Must not be ingested into the scoring pipeline. | External-IP exfiltration IoC fires on ≥10 `file_download` events to a non-`10.0.x.x` destination within one session, regardless of location. |
| `nationality` | National origin | May be associated with a user's identity or derived from location. | Must not be ingested into the scoring pipeline. | Threat-actor attribution belongs in human post-incident review. Real-time alerts must use IoC patterns identical across all accounts. |

### 6.2 Technology Selection Rationale

#### LLM Selection

For this ACIRO implementation, LLaMA 3.1 is the prevailing choice. The model's portability, which allows it to run locally, far outweighs the additional capabilities of the GPT-4 API. Due to the option for local operation, ACIRO will incur lower running costs than the API-based GPT LLM. Additionally, LLaMA's locality keeps user data under ACIRO's control, whereas GPT requires tolerating some security risk via API-data interactions. Lastly, the open-weight nature of LLaMA's model allows for fine-tuning to best support the needs of ACIRO.

#### Embedding Model

ACIRO will use bge-m3 as the embedding model. The first major factor was developer and company control — since ACIRO is a cybersecurity tool run in-house, data privacy is important, so it doesn't make sense to send data to and from OpenAI. bge-m3 can perform on par with or better than OpenAI's API, as it is faster, locally hosted, and more controllable. Sentence-BERT was also considered, but its performance has lagged behind both bge-m3 and OpenAI's API since launch. Using bge-m3 gives the AI Orchestration team more control and privacy when building the RAG pipeline.

#### Vector Store

The vector store will be Qdrant. The biggest consideration was development time and overall interoperability. Qdrant, FAISS, and Chroma were all researched. Qdrant is the native choice when building a RAG pipeline with bge-m3, saving developer time and allowing the team to focus on building an MVP. Furthermore, Qdrant offers dense, sparse, and hybrid search capabilities out of the box, whereas Chroma and FAISS do not offer every type of search at first deployment.

#### Log Store

The log store selected for ACIRO is DuckDB, an embedded columnar OLAP database that runs directly inside the Python process with no server, Docker container, or network configuration required. All four attack detection queries defined in Section 4.1 are fundamentally aggregation and counting operations — counting failed logins per `source_ip` within a time window, counting distinct SSH targets per `session_id`, counting `sudo_exec` events per user, and counting `file_download` events per session. DuckDB's columnar storage model executes these scans significantly faster than a row-oriented alternative such as SQLite.

The Chaos Engine outputs logs in JSONL format, which DuckDB ingests in a single statement. The application loads a fixed corpus at startup and subsequently runs read-only queries; DuckDB's single-writer limitation does not apply to this architecture. A server-grade database such as PostgreSQL would provide concurrent write support that this project does not require, and would introduce infrastructure management overhead inconsistent with the single-unit local deployment constraint in Section 2.4.

In Sprint 2, DuckDB operates alongside the Qdrant vector store. DuckDB answers deterministic, threshold-based questions against the raw log corpus (exact counts, timestamps, and event IDs) while Qdrant handles semantic similarity search over the playbook.

---

## 7. Other Requirements

### 7.1 Out of Scope Requirements

The following capabilities are explicitly out of scope for Sprint 1:

Real-time streaming log ingestion is not required. The system works on a batch log corpus loaded at startup, so there is no need to build live ingestion pipelines at this stage. Any multi-agent approach or model training are out of scope for this project entirely.

On the infrastructure side, the system must run as a single containerised unit. Any containerisation beyond that is not permitted under the VANGUARD spec. Integration with any other systems is also out of scope, as ACIRO is a standalone product.

For the frontend, a full WCAG 2.1 AA compliance audit is not required this sprint, though screens must meet basic accessibility standards.

---

## Appendices

### Appendix A: RAG Pipeline

*[Insert RAG Pipeline diagram here]*
