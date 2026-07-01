# Project VANGUARD / ACIRO — CP3

SENG499 Engineering Design Project, Summer 2026. Autonomous Cybersecurity Incident Response Orchestrator: a web-based security analyst assistant that ingests structured log events, detects attack patterns using an AI orchestrator, retrieves mitigations via RAG, and surfaces reasoning transparently. See the project specification for the full scope.

## Repo layout

| Path | Owner team | Stack |
|---|---|---|
| [frontend/](frontend/) | Frontend & Security UX | Next.js 16 (App Router), TypeScript, Tailwind |
| [backend/api/](backend/api/) | Cross-team (API contract is a Sprint 2 deliverable) | FastAPI |
| [backend/orchestrator/](backend/orchestrator/) | AI Orchestration | Python — orchestrator agent, RAG, bias filter, reasoning traces |
| [backend/chaos_engine/](backend/chaos_engine/) | Data & Simulation | Python — Chaos Engine v1 → v2 |
| [backend/log_store/](backend/log_store/) | Data & Simulation | Python — log schema, vector store ingestion |
| [infra/](infra/) | DevOps & Red Team | Deployment map, deploy steps, CI/CD pipeline overview |
| [docs/](docs/) | All teams | Research notes per sprint per team |
| [.gitlab-ci.yml](.gitlab-ci.yml) | DevOps & Red Team | Pipeline definition |

Anyone can MR into any folder. The Rotation Map PDF is the canonical source for current sub-team membership and will change each sprint per the rotation policy (spec §2.2).

## Branches

`dev` is the default. No branch protection — this is a convention, not enforced.

```
team/<your-team>  →  dev  →  prod  (manual deploy)
```

| Branch | Purpose |
|---|---|
| `dev` | Integration. MR your team branch here. |
| `prod` | Release. MR from `dev` only. `deploy-prod` job is a manual button in GitLab. |
| `team/frontend-security-ux` | Frontend & Security UX work |
| `team/devops-red-team` | DevOps & Red Team work |
| `team/ai-orchestration` | AI Orchestration work |
| `team/data-simulation` | Data & Simulation work |

Typical workflow:
1. `git switch team/<your-team>`
2. Cut a feature branch off your team branch.
3. MR feature → team branch when ready.
4. MR team branch → `dev` for integration.
5. MR `dev` → `prod` for a release; click the manual deploy button.

## Local dev

### Backend (FastAPI)

```powershell
# PowerShell, from repo root
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
uvicorn backend.api.main:app --reload
```

```bash
# macOS / Linux, from repo root
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn backend.api.main:app --reload
```

- API at <http://localhost:8000>
- Auto-generated Swagger UI at <http://localhost:8000/docs>
- Health check: `GET /health`
- Tests: `pytest backend/tests/`

### Frontend (Next.js)

```bash
cd frontend
npm install
npm run dev
```

- App at <http://localhost:3000>
- Lint: `npm run lint`
- Build: `npm run build`

## CI/CD

Defined in [.gitlab-ci.yml](.gitlab-ci.yml). Two stages, three jobs:

| Job | Runs on | What it does |
|---|---|---|
| `backend` | every push + MR | `pytest backend/tests/` |
| `frontend` | every push + MR | `npm ci && npm run lint && npm run build` |
| `deploy-prod` | `prod` only | Manual button; placeholder for SSH deploy to CSC VM (see [infra/README.md](infra/README.md)) |

Currently deferred: ruff/mypy, path-based job filters, caching, frontend auto-deploy on `dev`. See [infra/README.md](infra/README.md#cicd-pipeline) for the rationale and what triggers each addition.

## Research notes (per Harrison)

Drop your team's sprint notes here:

```
docs/sprint-1/<your-team-slug>/research-notes/<your-note>.md
```

Team slugs: `frontend-security-ux`, `devops-red-team`, `ai-orchestration`, `data-simulation`. Notes don't have to be formal — they're for the team and for whoever picks up the area next sprint.

If your team's folder doesn't exist by end of day, ping DevOps & Red Team and note the delay on your GitLab work item.

## Sprint 1 deliverables (spec §5)

| Deliverable | Owner | Where |
|---|---|---|
| Initial Org Chart + Rotation Map | All sub-teams | [/docs/sprint-1/InitialOrgChart.pdf](/docs/sprint-1/InitialOrgChart.pdf) + [/docs/sprint-1/ThreeSprintRotationPlan.pdf](/docs/sprint-1/ThreeSprintRotationPlan.pdf)|
| SRS Documentation | All sub-teams | [/docs/sprint-1/SENG499_ACIRO_SRS.pdf.pdf](/docs/sprint-1/SENG499_ACIRO_SRS.pdf.pdf) |
| Test Strategy Document | All sub-teams | [/docs/sprint-1/ACIRO_Test_Strategy_v2.md.pdf](/docs/sprint-1/ACIRO_Test_Strategy_v2.md.pdf) |
| Chaos Engine v1 | Data & Simulation | [/backend/chaos_engine/](/backend/chaos_engine/) |
| Figma Wireframes | Frontend & Security UX | [Figma Wireframes](https://www.figma.com/design/S2nRnSXrqevMbFdbKYielW/ACIRO?node-id=0-1&p=f&t=YCuLZ4LvWljDeN2a-0) (sign in to Figma to view all) |
| Architecture Diagram | AI Orchestration | [/docs/sprint-1/ai-orchestration/Architecture_Diagram.pdf](/docs/sprint-1/ai-orchestration/Architecture_Diagram.pdf) |
| Bias Proxy List | AI Orchestration | [/docs/sprint-1/ai-orchestration/bias_proxy_list.md](/docs/sprint-1/ai-orchestration/bias_proxy_list.md) |
| CI/CD pipeline + deployment docs | DevOps & Red Team | [.gitlab-ci.yml](.gitlab-ci.yml) + [infra/README.md](infra/README.md) |
