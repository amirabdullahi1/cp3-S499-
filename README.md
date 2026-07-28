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

## Run with Docker Compose

The whole stack — frontend, backend (with its embedded DuckDB log store), and
Qdrant — in one command from the repo root:

```bash
docker compose up --build
```

- Frontend at <http://localhost:3000>, API at <http://localhost:8000> (Swagger
  at `/docs`), Qdrant at <http://localhost:6333> (dashboard at `/dashboard`).
- DuckDB is embedded in the backend process (no server, no separate container);
  the log corpus is re-seeded deterministically on every backend startup.
- The backend image is built with the `rag,embeddings` extras and pointed at
  Qdrant via `QDRANT_URL`. `ACIRO_FAST_EMBED=1` is the default so the first
  embedding call downloads the small MiniLM model (~80 MB) instead of bge-m3.
- Deploying on another machine? The browser needs to reach the API, so rebuild
  with `NEXT_PUBLIC_API_BASE_URL=http://<host-ip>:8000 docker compose up --build`.

## Local dev

Run the backend and frontend in two terminals. The frontend calls the backend at
`http://localhost:8000` by default, so start the backend first. The AI
orchestrator is **deterministic by default** and needs no LLM, so the whole app
works end to end with just these two steps; Ollama is an optional add-on (below).

### Backend (FastAPI)

```powershell
# PowerShell, from repo root
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
uvicorn backend.api.main:app --reload --reload-dir backend
```

```bash
# macOS / Linux, from repo root
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn backend.api.main:app --reload --reload-dir backend
```

- API at <http://localhost:8000>
- Auto-generated Swagger UI at <http://localhost:8000/docs>
- Health check: `GET /health`
- Tests: `pytest backend/tests/`
- `--reload-dir backend` keeps `--reload` from watching `frontend/node_modules`
  (which otherwise restarts the server on every `npm` file write). Drop
  `--reload` entirely if you prefer.
- First boot builds the DuckDB log store from the committed chaos-engine corpus
  (~2000 events); you should see `Successfully initialized log store`.

### Frontend (Next.js)

```bash
cd frontend
npm install
npm run dev
```

- App at <http://localhost:3000>
- Lint: `npm run lint`
- Build: `npm run build`
- Backend URL is read from `NEXT_PUBLIC_API_BASE_URL` (default
  `http://localhost:8000`); see [frontend/.env.example](frontend/.env.example).
  If the frontend runs on a port other than 3000 (e.g. 3000 is taken), start the
  backend with `CORS_ORIGINS=http://localhost:3001` so the browser preflight is
  allowed.

### AI orchestrator / LLM (optional, Ollama)

The chat query layer (`POST /api/query`) runs a tool-using agent. With no LLM
configured it uses a deterministic planner (correct, fully offline, what CI
runs). To have **Ollama + LLaMA 3.1** write the answers instead, per the SRS
stack:

```bash
# 1. Install Ollama (starts a service on :11434) and pull the model, once
curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.1

# 2. Point the backend at it (survives --reload)
ACIRO_LLM_ENDPOINT=http://localhost:11434 uvicorn backend.api.main:app --reload --reload-dir backend
```

- Alternatively set the endpoint at runtime in the **Admin** panel (System
  Config, LLM endpoint), no restart needed. Note that value is in-memory and
  resets on a full restart, so the env var is the durable option.
- Override the model with `ACIRO_OLLAMA_MODEL` (default `llama3.1`).
- If Ollama is unreachable, the agent silently falls back to the deterministic
  path, so `/api/query` never errors.
- Env vars are documented in [backend/.env.example](backend/.env.example); the
  agent design is in
  [backend/orchestrator/agent/README.md](backend/orchestrator/agent/README.md).

## CI/CD

Defined in [.gitlab-ci.yml](.gitlab-ci.yml). The pipeline has separate gates for
the general application checks and each SRS bias suite:

| Job | Runs on | What it does |
|---|---|---|
| `backend-lint` | every push + MR | Ruff and strict mypy checks (currently non-blocking) |
| `sprint-1-tests` | every push + MR | Full backend suite and the 60% coverage floor required by the Sprint 1 test plan |
| `bias-test-harness` | every push + MR | Sprint 2 §2.3 baseline bias harness, with at least 10 selected cases required |
| `final-bias-audit` | every push + MR | Sprint 3 §3.3 complete expanded bias harness, with at least 10 selected cases required |
| `adversarial-test-cases` | every push + MR | Sprint 3 §3.3 adversarial-only cases, with at least 3 selected cases required |
| `openapi-lint` | every push + MR | Redocly validation of the OpenAPI contract |
| `frontend` | every push + MR | `npm ci && npm run lint && npm run build` |
| `frontend-test` | every push + MR | Vitest unit and component tests |
| `frontend-e2e` | every push + MR | Playwright functional and WCAG tests (currently non-blocking) |
| `deploy-prod` | `prod` only | Manual button; placeholder for SSH deploy to CSC VM (see [infra/README.md](infra/README.md)) |

See [infra/README.md](infra/README.md#cicd-pipeline) for job details and deferred
pipeline work.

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
