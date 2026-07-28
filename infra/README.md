# infra/

Owned by **DevOps & Red Team**. This folder holds deployment configs, infrastructure scripts, and the Sprint 3 adversarial test harness.

This README is the single document for the Sprint 1 DevOps deliverables:

- [Component Deployment Map](#component-deployment-map)
- [Frontend Deployment](#frontend-deployment)
- [Backend Deployment](#backend-deployment)
- [CI/CD Pipeline overview](#cicd-pipeline)
- [Environment Access Control](#environment-access-control) (deferred — see note)

Split this into separate files once it grows past ~400 lines.

---

## Component Deployment Map

| Component | Source path | dev environment | prod environment |
|---|---|---|---|
| Next.js frontend | `frontend/` | local `npm run dev` only (no auto-deploy yet) | TBD — needs Node host (CSC VM, same as backend) |
| FastAPI backend | `backend/api/` | local `uvicorn` only | TBD — SSH deploy to CSC VM (placeholder in `.gitlab-ci.yml`) |
| Chaos Engine (sim) | `backend/chaos_engine/` | runs inside backend process | runs inside backend process |
| Log store | `backend/log_store/` | embedded with backend; vector store TBD | embedded with backend; vector store TBD |
| Orchestrator (AI) | `backend/orchestrator/` | embedded with backend; LLM endpoint TBD | embedded with backend; LLM endpoint TBD |

**Open infrastructure decisions** (DevOps & Red Team Sprint 1 → Sprint 2):
1. Request CSC course VM via the CSC ticket system. Capture hostname, SSH user, SSH key.
2. Choose vector store for `log_store/` — Chroma (embedded), Qdrant (separate service), or pgvector (Postgres add-on).
3. Choose LLM endpoint for `orchestrator/` — OpenAI API, local Ollama, or UVic-hosted inference. Affects egress + cost model.

---

## Frontend Deployment

### Local dev
```bash
cd frontend
npm install
npm run dev   # http://localhost:3000
```

### dev environment
No auto-deploy in the initial CI. Reason: Lucas's scaffold uses Next.js App Router with a dynamic route (`/reasoning/[id]`) and doesn't define `generateStaticParams`, so static export to GitLab Pages would fail. The frontend needs a Node host.

### prod environment
Same target as the backend (CSC VM). Two options once the VM exists:
1. Run `npm run build && npm start` inside a Node process on the VM (simplest).
2. Build static-export-friendly pages and serve via the same backend (more complex; requires refactoring dynamic routes).

The Frontend & Security UX team picks the model in Sprint 2.

---

## Backend Deployment

### Local dev
```bash
# from repo root
python -m venv .venv
.\.venv\Scripts\Activate.ps1   # PowerShell
# or: source .venv/bin/activate  (macOS/Linux)
pip install -e ".[dev]"
uvicorn backend.api.main:app --reload   # http://localhost:8000
# Swagger UI: http://localhost:8000/docs
```

### dev environment
No auto-deploy yet — pipeline only verifies `pytest` passes.

### prod environment
Triggered manually from the `deploy-prod` job in `.gitlab-ci.yml`. Currently a placeholder echo. Once the CSC VM is provisioned:

1. Add masked CI variables in Settings → CI/CD → Variables:
   - `CSC_VM_HOST` (e.g. `cp3-prod.csc.uvic.ca`)
   - `CSC_VM_USER` (the deploy account)
   - `CSC_VM_SSH_KEY` (file-type variable, private key, masked)
2. Replace the placeholder script in `.gitlab-ci.yml > deploy-prod` with:
   ```yaml
   script:
     - apk add --no-cache openssh-client rsync
     - mkdir -p ~/.ssh && chmod 700 ~/.ssh
     - cp "$CSC_VM_SSH_KEY" ~/.ssh/id_ed25519 && chmod 600 ~/.ssh/id_ed25519
     - ssh-keyscan -H "$CSC_VM_HOST" >> ~/.ssh/known_hosts
     - rsync -az --delete backend/ "$CSC_VM_USER@$CSC_VM_HOST:/opt/aciro/backend/"
     - ssh "$CSC_VM_USER@$CSC_VM_HOST" "cd /opt/aciro && ./restart.sh"
   ```
3. The VM needs a systemd unit (or supervisor / pm2 equivalent) that runs `uvicorn backend.api.main:app --host 0.0.0.0 --port 8000` and a Caddy/nginx reverse proxy. Capture that systemd unit in `infra/aciro.service` once written.

---

## CI/CD Pipeline

Definition: [`.gitlab-ci.yml`](../.gitlab-ci.yml) at the repo root.

| Stage | Job | Branches | Notes |
|---|---|---|---|
| `check` | `backend-lint` | all | Ruff + strict mypy; non-blocking while existing warnings are resolved |
| `check` | `openapi-lint` | all | Redocly validation of the OpenAPI contract |
| `check` | `frontend` | all | `npm ci`, lint, and production build |
| `check` | `frontend-test` | all | Vitest unit and component suite |
| `check` | `frontend-e2e` | all | Playwright functional + WCAG suite; currently non-blocking |
| `test` | `sprint-1-tests` | all | Full backend suite with coverage |
| `test` | `bias-test-harness` | all | Sprint 2 §2.3 baseline cases; minimum 10 |
| `test` | `final-bias-audit` | all | Sprint 3 §3.3 complete harness; minimum 10 |
| `test` | `adversarial-test-cases` | all | Sprint 3 §3.3 adversarial cases; minimum 3 |
| `deploy` | `deploy-prod` | `prod` only | Manual placeholder; needs every blocking test and contract job |

Behaviour matrix:

| Branch | Check + test jobs | `deploy-prod` |
|---|---|---|
| `team/*` | ✅ | — |
| `dev` | ✅ | — |
| `prod` | ✅ | ✅ manual button |

Deliberately deferred (add when needed):
- Make `backend-lint` blocking after existing Ruff and mypy warnings are resolved
- `rules:changes:` per-folder filtering (only needed once pipelines start being slow)
- Pages auto-deploy on dev (needs static export, see Frontend Deployment)

---

## Environment Access Control

**Deferred** — there's nothing real to control yet. Once any of these land, add a section here:

- CSC VM is provisioned → document who has SSH access, who can rotate the deploy key.
- A real `deploy-prod` script exists → document who holds GitLab Maintainer on the project (only they can click the manual button on a protected branch — but no branch protection currently).
- Secrets are stored in GitLab CI Variables → document scoping (per environment `dev` / `production`).
- A staging/dev environment exists separate from prod → document deploy promotion flow.

Currently: no branch protection, anyone with project access can push, anyone with project access can click the manual prod deploy button (once the placeholder is replaced).

---

## Sprint 3 — Adversarial Test Harness

The automated adversarial cases live in
`backend/tests/unit/orchestrator/test_bias_adversarial.py` and run independently
in the `adversarial-test-cases` CI job.
They cover obfuscated demographic references, counterfactual parity,
threshold-boundary behavior, and payload-shaped analyst queries.
