#!/usr/bin/env bash
#
# ACIRO deploy — pull, rebuild, restart (docker compose edition)
# ──────────────────────────────────────────────────────────────
# Pulls the latest code from GitLab, rebuilds images via docker compose,
# and restarts all services. No sudo required.
#
# Run ON the server:
#   bash ~/aciro/infra/deploy.sh
#
# Run remotely:
#   ssh aciro@<server-ip> 'bash ~/aciro/infra/deploy.sh'
#
# With a GitLab token:
#   ssh aciro@<server-ip> 'GITLAB_TOKEN=<token> GITLAB_TOKEN_USER=<user> bash ~/aciro/infra/deploy.sh'
#
# Environment variables:
#   GITLAB_TOKEN          — PAT or deploy token value (optional)
#   GITLAB_TOKEN_USER     — HTTP Basic username for the token:
#                             PAT          -> your GitLab @username
#                             Deploy token -> the Username field in GitLab UI
#                                            (usually gitlab+deploy-token-NNNNNN)
#   DEPLOY_BRANCH         — branch to deploy (default: main)
#   ACIRO_DIR             — project directory on the server (default: ~/aciro)
#   FRONTEND_BACKEND_URL  — URL browsers use to reach the backend API, baked into
#                           the frontend JS bundle at build time.
#                           e.g. http://100.64.0.9:8000
#                           Without this the frontend defaults to http://localhost:8000.
#   ACIRO_LLM_ENDPOINT    — Ollama base URL visible from inside the backend container.
#                           Defaults to http://host.docker.internal:11434 (Ollama on
#                           the host). Set to empty string to disable the LLM and use
#                           the deterministic planner instead.
#   SKIP_PULL             — set to 1 to skip git pull (useful for local testing)

set -euo pipefail

DEPLOY_BRANCH="${DEPLOY_BRANCH:-main}"
ACIRO_DIR="${ACIRO_DIR:-${HOME}/aciro}"
GITLAB_TOKEN="${GITLAB_TOKEN:-}"
GITLAB_TOKEN_USER="${GITLAB_TOKEN_USER:-}"
FRONTEND_BACKEND_URL="${FRONTEND_BACKEND_URL:-}"
ACIRO_LLM_ENDPOINT="${ACIRO_LLM_ENDPOINT:-http://host.docker.internal:11434}"
SKIP_PULL="${SKIP_PULL:-0}"

HEALTH_URL="http://localhost:8000/health"
HEALTH_TIMEOUT=120

# ── Helpers ────────────────────────────────────────────────────────
info() { echo ">> $*"; }
warn() { echo "!! $*" >&2; }
fail() { echo "ERROR: $*" >&2; exit 1; }

check_prereqs() {
  command -v docker &>/dev/null || fail "docker not found"
  docker compose version &>/dev/null || fail "docker compose plugin not found (need Docker >= 20.10)"
  command -v git &>/dev/null || fail "git not found"
  [[ -d "${ACIRO_DIR}/.git" ]] || fail "${ACIRO_DIR} is not a git repo"
}

# ── Step 1: Pull ───────────────────────────────────────────────────
pull_latest() {
  if [[ "${SKIP_PULL}" == "1" ]]; then
    info "[1/4] Skipping pull (SKIP_PULL=1)"
    return 0
  fi

  info "[1/4] Pulling ${DEPLOY_BRANCH} in ${ACIRO_DIR}"
  cd "${ACIRO_DIR}"

  local fetch_url
  if [[ -n "${GITLAB_TOKEN}" ]]; then
    if [[ -z "${GITLAB_TOKEN_USER}" ]]; then
      if [[ "${GITLAB_TOKEN}" == glpat-* ]]; then
        fail "GITLAB_TOKEN looks like a PAT (glpat-...). Set GITLAB_TOKEN_USER to your GitLab @username."
      else
        GITLAB_TOKEN_USER="deploy-token"
      fi
    fi
    local current_url bare_url
    current_url="$(git remote get-url origin)"
    bare_url="$(printf '%s' "${current_url}" | sed -E 's|https://[^@]+@|https://|')"
    fetch_url="$(printf 'https://%s:%s@%s' \
      "${GITLAB_TOKEN_USER}" "${GITLAB_TOKEN}" \
      "$(printf '%s' "${bare_url}" | sed -E 's|https://||')")"
    info "   Using token auth (user=${GITLAB_TOKEN_USER})"
  else
    fetch_url="$(git remote get-url origin)"
  fi

  GIT_TERMINAL_PROMPT=0 \
    git -c credential.helper='' \
    fetch "${fetch_url}" "${DEPLOY_BRANCH}:refs/remotes/origin/${DEPLOY_BRANCH}"

  if git rev-parse --verify "${DEPLOY_BRANCH}" >/dev/null 2>&1; then
    git checkout "${DEPLOY_BRANCH}"
  else
    git checkout -b "${DEPLOY_BRANCH}" "origin/${DEPLOY_BRANCH}"
  fi

  git reset --hard "origin/${DEPLOY_BRANCH}"
  info "   Now at $(git log -1 --oneline)"
}

# ── Step 2: Build & restart ────────────────────────────────────────
compose_up() {
  info "[2/4] Building images and restarting services"
  cd "${ACIRO_DIR}"

  if [[ -z "${FRONTEND_BACKEND_URL}" ]]; then
    warn "FRONTEND_BACKEND_URL not set — frontend will default to http://localhost:8000"
    warn "Browsers on other machines won't reach the backend. Set FRONTEND_BACKEND_URL to fix this."
  fi

  # NEXT_PUBLIC_API_BASE_URL is read by docker-compose.yml as a build arg
  # for the frontend service. It must be a URL the *browser* can reach.
  NEXT_PUBLIC_API_BASE_URL="${FRONTEND_BACKEND_URL:-http://localhost:8000}" \
  ACIRO_LLM_ENDPOINT="${ACIRO_LLM_ENDPOINT}" \
    docker compose up --build --detach --remove-orphans
}

# ── Step 3: Verify ─────────────────────────────────────────────────
verify_health() {
  info "[3/4] Waiting for backend health check"

  local elapsed=0
  while (( elapsed < HEALTH_TIMEOUT )); do
    local body
    body="$(curl -sf "${HEALTH_URL}" 2>/dev/null)" && {
      info "   Backend healthy (${body})"
      break
    }
    sleep 5
    elapsed=$(( elapsed + 5 ))
  done

  if (( elapsed >= HEALTH_TIMEOUT )); then
    warn "Backend did not become healthy within ${HEALTH_TIMEOUT}s"
    warn "Check logs: docker compose -f ${ACIRO_DIR}/docker-compose.yml logs backend"
    return 1
  fi

  if curl -sf "http://localhost:3000" >/dev/null 2>&1; then
    info "   Frontend healthy"
  else
    warn "Frontend not responding on :3000 — check: docker compose logs frontend"
  fi
}

# ── Step 4: Cleanup ────────────────────────────────────────────────
cleanup() {
  info "[4/4] Pruning unused images"
  docker image prune -f >/dev/null 2>&1 || true
}

# ── Main ───────────────────────────────────────────────────────────
main() {
  info "ACIRO deploy — $(date -Iseconds)"
  check_prereqs
  pull_latest
  compose_up
  verify_health
  cleanup
  info "Deploy complete."
}

main "$@"
