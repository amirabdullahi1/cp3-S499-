#!/usr/bin/env bash
#
# ACIRO deploy — pull, rebuild, restart
# ──────────────────────────────────────
# Pulls the latest code from GitLab, rebuilds Docker images, and lets
# systemd restart the containers with the new images. No sudo required —
# the aciro user only needs Docker group membership.
#
# Run ON the Jetson:
#   bash ~/aciro/infra/deploy.sh
#
# Run remotely (from your machine or CI):
#   ssh aciro@<jetson-ip> 'bash ~/aciro/infra/deploy.sh'
#
# With a GitLab token:
#   ssh aciro@<jetson-ip> 'GITLAB_TOKEN=<token> GITLAB_TOKEN_USER=<user> bash ~/aciro/infra/deploy.sh'
#
# Environment variables:
#   GITLAB_TOKEN      — PAT or deploy token value (optional; updates git remote)
#   GITLAB_TOKEN_USER — HTTP Basic username for the token:
#                         PAT         -> your GitLab @username
#                         Deploy token -> the Username field in GitLab UI
#                                        (NOT the Name; usually gitlab+deploy-token-NNNNNN)
#   DEPLOY_BRANCH     — branch to deploy (default: main)
#   ACIRO_DIR         — project directory on the Jetson (default: ~/aciro)
#   SKIP_BACKEND          — set to 1 to skip backend image rebuild
#   SKIP_FRONTEND         — set to 1 to skip frontend image rebuild
#   FRONTEND_BACKEND_URL  — URL browsers use to reach the backend API, baked into
#                           the frontend JS bundle at build time (e.g. http://100.x.x.x:8000).
#                           Without this the frontend defaults to localhost:8000 and
#                           browsers outside the Jetson won't reach the backend.
#
set -euo pipefail

DEPLOY_BRANCH="${DEPLOY_BRANCH:-main}"
ACIRO_DIR="${ACIRO_DIR:-${HOME}/aciro}"
GITLAB_TOKEN="${GITLAB_TOKEN:-}"
GITLAB_TOKEN_USER="${GITLAB_TOKEN_USER:-}"
SKIP_BACKEND="${SKIP_BACKEND:-0}"
SKIP_FRONTEND="${SKIP_FRONTEND:-0}"
FRONTEND_BACKEND_URL="${FRONTEND_BACKEND_URL:-}"

BACKEND_IMAGE="aciro-backend"
FRONTEND_IMAGE="aciro-frontend"
BACKEND_CONTAINER="aciro-backend"
FRONTEND_CONTAINER="aciro-frontend"
HEALTH_URL="http://localhost:8000/health"
HEALTH_TIMEOUT=60

# ── Helpers ────────────────────────────────────────────────────────
info() { echo ">> $*"; }
warn() { echo "!! $*" >&2; }
fail() { echo "ERROR: $*" >&2; exit 1; }

check_prereqs() {
  command -v docker &>/dev/null || fail "docker not found"
  command -v git    &>/dev/null || fail "git not found"
  [[ -d "${ACIRO_DIR}/.git" ]]  || fail "${ACIRO_DIR} is not a git repo"
}

# ── Step 1: Pull ───────────────────────────────────────────────────
pull_latest() {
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

  # -c credential.helper='' disables any credential store on the Jetson
  # that might intercept and override the URL credentials.
  # GIT_TERMINAL_PROMPT=0 fails fast instead of hanging for input.
  GIT_TERMINAL_PROMPT=0 \
    git -c credential.helper='' \
    fetch "${fetch_url}" "${DEPLOY_BRANCH}:refs/remotes/origin/${DEPLOY_BRANCH}"

  # The repo may have been cloned with --depth 1 on a different branch,
  # so the local branch might not exist yet. Create it if needed.
  if git rev-parse --verify "${DEPLOY_BRANCH}" >/dev/null 2>&1; then
    git checkout "${DEPLOY_BRANCH}"
  else
    git checkout -b "${DEPLOY_BRANCH}" "origin/${DEPLOY_BRANCH}"
  fi

  git reset --hard "origin/${DEPLOY_BRANCH}"
  info "   Now at $(git log -1 --oneline)"
}

# ── Step 2: Rebuild ────────────────────────────────────────────────
rebuild_images() {
  info "[2/4] Rebuilding Docker images"
  cd "${ACIRO_DIR}"

  if [[ "${SKIP_BACKEND}" != "1" ]]; then
    info "   Building ${BACKEND_IMAGE}..."
    docker build -t "${BACKEND_IMAGE}" -f Containerfile . \
      || fail "Backend image build failed"
  else
    info "   Skipping backend (SKIP_BACKEND=1)"
  fi

  if [[ "${SKIP_FRONTEND}" != "1" ]]; then
    info "   Building ${FRONTEND_IMAGE}..."
    if [[ -z "${FRONTEND_BACKEND_URL}" ]]; then
      warn "FRONTEND_BACKEND_URL not set — frontend will default to http://localhost:8000 (browsers won't reach the backend)"
    fi
    docker build \
      --build-arg NEXT_PUBLIC_API_BASE_URL="${FRONTEND_BACKEND_URL:-http://localhost:8000}" \
      -t "${FRONTEND_IMAGE}" -f frontend/Containerfile frontend/ \
      || fail "Frontend image build failed"
  else
    info "   Skipping frontend (SKIP_FRONTEND=1)"
  fi
}

# ── Step 3: Restart ────────────────────────────────────────────────
restart_containers() {
  info "[3/4] Restarting containers"

  # Images are now rebuilt under the same tags. Stop the running containers —
  # systemd (Restart=always, RestartSec=5) will restart them automatically,
  # running ExecStartPre (rm old container) then ExecStart (docker run),
  # which picks up the new images since Docker resolves tags at runtime.
  local containers=()
  [[ "${SKIP_BACKEND}"  != "1" ]] && containers+=("${BACKEND_CONTAINER}")
  [[ "${SKIP_FRONTEND}" != "1" ]] && containers+=("${FRONTEND_CONTAINER}")

  for ctr in "${containers[@]}"; do
    info "   Stopping and removing ${ctr} so systemd recreates from new image..."
    docker stop "${ctr}" >/dev/null 2>&1 || true
    docker rm -f "${ctr}" >/dev/null 2>&1 || true
  done

  info "   Waiting for systemd to restart containers (~10s)..."
  sleep 10
}

# ── Step 4: Verify ─────────────────────────────────────────────────
verify_health() {
  info "[4/4] Health check"

  if [[ "${SKIP_BACKEND}" == "1" ]]; then
    info "   Backend skipped, nothing to health-check"
    return 0
  fi

  local elapsed=0
  while (( elapsed < HEALTH_TIMEOUT )); do
    local body
    body="$(curl -sf "${HEALTH_URL}" 2>/dev/null)" && {
      info "   Backend healthy (${body})"
      break
    }
    sleep 3
    elapsed=$((elapsed + 3))
  done

  if (( elapsed >= HEALTH_TIMEOUT )); then
    warn "Backend did not become healthy within ${HEALTH_TIMEOUT}s"
    warn "Check logs: docker logs ${BACKEND_CONTAINER}"
    return 1
  fi

  if [[ "${SKIP_FRONTEND}" != "1" ]]; then
    if curl -sf "http://localhost:3000" >/dev/null 2>&1; then
      info "   Frontend healthy"
    else
      warn "Frontend not responding on :3000 — check: docker logs ${FRONTEND_CONTAINER}"
    fi
  fi
}

# ── Cleanup ────────────────────────────────────────────────────────
cleanup() {
  local dangling
  dangling="$(docker images -qf dangling=true 2>/dev/null)"
  if [[ -n "${dangling}" ]]; then
    info "   Pruning dangling images..."
    docker image prune -f >/dev/null 2>&1 || true
  fi
}

# ── Main ───────────────────────────────────────────────────────────
main() {
  info "ACIRO deploy — $(date -Iseconds)"
  check_prereqs
  pull_latest
  rebuild_images
  restart_containers
  verify_health
  cleanup
  info "Deploy complete."
}

main "$@"
