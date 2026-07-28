#!/usr/bin/env bash
#
# ACIRO Jetson bootstrap (run ONCE, with sudo, by the board owner)
# -----------------------------------------------------------------
# Purpose: create one unprivileged account that can manage ACIRO
# containers via Docker, and join the board to our project VPN so
# the VPS can reach it. After this script, the ACIRO team only needs
# docker commands — no sudo.
#
# Read it top to bottom before running. It is written to be idempotent:
# running it twice does no harm. Teardown: see jetson-teardown.sh.
#
# Usage (standalone — download just this script, it clones the repo):
#   curl -O <raw-url-to-this-script>
#   sudo ACIRO_PUBKEY="ssh-ed25519 AAAA...hari@uvic" \
#        REPO_URL="https://<token>@gitlab.csc.uvic.ca/courses/2026051/SENG499/cp3.git" \
#        HEADSCALE_URL="https://<your-headscale-host>" \
#        TS_AUTHKEY="<headscale-preauth-key>" \
#        bash jetson-bootstrap.sh
#
# Usage (from inside a clone):
#   sudo ACIRO_PUBKEY="ssh-ed25519 AAAA...hari@uvic" \
#        bash infra/jetson-bootstrap.sh
#
# REPO_URL, HEADSCALE_URL, and TS_AUTHKEY are optional.
# - Without REPO_URL the script copies from the local checkout.
# - Without HEADSCALE_URL/TS_AUTHKEY the VPN join is skipped.
#
set -euo pipefail

# ---- Configuration (override via environment) -----------------------
ACIRO_USER="${ACIRO_USER:-aciro}"        # dedicated account for the team
ACIRO_PUBKEY="${ACIRO_PUBKEY:-}"         # team SSH public key (REQUIRED)
HEADSCALE_URL="${HEADSCALE_URL:-}"       # our Headscale control server (optional)
TS_AUTHKEY="${TS_AUTHKEY:-}"             # single-use Headscale pre-auth key (optional)
REPO_URL="${REPO_URL:-}"                 # GitLab clone URL (optional if script is run from inside the repo)

# ---- Preconditions --------------------------------------------------
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: run this with sudo." >&2
  exit 1
fi
if [[ -z "${ACIRO_PUBKEY}" ]]; then
  echo "ERROR: set ACIRO_PUBKEY to the team's SSH public key." >&2
  echo 'Example: sudo ACIRO_PUBKEY="ssh-ed25519 AAAA... hari@uvic" bash '"$0" >&2
  exit 1
fi

# ---- Detect OS -------------------------------------------------------
UBU_VER="unknown"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  UBU_VER="${VERSION_ID:-unknown}"
fi
echo ">> Detected OS version: ${UBU_VER}"

echo ">> [1/8] Creating user '${ACIRO_USER}'"
if ! id "${ACIRO_USER}" &>/dev/null; then
  useradd --create-home --shell /bin/bash "${ACIRO_USER}"
else
  echo "   user already exists, skipping"
fi

echo ">> [2/8] Installing the team's SSH key (key-only login for this account)"
ACIRO_HOME="$(getent passwd "${ACIRO_USER}" | cut -d: -f6)"
install -d -m 700 -o "${ACIRO_USER}" -g "${ACIRO_USER}" "${ACIRO_HOME}/.ssh"
AUTH_KEYS="${ACIRO_HOME}/.ssh/authorized_keys"
touch "${AUTH_KEYS}"
grep -qF "${ACIRO_PUBKEY}" "${AUTH_KEYS}" || echo "${ACIRO_PUBKEY}" >> "${AUTH_KEYS}"
chown "${ACIRO_USER}:${ACIRO_USER}" "${AUTH_KEYS}"
chmod 600 "${AUTH_KEYS}"

echo ">> [3/8] Installing Docker and system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y \
  openssh-server git \
  curl ca-certificates gnupg

# Install Docker from the official repo (works on 20.04+)
if ! command -v docker &>/dev/null; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
    | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
  echo \
    "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
    https://download.docker.com/linux/ubuntu ${UBUNTU_CODENAME:-focal} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin
else
  echo "   Docker already installed, skipping"
fi

# Ensure Docker daemon is running
systemctl enable --now docker

echo ">> [4/8] Adding '${ACIRO_USER}' to the docker group"
# This lets the aciro user run docker commands without sudo.
if ! getent group docker &>/dev/null; then
  groupadd docker
fi
usermod -aG docker "${ACIRO_USER}"

echo ">> [5/8] GPU access for Docker containers (optional)"
# Only relevant if the board has the NVIDIA stack. If not, ACIRO still
# runs on CPU and this whole block is skipped.
if [[ -e /etc/nv_tegra_release ]] || command -v nvidia-smi &>/dev/null; then
  # On JetPack the container toolkit is usually preinstalled. Only add
  # NVIDIA's apt repo and install if nvidia-ctk is missing.
  if ! command -v nvidia-ctk &>/dev/null; then
    if [[ ! -f /etc/apt/sources.list.d/nvidia-container-toolkit.list ]]; then
      curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey \
        | gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
      curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
        | sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' \
        > /etc/apt/sources.list.d/nvidia-container-toolkit.list
      apt-get update -y
    fi
    apt-get install -y nvidia-container-toolkit \
      || echo "   WARN: toolkit install failed; ACIRO will run CPU-only"
  fi
  # Configure the Docker runtime to use nvidia-container-toolkit
  if command -v nvidia-ctk &>/dev/null; then
    nvidia-ctk runtime configure --runtime=docker
    systemctl restart docker
  fi
else
  echo "   No NVIDIA stack detected; skipping GPU setup (CPU-only is fine)"
fi

echo ">> [6/8] Joining the project VPN so the VPS can reach this board"
# Tailscale dials out to our Headscale control server. It uses NAT
# traversal, so no inbound ports are opened on the club's network.
if [[ -n "${HEADSCALE_URL}" && -n "${TS_AUTHKEY}" ]]; then
  if ! command -v tailscale &>/dev/null; then
    curl -fsSL https://tailscale.com/install.sh | sh
  fi
  tailscale up \
    --login-server "${HEADSCALE_URL}" \
    --authkey "${TS_AUTHKEY}" \
    --hostname "${TS_HOSTNAME:-aciro-server}" \
    --accept-routes \
    --force-reauth
  echo "   Joined. Tailnet IP:"
  tailscale ip -4 || true
else
  echo "   HEADSCALE_URL or TS_AUTHKEY not set; skipping VPN join."
  echo "   Run this later as root once you have a pre-auth key:"
  echo "     curl -fsSL https://tailscale.com/install.sh | sh"
  echo "     tailscale up --login-server <URL> --authkey <KEY> --hostname aciro-server"
fi

echo ">> [7/8] Building ACIRO container images"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ACIRO_PROJECT="${ACIRO_HOME}/aciro"

if [[ -n "${REPO_URL}" ]]; then
  echo "   Cloning from ${REPO_URL}..."
  git clone --depth 1 "${REPO_URL}" "${ACIRO_PROJECT}"
else
  PROJECT_DIR="$(dirname "${SCRIPT_DIR}")"
  echo "   Copying project from ${PROJECT_DIR}..."
  cp -r "${PROJECT_DIR}" "${ACIRO_PROJECT}"
fi
chown -R "${ACIRO_USER}:${ACIRO_USER}" "${ACIRO_PROJECT}"

# Build as the aciro user (docker group gives access to the daemon)
su - "${ACIRO_USER}" -c "
  cd ~/aciro && \
  docker build -t aciro-backend -f Containerfile . && \
  docker build -t aciro-frontend -f frontend/Containerfile frontend/
"

echo ">> [8/8] Installing systemd services (auto-start on boot)"
install -m 644 "${SCRIPT_DIR}/aciro-backend.service" /etc/systemd/system/
install -m 644 "${SCRIPT_DIR}/aciro-frontend.service" /etc/systemd/system/

systemctl daemon-reload
systemctl enable --now aciro-backend
systemctl enable --now aciro-frontend

echo ">> Done."
cat <<EOF

=====================================================================
ACIRO bootstrap complete.

The '${ACIRO_USER}' account:
  - is in the 'docker' group (can manage containers, no other sudo)
  - is reachable only with the team's SSH key

Services running:
  - aciro-backend  → http://localhost:8000  (FastAPI)
  - aciro-frontend → http://localhost:3000  (Next.js)

The team connects with:   ssh ${ACIRO_USER}@<tailnet-ip-or-host>

Check service status:
  systemctl status aciro-backend aciro-frontend
  curl http://<tailnet-ip>:8000/health

To confirm GPU access (optional):
  docker run --rm --gpus all nvidia/cuda:11.4.3-base-ubuntu20.04 nvidia-smi

To tear down: sudo bash infra/jetson-teardown.sh
=====================================================================
EOF
