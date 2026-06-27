#!/usr/bin/env bash
#
# ACIRO Jetson bootstrap (run ONCE, with sudo, by the board owner)
# -----------------------------------------------------------------
# Purpose: create one unprivileged account that runs the ACIRO container
# with rootless Podman, and join the board to our project VPN so the VPS
# can reach it. After this script, the ACIRO team never needs sudo again.
# These are the only privileged actions required.
#
# Read it top to bottom before running. It is written to be idempotent:
# running it twice does no harm. Teardown commands are at the bottom.
#
# Usage:
#   sudo ACIRO_PUBKEY="ssh-ed25519 AAAA...hari@uvic" \
#        HEADSCALE_URL="https://<your-headscale-host>" \
#        TS_AUTHKEY="<headscale-preauth-key>" \
#        bash jetson-bootstrap.sh
#
# HEADSCALE_URL and TS_AUTHKEY are optional. Leave them unset to skip the
# VPN join and wire networking up later.
#
set -euo pipefail

# ---- Configuration (override via environment) -----------------------
ACIRO_USER="${ACIRO_USER:-aciro}"        # dedicated low-privilege account
ACIRO_PUBKEY="${ACIRO_PUBKEY:-}"         # team SSH public key (REQUIRED)
HEADSCALE_URL="${HEADSCALE_URL:-}"       # our Headscale control server (optional)
TS_AUTHKEY="${TS_AUTHKEY:-}"             # single-use Headscale pre-auth key (optional)
SUBID_START="${SUBID_START:-200000}"
SUBID_SIZE="${SUBID_SIZE:-65536}"

# ---- Preconditions --------------------------------------------------
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: run this with sudo. It is the only privileged step." >&2
  exit 1
fi
if [[ -z "${ACIRO_PUBKEY}" ]]; then
  echo "ERROR: set ACIRO_PUBKEY to the team's SSH public key." >&2
  echo 'Example: sudo ACIRO_PUBKEY="ssh-ed25519 AAAA... hari@uvic" bash '"$0" >&2
  exit 1
fi

# ---- Check the OS, because the container engine depends on it -------
# Podman ships in the default Ubuntu repositories from 22.04 onward.
# On 20.04 it does not, and the old Kubic repo that used to provide it
# has been shut down. The AGX Xavier's stock JetPack 5 image is 20.04,
# so we stop early and ask, rather than installing something broken.
UBU_VER="unknown"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  UBU_VER="${VERSION_ID:-unknown}"
fi
echo ">> Detected OS version: ${UBU_VER}"
case "${UBU_VER}" in
  22.04|24.04|24.10|25.04) : ;;  # podman available from apt
  *)
    echo "WARN: This script installs Podman from the Ubuntu repositories," >&2
    echo "      which only carry it on 22.04 and later. On ${UBU_VER} the" >&2
    echo "      install below will likely fail. Resolve the container engine" >&2
    echo "      with the team before running (options are in the architecture" >&2
    echo "      doc: upgrade JetPack, or use rootless Docker instead)." >&2
    echo "      Re-run with FORCE=1 to attempt the apt install anyway." >&2
    [[ "${FORCE:-0}" == "1" ]] || exit 1
    ;;
esac

echo ">> [1/9] Creating unprivileged user '${ACIRO_USER}' (no sudo, no admin groups)"
if ! id "${ACIRO_USER}" &>/dev/null; then
  useradd --create-home --shell /bin/bash "${ACIRO_USER}"
else
  echo "   user already exists, skipping"
fi

echo ">> [2/9] Installing the team's SSH key (key-only login for this account)"
ACIRO_HOME="$(getent passwd "${ACIRO_USER}" | cut -d: -f6)"
install -d -m 700 -o "${ACIRO_USER}" -g "${ACIRO_USER}" "${ACIRO_HOME}/.ssh"
AUTH_KEYS="${ACIRO_HOME}/.ssh/authorized_keys"
touch "${AUTH_KEYS}"
grep -qF "${ACIRO_PUBKEY}" "${AUTH_KEYS}" || echo "${ACIRO_PUBKEY}" >> "${AUTH_KEYS}"
chown "${ACIRO_USER}:${ACIRO_USER}" "${AUTH_KEYS}"
chmod 600 "${AUTH_KEYS}"

echo ">> [3/9] Installing rootless container packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
# podman with the helpers rootless containers need: uidmap provides
# newuidmap/newgidmap, slirp4netns and fuse-overlayfs handle userspace
# networking and storage, dbus-user-session lets systemd --user run.
apt-get install -y \
  openssh-server \
  podman uidmap slirp4netns fuse-overlayfs \
  dbus-user-session curl ca-certificates gnupg

echo ">> [4/9] Granting subordinate UID/GID ranges (required for rootless)"
# useradd may already have added ranges. Only add ours if none exist,
# so re-running the script does not stack duplicate entries.
if ! grep -q "^${ACIRO_USER}:" /etc/subuid; then
  usermod --add-subuids "${SUBID_START}-$((SUBID_START + SUBID_SIZE - 1))" "${ACIRO_USER}"
fi
if ! grep -q "^${ACIRO_USER}:" /etc/subgid; then
  usermod --add-subgids "${SUBID_START}-$((SUBID_START + SUBID_SIZE - 1))" "${ACIRO_USER}"
fi

echo ">> [5/9] Enabling linger so the container survives logout and reboot"
loginctl enable-linger "${ACIRO_USER}"

echo ">> [6/9] GPU access for rootless containers (optional)"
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
  # Rootless GPU needs cgroups disabled in the runtime config, then a
  # Container Device Interface (CDI) spec the unprivileged user can use.
  if [[ -f /etc/nvidia-container-runtime/config.toml ]]; then
    sed -i 's/^#\?[[:space:]]*no-cgroups[[:space:]]*=.*/no-cgroups = true/' \
      /etc/nvidia-container-runtime/config.toml || true
  fi
  if command -v nvidia-ctk &>/dev/null; then
    mkdir -p /etc/cdi
    nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml \
      || echo "   WARN: CDI generation failed; verify GPU access manually"
  fi
else
  echo "   No NVIDIA stack detected; skipping GPU setup (CPU-only is fine)"
fi

echo ">> [7/9] Joining the project VPN so the VPS can reach this board"
# Tailscale dials out to our Headscale control server. It uses NAT
# traversal, so no inbound ports are opened on the club's network.
# tailscaled runs as a system service; the teardown below removes it.
if [[ -n "${HEADSCALE_URL}" && -n "${TS_AUTHKEY}" ]]; then
  if ! command -v tailscale &>/dev/null; then
    curl -fsSL https://tailscale.com/install.sh | sh
  fi
  tailscale up \
    --login-server "${HEADSCALE_URL}" \
    --authkey "${TS_AUTHKEY}" \
    --hostname "aciro-jetson" \
    --accept-routes \
    --force-reauth
  echo "   Joined. Tailnet IP:"
  tailscale ip -4 || true
else
  echo "   HEADSCALE_URL or TS_AUTHKEY not set; skipping VPN join."
  echo "   Run this later as root once you have a pre-auth key:"
  echo "     curl -fsSL https://tailscale.com/install.sh | sh"
  echo "     tailscale up --login-server <URL> --authkey <KEY> --hostname aciro-jetson"
fi

echo ">> [8/9] Building ACIRO container images (rootless, as ${ACIRO_USER})"
# The project source is expected alongside this script in infra/.
# Resolve it relative to the script's own location so the bootstrap
# works whether invoked from the repo root or from infra/.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "${SCRIPT_DIR}")"

# Copy the project into the aciro user's home so builds happen in
# their namespace. The containers are built rootless — no daemon needed.
ACIRO_PROJECT="${ACIRO_HOME}/aciro"
cp -r "${PROJECT_DIR}" "${ACIRO_PROJECT}"
chown -R "${ACIRO_USER}:${ACIRO_USER}" "${ACIRO_PROJECT}"

# Build both images as the unprivileged user.
# machinectl shell sets up the full user session (XDG_RUNTIME_DIR, dbus)
# that rootless podman needs, unlike plain su or sudo -u.
machinectl shell "${ACIRO_USER}@" /bin/bash -c "
  cd ~/aciro && \
  podman build -t aciro-backend -f Containerfile . && \
  podman build -t aciro-frontend -f frontend/Containerfile frontend/
"

echo ">> [9/9] Installing systemd user services (auto-start on boot)"
SYSTEMD_USER_DIR="${ACIRO_HOME}/.config/systemd/user"
install -d -m 755 -o "${ACIRO_USER}" -g "${ACIRO_USER}" "${SYSTEMD_USER_DIR}"
install -m 644 -o "${ACIRO_USER}" -g "${ACIRO_USER}" \
  "${SCRIPT_DIR}/aciro-backend.service" "${SYSTEMD_USER_DIR}/"
install -m 644 -o "${ACIRO_USER}" -g "${ACIRO_USER}" \
  "${SCRIPT_DIR}/aciro-frontend.service" "${SYSTEMD_USER_DIR}/"

# Enable and start via machinectl so systemd --user is available
machinectl shell "${ACIRO_USER}@" /bin/bash -c "
  systemctl --user daemon-reload && \
  systemctl --user enable --now aciro-backend && \
  systemctl --user enable --now aciro-frontend
"

echo ">> Done."
cat <<EOF

=====================================================================
ACIRO bootstrap complete. No standing root access was granted.

The '${ACIRO_USER}' account:
  - has NO sudo and is in NO admin or docker groups
  - is reachable only with the team's SSH key
  - runs containers rootless, on boot, under its own UID

Services running:
  - aciro-backend  → http://localhost:8000  (FastAPI)
  - aciro-frontend → http://localhost:3000  (Next.js)

The team connects with:   ssh ${ACIRO_USER}@<tailnet-ip-or-host>
and never needs sudo again.

Check service status:
  ssh ${ACIRO_USER}@<host> systemctl --user status aciro-backend aciro-frontend
  curl http://<tailnet-ip>:8000/health

To confirm GPU devices are registered for rootless use (optional):
  nvidia-ctk cdi list
A full CUDA check runs automatically the first time the ACIRO
container starts; if the GPU is unavailable it falls back to CPU.

To completely undo everything this script did:
  sudo loginctl disable-linger ${ACIRO_USER}
  sudo tailscale down 2>/dev/null || true
  sudo apt-get purge -y tailscale 2>/dev/null || true
  sudo userdel --remove ${ACIRO_USER}
  sudo rm -f /etc/apt/sources.list.d/nvidia-container-toolkit.list /etc/cdi/nvidia.yaml
=====================================================================
EOF
