#!/usr/bin/env bash
#
# ACIRO Jetson teardown (run with sudo)
# -----------------------------------------------------------------
# Completely reverses everything jetson-bootstrap.sh did.
# Removes the aciro user, containers, images, services, and VPN.
#
# Usage:
#   sudo bash jetson-teardown.sh
#
set -euo pipefail

ACIRO_USER="${ACIRO_USER:-aciro}"

# ---- Preconditions --------------------------------------------------
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: run this with sudo." >&2
  exit 1
fi

if ! id "${ACIRO_USER}" &>/dev/null; then
  echo "ERROR: user '${ACIRO_USER}' does not exist. Nothing to tear down." >&2
  exit 1
fi

# ---- Confirmation ---------------------------------------------------
ACIRO_HOME="$(getent passwd "${ACIRO_USER}" | cut -d: -f6)"

echo ""
echo "========================================================"
echo "  ACIRO Jetson teardown"
echo "========================================================"
echo ""
echo "This will PERMANENTLY remove:"
echo "  - User '${ACIRO_USER}' and home directory (${ACIRO_HOME})"
echo "  - Docker containers and images for ACIRO"
echo "  - Systemd services (aciro-backend, aciro-frontend)"
echo "  - Tailscale VPN connection"
echo "  - NVIDIA container toolkit apt source"
echo ""
read -rp "Are you sure? Type 'yes' to continue: " CONFIRM
if [[ "${CONFIRM}" != "yes" ]]; then
  echo "Aborted."
  exit 0
fi

echo ""

# ---- Stop services and containers -----------------------------------
echo ">> [1/6] Stopping services and removing containers"
systemctl disable --now aciro-backend 2>/dev/null || true
systemctl disable --now aciro-frontend 2>/dev/null || true
rm -f /etc/systemd/system/aciro-backend.service
rm -f /etc/systemd/system/aciro-frontend.service
systemctl daemon-reload

docker stop aciro-backend aciro-frontend 2>/dev/null || true
docker rm -f aciro-backend aciro-frontend 2>/dev/null || true
docker rmi aciro-backend aciro-frontend 2>/dev/null || true

# ---- Remove Tailscale ------------------------------------------------
echo ">> [2/6] Removing Tailscale VPN"
if command -v tailscale &>/dev/null; then
  tailscale down 2>/dev/null || true
  apt-get purge -y tailscale 2>/dev/null || true
  rm -f /etc/apt/sources.list.d/tailscale.list
fi

# ---- Remove NVIDIA container toolkit source --------------------------
echo ">> [3/6] Cleaning up NVIDIA container toolkit artifacts"
rm -f /etc/apt/sources.list.d/nvidia-container-toolkit.list
rm -f /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg

# ---- Remove user -----------------------------------------------------
echo ">> [4/6] Removing user '${ACIRO_USER}' and home directory"
# Kill any running processes first
pkill -9 -u "${ACIRO_USER}" 2>/dev/null || true
sleep 1
userdel --remove "${ACIRO_USER}"
if id "${ACIRO_USER}" &>/dev/null; then
  echo "   WARN: userdel failed — forcing removal"
  userdel --force --remove "${ACIRO_USER}" 2>/dev/null || true
fi

# ---- Optionally remove Docker itself ---------------------------------
echo ">> [5/6] Docker cleanup"
echo "   Docker daemon left in place (other projects may use it)."
echo "   To remove Docker entirely:"
echo "     sudo apt-get purge -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin"
echo "     sudo rm -rf /var/lib/docker /var/lib/containerd"

# ---- Verify ----------------------------------------------------------
echo ">> [6/6] Verifying cleanup"
FAILED=0
if id "${ACIRO_USER}" &>/dev/null; then
  echo "   FAIL: user '${ACIRO_USER}' still exists"
  FAILED=1
fi
if [[ -d "${ACIRO_HOME}" ]]; then
  echo "   FAIL: home directory ${ACIRO_HOME} still exists"
  FAILED=1
fi
if systemctl is-enabled aciro-backend &>/dev/null; then
  echo "   FAIL: aciro-backend service still enabled"
  FAILED=1
fi
if [[ "${FAILED}" -eq 0 ]]; then
  echo "   All clean."
fi

echo ""
echo "========================================================"
if [[ "${FAILED}" -eq 0 ]]; then
  echo "  Teardown complete. All ACIRO artifacts have been removed."
else
  echo "  Teardown finished with warnings. Check the output above."
fi
echo "========================================================"
