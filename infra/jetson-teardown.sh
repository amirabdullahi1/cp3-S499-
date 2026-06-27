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
echo "  - All rootless containers and images owned by ${ACIRO_USER}"
echo "  - Systemd user services (aciro-backend, aciro-frontend)"
echo "  - Tailscale VPN connection"
echo "  - NVIDIA container toolkit apt source and CDI spec"
echo ""
read -rp "Are you sure? Type 'yes' to continue: " CONFIRM
if [[ "${CONFIRM}" != "yes" ]]; then
  echo "Aborted."
  exit 0
fi

echo ""

# ---- Stop services and containers -----------------------------------
echo ">> [1/5] Stopping services and containers"
# Stop systemd user services if running
machinectl shell "${ACIRO_USER}@" /bin/bash -c "
  systemctl --user disable --now aciro-backend 2>/dev/null || true
  systemctl --user disable --now aciro-frontend 2>/dev/null || true
" 2>/dev/null || true

# Stop and remove all containers, then wipe all images
machinectl shell "${ACIRO_USER}@" /bin/bash -c "
  podman stop -a 2>/dev/null || true
  podman rm -af 2>/dev/null || true
  podman rmi -af 2>/dev/null || true
" 2>/dev/null || true

# ---- Terminate user session -------------------------------------------
echo ">> [2/6] Disabling linger and killing all user processes"
loginctl disable-linger "${ACIRO_USER}" 2>/dev/null || true
loginctl terminate-user "${ACIRO_USER}" 2>/dev/null || true
# Give systemd a moment to tear down the user slice
sleep 2
# Kill anything that survived (conmon, pasta, etc.)
pkill -9 -u "${ACIRO_USER}" 2>/dev/null || true
sleep 1

# ---- Remove Tailscale ------------------------------------------------
echo ">> [3/6] Removing Tailscale VPN"
if command -v tailscale &>/dev/null; then
  tailscale down 2>/dev/null || true
  apt-get purge -y tailscale 2>/dev/null || true
  rm -f /etc/apt/sources.list.d/tailscale.list
fi

# ---- Remove NVIDIA container toolkit source --------------------------
echo ">> [4/6] Cleaning up NVIDIA container toolkit artifacts"
rm -f /etc/apt/sources.list.d/nvidia-container-toolkit.list
rm -f /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
rm -f /etc/cdi/nvidia.yaml

# ---- Remove user -----------------------------------------------------
echo ">> [5/6] Removing user '${ACIRO_USER}' and home directory"
userdel --remove "${ACIRO_USER}"
if id "${ACIRO_USER}" &>/dev/null; then
  echo "   WARN: userdel failed — forcing removal"
  userdel --force --remove "${ACIRO_USER}" 2>/dev/null || true
fi

# Clean up subuid/subgid entries
sed -i "/^${ACIRO_USER}:/d" /etc/subuid 2>/dev/null || true
sed -i "/^${ACIRO_USER}:/d" /etc/subgid 2>/dev/null || true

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
