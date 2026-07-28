#!/usr/bin/env bash
#
# Rebuild and redeploy ACIRO containers on the Jetson.
# Run as the aciro user from inside ~/aciro:
#
#   cd ~/aciro && bash infra/rebuild.sh
#
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_DIR"

echo ">> Getting Tailscale IP..."
JETSON_IP="$(tailscale ip -4)"
echo "   IP: ${JETSON_IP}"

BACKEND_URL="http://${JETSON_IP}:8000"

echo ">> Building backend..."
docker build -t aciro-backend -f Containerfile .

echo ">> Building frontend (API URL: ${BACKEND_URL})..."
docker build \
  --build-arg NEXT_PUBLIC_API_BASE_URL="${BACKEND_URL}" \
  -t aciro-frontend \
  -f frontend/Containerfile frontend/

echo ">> Restarting containers (systemd will pick up new images)..."
docker stop aciro-backend aciro-frontend 2>/dev/null || true

echo ">> Waiting for restart..."
sleep 8

echo ">> Health checks..."
curl -sf "http://localhost:8000/health" && echo " backend OK" \
  || echo " backend not ready yet — check: systemctl status aciro-backend"
curl -sf --max-time 5 "http://localhost:3000" > /dev/null && echo " frontend OK" \
  || echo " frontend not ready yet — check: systemctl status aciro-frontend"

echo ""
echo ">> App: http://${JETSON_IP}:3000"
