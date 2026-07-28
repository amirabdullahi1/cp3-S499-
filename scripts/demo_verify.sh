#!/usr/bin/env bash
#
# One-click demo verification: preflight-gate, then run the graded E2E harness
# and print the mock grade. Refuses to run the graded suite if preflight fails
# (backend down, playbook not ingested, or embeddings unhealthy).
#
#   ACIRO_API=http://100.64.0.9:8000 bash scripts/demo_verify.sh
#
set -uo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-.venv/Scripts/python.exe}"
[ -x "$PY" ] || PY="python"
export ACIRO_API="${ACIRO_API:-http://100.64.0.9:8000}"

echo ">> Preflight against $ACIRO_API"
"$PY" scripts/demo_preflight.py
if [ $? -ne 0 ]; then
  echo ">> Preflight failed — graded run skipped."
  exit 1
fi

echo ">> Running graded demo E2E harness..."
"$PY" -m pytest backend/tests/demo -q
echo ">> Mock grade written to docs/sprint-3/demo_grade.md"
