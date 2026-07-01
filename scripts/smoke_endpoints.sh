#!/usr/bin/env bash
# ACIRO API smoke test — exercises every endpoint in the OpenAPI contract
# (docs/sprint-2/devops-red-team/open_api_endpoints.yaml) against a running
# backend and asserts the status code. Missing-from-implementation routes are
# probed too, so the run documents the contract gaps instead of hiding them.
#
# Usage:
#   BASE=http://127.0.0.1:8000 scripts/smoke_endpoints.sh
# Requires: curl, python (any 3.x) on PATH for the one JSON field check.

set -u
BASE="${BASE:-http://127.0.0.1:8000}"
PASS=0
FAIL=0

# check <name> <expected-code> <curl-args...>
check() {
  local name="$1" expected="$2"; shift 2
  local got
  got=$(curl -s -o /dev/null -w "%{http_code}" -m 75 "$@")
  if [ "$got" = "$expected" ]; then
    printf "  \033[32mPASS\033[0m  %-52s %s\n" "$name" "$got"
    PASS=$((PASS + 1))
  else
    printf "  \033[31mFAIL\033[0m  %-52s got %s, want %s\n" "$name" "$got" "$expected"
    FAIL=$((FAIL + 1))
  fi
}

echo "ACIRO endpoint smoke test  ->  $BASE"
echo "---------------------------------------------------------------"

# Grab a real incident id for the trace test.
ID=$(curl -s "$BASE/api/incidents?limit=1" \
  | python -c "import sys,json;print(json.load(sys.stdin)['incidents'][0]['incident_id'])" 2>/dev/null)

# Grab a real event id (for the event-detail test) from a query match.
EVID=$(curl -s -X POST "$BASE/api/query" -H 'Content-Type: application/json' \
  -d '{"text":"privilege escalation via sudo"}' \
  | python -c "import sys,json;e=json.load(sys.stdin)['matched_events'];print(e[0]['event_id'] if e else '')" 2>/dev/null)

# --- implemented contract endpoints ---
check "GET  /health"                          200 "$BASE/health"
check "GET  /api/incidents"                   200 "$BASE/api/incidents"
check "GET  /api/incidents (filtered)"        200 "$BASE/api/incidents?attack_type=brute_force_authentication&severity=high&limit=5"
check "GET  /api/incidents/{id}/trace"        200 "$BASE/api/incidents/$ID/trace"
check "GET  /api/incidents/BOGUS/trace (404)" 404 "$BASE/api/incidents/BOGUS/trace"
check "POST /api/query"                       200 -X POST "$BASE/api/query" -H 'Content-Type: application/json' -d '{"text":"failed login brute force"}'
check "POST /api/query (no text -> 422)"      422 -X POST "$BASE/api/query" -H 'Content-Type: application/json' -d '{}'
check "GET  /api/bias-proxy-list"             200 "$BASE/api/bias-proxy-list"
check "GET  /api/events/{id}"                 200 "$BASE/api/events/$EVID"
check "GET  /api/events/BOGUS (404)"          404 "$BASE/api/events/BOGUS123"
check "POST /api/detectors (0.5)"             200 -X POST "$BASE/api/detectors" -H 'Content-Type: application/json' -d '{"confidence_threshold":0.5}'
check "POST /api/detectors (1.5 -> 422)"      422 -X POST "$BASE/api/detectors" -H 'Content-Type: application/json' -d '{"confidence_threshold":1.5}'
check "POST /api/chaos-engine"                200 -X POST "$BASE/api/chaos-engine" -H 'Content-Type: application/json' -d '{"configuration":"default","seed":"7","event_set_size":"500"}'
check "GET  /api/system-config"               200 "$BASE/api/system-config"

# Multipart uploads (real files). Playbook = a committed PDF; logs = the corpus JSONL.
PDF=$(ls backend/playbooks/*.pdf 2>/dev/null | head -1)
JSONL="backend/chaos_engine/logs.jsonl"
check "POST /api/playbooks (PDF upload)"      200 -X POST "$BASE/api/playbooks" -F "file=@${PDF};type=application/pdf" -F "name=Smoke"
check "POST /api/playbooks (no file -> 422)"  422 -X POST "$BASE/api/playbooks"
check "POST /api/logs/load (JSONL upload)"    200 -X POST "$BASE/api/logs/load" -F "file=@${JSONL};type=application/json"

echo "---------------------------------------------------------------"
echo "Contract notes:"
check "PATCH /api/detectors (405; impl is POST)" 405 -X PATCH "$BASE/api/detectors" -H 'Content-Type: application/json' -d '{"confidence_threshold":0.5}'

echo "---------------------------------------------------------------"
echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
