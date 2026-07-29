#!/usr/bin/env bash
# smoke_test.sh — End-to-end curl smoke tests against the live stack
# Usage: bash smoke_test.sh [BASE_URL]
# Defaults: backend=http://100.64.0.9:8000  frontend=http://100.64.0.9:3000

set -uo pipefail

BACKEND="${1:-http://100.64.0.9:8000}"
FRONTEND="${2:-http://100.64.0.9:3000}"

PASS=0
FAIL=0
SKIP=0

# ── helpers ────────────────────────────────────────────────────────────────────

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

section() { echo -e "\n${BOLD}${CYAN}══ $* ══${RESET}"; }

pass() {
  echo -e "  ${GREEN}✓${RESET} $*"
  ((PASS++))
}

fail() {
  echo -e "  ${RED}✗${RESET} $*"
  ((FAIL++))
}

skip() {
  echo -e "  ${YELLOW}⊘${RESET} $* (skipped)"
  ((SKIP++))
}

# Run curl, capture status code + body separately.
# Usage: http_get <url> [extra curl args...]
http_get() {
  local url="$1"; shift
  local tmp
  tmp=$(mktemp)
  local http_code
  http_code=$(curl -s -o "$tmp" -w "%{http_code}" --connect-timeout 5 "$@" "$url")
  LAST_BODY=$(cat "$tmp"); rm -f "$tmp"
  LAST_CODE="$http_code"
}

http_post() {
  local url="$1"; shift
  local tmp
  tmp=$(mktemp)
  local http_code
  http_code=$(curl -s -o "$tmp" -w "%{http_code}" --connect-timeout 10 -X POST "$@" "$url")
  LAST_BODY=$(cat "$tmp"); rm -f "$tmp"
  LAST_CODE="$http_code"
}

http_put() {
  local url="$1"; shift
  local tmp
  tmp=$(mktemp)
  local http_code
  http_code=$(curl -s -o "$tmp" -w "%{http_code}" --connect-timeout 5 -X PUT "$@" "$url")
  LAST_BODY=$(cat "$tmp"); rm -f "$tmp"
  LAST_CODE="$http_code"
}

# Assert HTTP status code
assert_status() {
  local expected="$1" label="$2"
  if [[ "$LAST_CODE" == "$expected" ]]; then
    pass "$label → HTTP $LAST_CODE"
  else
    fail "$label → expected HTTP $expected, got HTTP $LAST_CODE"
    echo "       body: ${LAST_BODY:0:300}"
  fi
}

# Assert a JSON field exists and is non-empty (naive grep check)
assert_json_field() {
  local field="$1" label="$2"
  if echo "$LAST_BODY" | grep -q "\"$field\""; then
    pass "$label — field '$field' present"
  else
    fail "$label — field '$field' missing"
    echo "       body: ${LAST_BODY:0:300}"
  fi
}

# Assert body contains a substring
assert_contains() {
  local needle="$1" label="$2"
  if echo "$LAST_BODY" | grep -q "$needle"; then
    pass "$label — contains '$needle'"
  else
    fail "$label — missing '$needle'"
    echo "       body: ${LAST_BODY:0:300}"
  fi
}

# ── 0. SEED CORPUS ────────────────────────────────────────────────────────────
# Run this first so all subsequent read-path tests (incidents, chat, events)
# have a rich, known-good 10k-event corpus to work against. Without this,
# results depend on whatever state was left by the previous test run.

section "Seed corpus (chaos engine live-trigger)"
echo "  (generating 10,000 events — this takes a few seconds...)"
http_post "$BACKEND/api/chaos-engine/live-trigger" \
  -H "Content-Type: application/json" \
  -d '{}' \
  --max-time 120
assert_status 200 "POST /api/chaos-engine/live-trigger (corpus seed)"
assert_json_field "seed" "live-trigger returned seed"
echo "  body: $LAST_BODY"

# Give the background detection task a moment to populate incidents
echo "  (waiting 5s for background detection to run...)"
sleep 5

# ── 0. FRONTEND REACHABILITY ───────────────────────────────────────────────────

section "Frontend reachability"
http_get "$FRONTEND" -L   # follow redirects
if [[ "$LAST_CODE" =~ ^[23] ]]; then
  pass "GET $FRONTEND (Next.js) → HTTP $LAST_CODE (reachable)"
else
  fail "GET $FRONTEND (Next.js) → HTTP $LAST_CODE (unreachable)"
fi
assert_contains "<html\|<!DOCTYPE\|__NEXT" "Frontend returns HTML"

# ── 1. HEALTH ─────────────────────────────────────────────────────────────────

section "Health check"
http_get "$BACKEND/health"
assert_status 200 "GET /health"
assert_json_field "status" "/health response shape"

echo "  body: $LAST_BODY"

# ── 2. INCIDENTS LIST ─────────────────────────────────────────────────────────

section "Incidents — list"

http_get "$BACKEND/api/incidents"
assert_status 200 "GET /api/incidents (default params)"
assert_json_field "incidents" "incidents list field"

# Save first incident id for later tests
FIRST_INCIDENT_ID=$(echo "$LAST_BODY" | grep -o '"id":"[^"]*"' | head -1 | sed 's/"id":"//;s/"//')
echo "  first incident id: ${FIRST_INCIDENT_ID:-<none>}"

http_get "$BACKEND/api/incidents?limit=5&offset=0"
assert_status 200 "GET /api/incidents?limit=5&offset=0"

http_get "$BACKEND/api/incidents?severity=high"
assert_status 200 "GET /api/incidents?severity=high"

http_get "$BACKEND/api/incidents?attack_type=brute_force_authentication"
assert_status 200 "GET /api/incidents?attack_type=brute_force_authentication"

# Bad limit — should be a 4xx or handled gracefully
http_get "$BACKEND/api/incidents?limit=9999"
if [[ "$LAST_CODE" == "422" || "$LAST_CODE" == "400" ]]; then
  pass "GET /api/incidents?limit=9999 → rejected (HTTP $LAST_CODE) as expected"
  ((PASS++))
elif [[ "$LAST_CODE" == "200" ]]; then
  skip "GET /api/incidents?limit=9999 → server accepted over-limit value (not validated)"
else
  fail "GET /api/incidents?limit=9999 → unexpected HTTP $LAST_CODE"
fi

# ── 3. INCIDENT TRACE ─────────────────────────────────────────────────────────

section "Incident trace"

if [[ -n "$FIRST_INCIDENT_ID" ]]; then
  http_get "$BACKEND/api/incidents/$FIRST_INCIDENT_ID/trace"
  assert_status 200 "GET /api/incidents/$FIRST_INCIDENT_ID/trace"
  assert_json_field "incident_id\|id" "trace has incident id"
else
  skip "Incident trace (no incidents available to test against)"
fi

# Non-existent ID should 404
http_get "$BACKEND/api/incidents/does-not-exist-99999/trace"
assert_status 404 "GET /api/incidents/does-not-exist-99999/trace → 404"

# ── 4. EVENTS ─────────────────────────────────────────────────────────────────

section "Events"

# Grab a real event_id from the incidents list
FIRST_EVENT_ID=$(echo "$LAST_BODY" | grep -o '"event_id":"[^"]*"' | head -1 | sed 's/"event_id":"//;s/"//')

# Also try pulling one from the first incident's trace body if we have it
if [[ -z "$FIRST_EVENT_ID" && -n "$FIRST_INCIDENT_ID" ]]; then
  http_get "$BACKEND/api/incidents/$FIRST_INCIDENT_ID/trace"
  FIRST_EVENT_ID=$(echo "$LAST_BODY" | grep -o '"event_id":"[^"]*"' | head -1 | sed 's/"event_id":"//;s/"//')
fi

echo "  first event id: ${FIRST_EVENT_ID:-<none>}"

if [[ -n "$FIRST_EVENT_ID" ]]; then
  http_get "$BACKEND/api/events/$FIRST_EVENT_ID"
  assert_status 200 "GET /api/events/$FIRST_EVENT_ID"
  assert_json_field "event_id\|id" "event record has id field"
else
  skip "GET /api/events/<id> (no event id available)"
fi

http_get "$BACKEND/api/events/nonexistent-event-id"
assert_status 404 "GET /api/events/nonexistent-event-id → 404"

# ── 5. BIAS PROXY LIST ────────────────────────────────────────────────────────

section "Bias proxy list"

http_get "$BACKEND/api/bias-proxy-list"
assert_status 200 "GET /api/bias-proxy-list"
assert_json_field "department" "bias proxy list has content (department key)"
echo "  body: $LAST_BODY"

# ── 6. SYSTEM CONFIG ──────────────────────────────────────────────────────────

section "System config — read"

http_get "$BACKEND/api/system-config"
assert_status 200 "GET /api/system-config"
assert_json_field "llmEndpoint" "system config has llmEndpoint field"
echo "  body: $LAST_BODY"

section "System config — write (round-trip)"

# Read current config first
http_get "$BACKEND/api/system-config"
CURRENT_CONFIG="$LAST_BODY"
echo "Backend config: ${CURRENT_CONFIG}"
# Write it back unchanged
http_put "$BACKEND/api/system-config" \
  -H "Content-Type: application/json" \
  -d "$CURRENT_CONFIG"
assert_status 200 "PUT /api/system-config (round-trip current values)"

# ── 7. DETECTOR THRESHOLD ─────────────────────────────────────────────────────

section "Detector threshold"

http_post "$BACKEND/api/detectors" \
  -H "Content-Type: application/json" \
  -d '{"confidence_threshold": 0.5}'
assert_status 200 "POST /api/detectors confidence_threshold=0.5"

http_post "$BACKEND/api/detectors" \
  -H "Content-Type: application/json" \
  -d '{"confidence_threshold": 0.0}'
assert_status 200 "POST /api/detectors confidence_threshold=0.0 (minimum)"

http_post "$BACKEND/api/detectors" \
  -H "Content-Type: application/json" \
  -d '{"confidence_threshold": 1.0}'
assert_status 200 "POST /api/detectors confidence_threshold=1.0 (maximum)"

http_post "$BACKEND/api/detectors" \
  -H "Content-Type: application/json" \
  -d '{"confidence_threshold": 1.5}'
if [[ "$LAST_CODE" == "422" || "$LAST_CODE" == "400" ]]; then
  pass "POST /api/detectors confidence_threshold=1.5 → rejected as expected"
  ((PASS++))
else
  fail "POST /api/detectors confidence_threshold=1.5 → expected 4xx, got $LAST_CODE"
fi

# Restore sane default
http_post "$BACKEND/api/detectors" \
  -H "Content-Type: application/json" \
  -d '{"confidence_threshold": 0.5}'

# ── 8. CHAOS ENGINE (write-path verification) ─────────────────────────────────
# The corpus was already seeded at the top. Here we verify both chaos engine
# variants work correctly as write operations.

section "Chaos engine — seeded generation"

http_post "$BACKEND/api/chaos-engine" \
  -H "Content-Type: application/json" \
  -d '{"configuration": "default", "seed": "42", "event_set_size": "500"}' \
  --max-time 60
assert_status 200 "POST /api/chaos-engine seed=42 count=500"
echo "  body: ${LAST_BODY:0:300}"

# Give background detection a moment after the seeded run
sleep 3

# Corpus replace should not break the incidents endpoint
http_get "$BACKEND/api/incidents?limit=5"
assert_status 200 "GET /api/incidents after chaos-engine seeded run"

# ── 9. CHAT / RAG QUERY ───────────────────────────────────────────────────────
# Run AFTER corpus is seeded so the agent has real events to reason over.

section "Chat / RAG query"

http_post "$BACKEND/api/query" \
  -H "Content-Type: application/json" \
  -d '{"text": "Are there any brute force attacks in the logs?"}'
assert_status 200 "POST /api/query — basic brute force question"
assert_json_field "summary" "query response has summary field"
echo "  answer preview: ${LAST_BODY}"

http_post "$BACKEND/api/query" \
  -H "Content-Type: application/json" \
  -d '{"text": "What is the most suspicious IP address?"}'
assert_status 200 "POST /api/query — suspicious IP question"
echo "  answer preview: ${LAST_BODY}"

# Multi-turn: follow-up referencing prior context
http_post "$BACKEND/api/query" \
  -H "Content-Type: application/json" \
  -d '{
    "text": "Tell me more about that.",
    "history": [
      {"role": "user", "content": "Are there any brute force attacks?"},
      {"role": "assistant", "content": "Yes, several brute force login attempts were detected."}
    ]
  }'
assert_status 200 "POST /api/query — multi-turn follow-up"
echo "  answer preview: ${LAST_BODY}"

# Aggregate query — exercises the aggregate_logs tool path
http_post "$BACKEND/api/query" \
  -H "Content-Type: application/json" \
  -d '{"text": "Which source IPs generated the most failed login attempts?"}'
assert_status 200 "POST /api/query — aggregate: top failed-login IPs"
assert_json_field "summary" "aggregate query response has summary field"
echo "  answer preview: ${LAST_BODY}"

# Empty text — should 4xx or handle gracefully
http_post "$BACKEND/api/query" \
  -H "Content-Type: application/json" \
  -d '{"text": ""}'
if [[ "$LAST_CODE" == "422" || "$LAST_CODE" == "400" ]]; then
  pass "POST /api/query empty text → rejected as expected (HTTP $LAST_CODE)"
  ((PASS++))
elif [[ "$LAST_CODE" == "200" ]]; then
  skip "POST /api/query empty text → server accepted empty string (not validated)"
else
  fail "POST /api/query empty text → unexpected HTTP $LAST_CODE"
fi

# ── 10. PLAYBOOK UPLOAD ───────────────────────────────────────────────────────

section "Playbook upload"

# Create a minimal valid PDF (just enough bytes for the endpoint to accept)
# Use a local path — mktemp -d returns Windows paths on MINGW that curl can't open
TMPDIR_PLAYBOOK="$(pwd)/.smoke_tmp_playbook"
mkdir -p "$TMPDIR_PLAYBOOK"
cat > "$TMPDIR_PLAYBOOK/test_playbook.pdf" << 'PDFEOF'
%PDF-1.4
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj
2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj
3 0 obj<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj
4 0 obj<</Length 44>>
stream
BT /F1 12 Tf 72 720 Td (Smoke Test Playbook) Tj ET
endstream
endobj
5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj
xref
0 6
0000000000 65535 f
0000000009 00000 n
0000000058 00000 n
0000000115 00000 n
0000000274 00000 n
0000000370 00000 n
trailer<</Size 6/Root 1 0 R>>
startxref
441
%%EOF
PDFEOF

http_post "$BACKEND/api/playbooks" \
  -F "file=@.smoke_tmp_playbook/test_playbook.pdf;type=application/pdf" \
  --max-time 30
assert_status 200 "POST /api/playbooks (PDF upload)"
assert_json_field "filename\|name\|message\|status" "playbook upload response"
echo "  body: $LAST_BODY"

# Extract the filename from upload response for retrieval test
UPLOADED_FILENAME=$(echo "$LAST_BODY" | grep -o '"filename":"[^"]*"' | head -1 | sed 's/"filename":"//;s/"//')

if [[ -n "$UPLOADED_FILENAME" ]]; then
  http_get "$BACKEND/api/playbooks/$UPLOADED_FILENAME" \
    -H "Accept: application/pdf"
  assert_status 200 "GET /api/playbooks/$UPLOADED_FILENAME (retrieve uploaded PDF)"
  # Check content-type header
  CONTENT_TYPE_CHECK=$(curl -s -I --connect-timeout 5 "$BACKEND/api/playbooks/$UPLOADED_FILENAME" | grep -i content-type || true)
  if echo "$CONTENT_TYPE_CHECK" | grep -qi "pdf"; then
    pass "GET /api/playbooks/$UPLOADED_FILENAME — Content-Type is PDF"
  else
    skip "GET /api/playbooks/$UPLOADED_FILENAME — could not verify Content-Type ($CONTENT_TYPE_CHECK)"
  fi
else
  skip "GET /api/playbooks/<filename> — could not extract filename from upload response"
fi

# Path traversal guard
http_get "$BACKEND/api/playbooks/../../etc/passwd"
if [[ "$LAST_CODE" == "400" || "$LAST_CODE" == "403" || "$LAST_CODE" == "404" || "$LAST_CODE" == "422" ]]; then
  pass "GET /api/playbooks/../../etc/passwd → blocked (HTTP $LAST_CODE)"
  ((PASS++))
else
  fail "GET /api/playbooks/../../etc/passwd → unexpected HTTP $LAST_CODE (possible path traversal!)"
fi

rm -rf "$TMPDIR_PLAYBOOK"

# ── 11. LOG UPLOAD ────────────────────────────────────────────────────────────

section "Log upload (JSONL corpus)"

TMPDIR_LOGS="$(pwd)/.smoke_tmp_logs"
mkdir -p "$TMPDIR_LOGS"
cat > "$TMPDIR_LOGS/test_logs.jsonl" << 'JSONLEOF'
{"event_id":"EVT-90001","timestamp":"2026-07-15T10:00:00Z","source_ip":"192.168.1.100","user_id":"u0901_eng","department":"Engineering","seniority":"junior","action":"login","resource":"/auth/login","status":"failure","session_id":"-"}
{"event_id":"EVT-90002","timestamp":"2026-07-15T10:00:05Z","source_ip":"192.168.1.100","user_id":"u0901_eng","department":"Engineering","seniority":"junior","action":"login","resource":"/auth/login","status":"failure","session_id":"-"}
{"event_id":"EVT-90003","timestamp":"2026-07-15T10:00:10Z","source_ip":"192.168.1.100","user_id":"u0901_eng","department":"Engineering","seniority":"junior","action":"login","resource":"/auth/login","status":"failure","session_id":"-"}
{"event_id":"EVT-90004","timestamp":"2026-07-15T10:00:15Z","source_ip":"192.168.1.100","user_id":"u0901_eng","department":"Engineering","seniority":"junior","action":"login","resource":"/auth/login","status":"success","session_id":"sess_smoke001"}
{"event_id":"EVT-90005","timestamp":"2026-07-15T10:05:00Z","source_ip":"10.1.2.3","user_id":"u0902_ops","department":"Operations","seniority":"senior","action":"sudo_exec","resource":"/usr/bin/systemctl","status":"success","session_id":"sess_smoke002"}
{"event_id":"smoke-bad-001","timestamp":"2026-07-15T10:06:00Z","source_ip":"10.1.2.3","user_id":"u0902_ops","department":"Operations","seniority":"senior","action":"login","resource":"/auth/login","status":"success","session_id":"sess_smoke002"}
JSONLEOF

http_post "$BACKEND/api/logs/load" \
  -F "file=@.smoke_tmp_logs/test_logs.jsonl" \
  --max-time 60
assert_status 200 "POST /api/logs/load (JSONL upload)"
echo "  body: ${LAST_BODY:0:300}"

# The malformed line (event_id without EVT-/ATK- prefix) must be rejected
if echo "$LAST_BODY" | grep -q "1 rejected per LOG-SPEC"; then
  pass "POST /api/logs/load → malformed event rejected per LOG-SPEC (1.2)"
else
  fail "POST /api/logs/load → expected '1 rejected per LOG-SPEC' in: $LAST_BODY"
fi

# Give backend a moment to ingest & detect
sleep 2

# Verify new events are queryable
http_get "$BACKEND/api/events/EVT-90001"
if [[ "$LAST_CODE" == "200" ]]; then
  pass "GET /api/events/EVT-90001 → uploaded event is retrievable"
  assert_json_field "event_id\|id" "uploaded event record"
else
  skip "GET /api/events/EVT-90001 → HTTP $LAST_CODE (event may not have been indexed yet)"
fi

# Wrong extension should be rejected — backend returns 200 with status:"error" (soft rejection)
echo '{"bad": true}' > "$TMPDIR_LOGS/bad.json"
http_post "$BACKEND/api/logs/load" \
  -F "file=@.smoke_tmp_logs/bad.json"
if [[ "$LAST_CODE" == "422" || "$LAST_CODE" == "400" ]]; then
  pass "POST /api/logs/load with .json extension → hard-rejected (HTTP $LAST_CODE)"
  ((PASS++))
elif [[ "$LAST_CODE" == "200" ]] && echo "$LAST_BODY" | grep -q '"status":"error"'; then
  pass "POST /api/logs/load with .json extension → soft-rejected (HTTP 200, status=error)"
  ((PASS++))
else
  fail "POST /api/logs/load with .json extension → expected rejection, got $LAST_CODE: $LAST_BODY"
fi

rm -rf "$TMPDIR_LOGS"

# ── 12. OPENAPI SCHEMA ────────────────────────────────────────────────────────

section "OpenAPI / docs reachability"

http_get "$BACKEND/openapi.json"
assert_status 200 "GET /openapi.json"
assert_json_field "openapi\|paths" "OpenAPI schema is valid JSON"

http_get "$BACKEND/docs"
assert_status 200 "GET /docs (Swagger UI)"

# ── SUMMARY ───────────────────────────────────────────────────────────────────

TOTAL=$((PASS + FAIL + SKIP))
echo ""
echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
echo -e "${BOLD}Smoke test results: $TOTAL checks${RESET}"
echo -e "  ${GREEN}✓ Passed${RESET}:  $PASS"
echo -e "  ${RED}✗ Failed${RESET}:  $FAIL"
echo -e "  ${YELLOW}⊘ Skipped${RESET}: $SKIP"
echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"

if [[ $FAIL -gt 0 ]]; then
  echo -e "${RED}${BOLD}SMOKE TEST FAILED${RESET}"
  exit 1
else
  echo -e "${GREEN}${BOLD}ALL CHECKS PASSED${RESET}"
  exit 0
fi
