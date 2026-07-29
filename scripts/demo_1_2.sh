#!/usr/bin/env bash
# demo_1_2.sh: One-click Category C demo for verification item 1.2
# (Log Ingestion Schema Compliance).
#
# Sends the four synthetic events from the Final Integrated System
# Verification doc at the API boundary and shows accept/reject per LOG-SPEC:
#   1. valid event                                -> 201 accepted + stored
#   2. department Finance, user_id u0012_finance  -> 422 rejected (bad abbrev)
#   3. status "SUCCESS" (wrong case)              -> 422 rejected (enum)
#   4. event_id "0042" (missing ATK-/EVT- prefix) -> 422 rejected (prefix)
# Then round-trips the accepted event via GET /api/events/{id}.
#
# Usage: bash scripts/demo_1_2.sh [API_BASE]   (default http://localhost:8000)

set -uo pipefail

API="${1:-http://localhost:8000}"
PASS=0
FAIL=0

GREEN='\033[0;32m'; RED='\033[0;31m'; BOLD='\033[1m'; CYAN='\033[0;36m'; RESET='\033[0m'

# Unique per run so a repeat demo does not collide with the raw_logs
# event_id PRIMARY KEY (which would read as a rejection).
VALID_ID="EVT-9$(date +%s | tail -c 5)"

send() { # send <json-body>; sets CODE and BODY
  local tmp; tmp=$(mktemp)
  CODE=$(curl -s -o "$tmp" -w "%{http_code}" --connect-timeout 5 \
    -X POST "$API/api/logs/load" -H 'Content-Type: application/json' -d "$1")
  BODY=$(cat "$tmp"); rm -f "$tmp"
}

check() { # check <label> <expected-code>
  if [[ "$CODE" == "$2" ]]; then
    echo -e "  ${GREEN}PASS${RESET} $1 -> HTTP $CODE (expected $2)"
    ((PASS++))
  else
    echo -e "  ${RED}FAIL${RESET} $1 -> HTTP $CODE (expected $2)"
    ((FAIL++))
  fi
  echo "       $BODY"
  echo
}

event() { # event <event_id> <user_id> <status>
  printf '{"events":[{"event_id":"%s","timestamp":"2026-07-14T02:11:03Z","source_ip":"10.0.2.18","user_id":"%s","department":"Finance","seniority":"junior","action":"login","resource":"/auth/login","status":"%s","session_id":"sess_a3f9b2c1"}]}' "$1" "$2" "$3"
}

echo -e "${BOLD}${CYAN}== Item 1.2: Log Ingestion Schema Compliance: $API ==${RESET}"

if ! curl -sf --connect-timeout 5 "$API/health" >/dev/null; then
  echo -e "${RED}Backend unreachable at $API: start it first (docker compose up).${RESET}"
  exit 1
fi
echo

echo -e "${BOLD}1. Valid event ($VALID_ID): expect ACCEPTED${RESET}"
send "$(event "$VALID_ID" "u0012_fin" "success")"
check "valid event" 201

echo -e "${BOLD}2. department Finance but user_id u0012_finance: expect REJECTED [LOG-SPEC §6]${RESET}"
send "$(event "EVT-95002" "u0012_finance" "success")"
check "invalid dept abbrev" 422

echo -e "${BOLD}3. status \"SUCCESS\" (wrong case): expect REJECTED [LOG-SPEC §6]${RESET}"
send "$(event "EVT-95003" "u0012_fin" "SUCCESS")"
check "wrong-case status" 422

echo -e "${BOLD}4. event_id \"0042\" (missing ATK-/EVT- prefix): expect REJECTED [LOG-SPEC §6]${RESET}"
send "$(event "0042" "u0012_fin" "success")"
check "missing event_id prefix" 422

echo -e "${BOLD}5. Round-trip: the accepted event is really in the corpus${RESET}"
CODE=$(curl -s -o /dev/null -w "%{http_code}" "$API/api/events/$VALID_ID")
BODY=$(curl -s "$API/api/events/$VALID_ID")
check "GET /api/events/$VALID_ID" 200

echo -e "${BOLD}Result: $PASS/5 passed, $FAIL failed${RESET}"
[[ "$FAIL" == "0" ]]
