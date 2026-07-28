#!/usr/bin/env bash
# orchestrator_test.sh — Targeted query tests against POST /api/query
# Usage: bash orchestrator_test.sh [BASE_URL]
# Default: http://100.64.0.9:8000
#
# CONFIG — edit these two values to control test behaviour:
QUERIES_PER_TIER=3   # number of queries to run per tier (1..N); 3 → 9 total calls
RANDOM_ORDER=false    # true = pick randomly from each tier; false = pick in order

BACKEND="${1:-http://100.64.0.9:8000}"

PASS=0
FAIL=0

# ── colours ────────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
YELLOW='\033[0;33m'
BOLD='\033[1m'
RESET='\033[0m'

section() { echo -e "\n${BOLD}${CYAN}══ $* ══${RESET}"; }
pass()    { echo -e "  ${GREEN}✓${RESET} $*"; ((PASS++)); }
fail()    { echo -e "  ${RED}✗${RESET} $*"; ((FAIL++)); }

# ── http helper ────────────────────────────────────────────────────────────────
# Sends POST /api/query with the given text, stores HTTP code + body.
query_orchestrator() {
  local text="$1"
  local tmp
  tmp=$(mktemp)
  local payload
  # Escape double-quotes inside the query text for JSON safety
  local escaped
  escaped="${text//\"/\\\"}"
  payload="{\"text\": \"${escaped}\"}"

  LAST_CODE=$(curl -s -o "$tmp" -w "%{http_code}" \
    --connect-timeout 10 --max-time 120 \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "$BACKEND/api/query")
  LAST_BODY=$(cat "$tmp"); rm -f "$tmp"
}

# Assert 200 and that the body contains a "summary" field.
assert_query_ok() {
  local label="$1"
  if [[ "$LAST_CODE" == "200" ]]; then
    if echo "$LAST_BODY" | grep -q '"summary"'; then
      pass "$label → HTTP 200, summary present"
    else
      fail "$label → HTTP 200 but no 'summary' field in response"
      echo "       body: $LAST_BODY"
    fi
  else
    fail "$label → expected HTTP 200, got $LAST_CODE"
    echo "       body: $LAST_BODY"
  fi
  local summary
  summary=$(echo "$LAST_BODY" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('summary',''))" 2>/dev/null || echo "$LAST_BODY")
  echo "       summary: $summary"
}

# ── query banks ────────────────────────────────────────────────────────────────
# Each tier is an indexed bash array.  Add more entries freely — the script
# uses QUERIES_PER_TIER to decide how many to run, so the list can be as long
# as you like without changing the runtime footprint.

TIER1=(
  "Show me all failed logins for user u0012_fin on July 14th."
  "How many file_download events occurred from IP 192.0.2.10?"
  "List all login events for user u0099_eng."
  "What events were recorded from IP 198.51.100.7?"
  "Show me every privilege escalation event in the logs."
  "How many distinct users logged in successfully on July 14th?"
  "List all file_access events involving engineering resources."
  "What is the most recent event in the log store?"
  "How many failed login attempts are in the corpus?"
  "How many total events are in the system?"
  "List all logout events for user u0042_hr."
  "Which source IPs generated the most failed login events?"
)

TIER2=(
  "Were there more than 10 failed logins from the same IP within any 5-minute window?"
  "Which users accessed engineering files outside of business hours?"
  "Did any single IP address attempt logins against more than 3 different user accounts within a 10-minute window?"
  "Are there repeated file_download events from the same user within a 10-minute window?"
  "Which IP addresses appear in both failed login events and successful login events?"
  "Were any privilege escalation events preceded by a failed login within 30 minutes?"
  "Show me any users who logged in and immediately downloaded more than 5 files."
  "Are there any IPs that sent requests to more than 3 different user accounts in one minute?"
  "Which users had more than 3 failed logins followed by a successful login on July 14th?"
  "Were any sensitive files accessed within 1 hour of a privilege escalation event?"
  "Identify any sessions where a user logged in, escalated privileges, then logged out within 5 minutes."
  "Are there any file_upload events from IPs that had previous failed login attempts?"
)

TIER3=(
  "Did the successful login from 192.0.2.10 follow a brute-force attempt, and did that user then access sensitive files?"
  "Is there evidence of lateral movement following the privilege escalation events in the logs?"
  "Was the data exfiltration caused by an account that was first compromised via brute-force?"
  "Did the attacker from IP 198.51.100.55 pivot to internal systems after the initial successful login?"
  "Is there a causal chain linking the failed logins to the privilege escalation and subsequent file access?"
  "Did any user escalate privileges and then access files outside their normal activity pattern?"
  "Was the account u0012_fin involved in any multi-stage attack sequence across the full log history?"
  "Can you trace the full attack chain starting from the first brute-force login attempt and ending at data exfiltration?"
  "Did the suspicious activity from 198.51.100.55 correlate with any internal lateral movement or privilege abuse?"
  "Is there evidence that a compromised insider account was used to facilitate external access by 203.0.113.99?"
  "Can you link any successful logins from external IPs to subsequent file downloads in the same session?"
  "Correlate the timing of all failed logins, successful logins, privilege escalations, and file downloads to identify a complete attack narrative."
)

# ── selection helper ────────────────────────────────────────────────────────────
# pick_queries <array_name> → prints QUERIES_PER_TIER lines, either random or in-order
pick_queries() {
  local -n _arr="$1"
  local total="${#_arr[@]}"
  local count=$QUERIES_PER_TIER

  if (( count > total )); then
    echo -e "  ${YELLOW}Warning:${RESET} QUERIES_PER_TIER ($count) > tier size ($total); capping at $total." >&2
    count=$total
  fi

  if [[ "$RANDOM_ORDER" == "true" ]]; then
    # Fisher-Yates on indices, take first $count
    local indices=()
    for (( i=0; i<total; i++ )); do indices+=("$i"); done
    for (( i=total-1; i>0; i-- )); do
      local j=$(( RANDOM % (i+1) ))
      local tmp="${indices[$i]}"
      indices[$i]="${indices[$j]}"
      indices[$j]="$tmp"
    done
    for (( k=0; k<count; k++ )); do
      echo "${_arr[${indices[$k]}]}"
    done
  else
    for (( k=0; k<count; k++ )); do
      echo "${_arr[$k]}"
    done
  fi
}

# ── main ───────────────────────────────────────────────────────────────────────
echo -e "${BOLD}Orchestrator Query Test Suite${RESET}"
echo "Backend : $BACKEND"
echo "Queries per tier : $QUERIES_PER_TIER"
echo "Random order     : $RANDOM_ORDER"
echo "Total queries    : $(( QUERIES_PER_TIER * 3 ))"

# ── Tier 1: Simple Discovery ───────────────────────────────────────────────────
section "Tier 1 — Simple Discovery"
while IFS= read -r query; do
  query_orchestrator "$query"
  assert_query_ok "\"${query}\""
done < <(pick_queries TIER1)

# ── Tier 2: Pattern Analysis ───────────────────────────────────────────────────
section "Tier 2 — Pattern Analysis"
while IFS= read -r query; do
  query_orchestrator "$query"
  assert_query_ok "\"${query}\""
done < <(pick_queries TIER2)

# ── Tier 3: Causal Correlation ─────────────────────────────────────────────────
section "Tier 3 — Causal Correlation"
while IFS= read -r query; do
  query_orchestrator "$query"
  assert_query_ok "\"${query}\""
done < <(pick_queries TIER3)

# ── summary ────────────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}Results: ${GREEN}${PASS} passed${RESET}  ${RED}${FAIL} failed${RESET}"
[[ "$FAIL" -eq 0 ]] && exit 0 || exit 1
