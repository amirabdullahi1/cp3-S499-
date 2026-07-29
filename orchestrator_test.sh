#!/usr/bin/env bash
# orchestrator_test.sh — Targeted query tests against POST /api/query
# Usage: bash orchestrator_test.sh [BASE_URL]
# Default: http://100.64.0.9:8000
#
# CONFIG — edit these two values to control test behaviour:
QUERIES_PER_TIER=9   # number of queries to run per tier (1..N); 3 → 9 total calls
RANDOM_ORDER=false    # true = pick randomly from each tier; false = pick in order

# Path to the DuckDB corpus — used for entity discovery before running queries.
# Override with DB_FILE=... if the backend runs elsewhere.
DB_FILE="${DB_FILE:-./backend/log_store/aciro.db}"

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

# ── entity discovery ────────────────────────────────────────────────────────────
# Query the DuckDB corpus directly to find notable entities (attack IPs, victim
# users, sessions) so test questions always match the actual generated corpus.
# Falls back to known RFC 5737 documentation-range IPs / plausible user IDs if
# duckdb is not installed or the DB has not been seeded yet.
_db() {
  # Run a single SQL statement against DB_FILE; print first field of first row.
  duckdb -csv -noheader "$DB_FILE" "$1" 2>/dev/null | head -1 | cut -d',' -f1
}

discover_entities() {
  if ! command -v duckdb &>/dev/null; then
    echo -e "  ${YELLOW}duckdb CLI not found — using fallback entity values${RESET}" >&2
    return
  fi
  if [[ ! -f "$DB_FILE" ]]; then
    echo -e "  ${YELLOW}DB not found at $DB_FILE — using fallback entity values${RESET}" >&2
    return
  fi

  # External IP responsible for the most failed login attempts (brute-force source).
  local v
  v=$(_db "SELECT source_ip FROM logs WHERE status='failure' AND action='login' GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && BRUTE_IP="$v"

  # Second external attacker IP (for variety in Tier 3 questions).
  v=$(_db "SELECT source_ip FROM logs WHERE status='failure' AND action='login' GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 1 OFFSET 1")
  [[ -n "$v" ]] && BRUTE_IP2="$v"

  # External IP that also achieved a successful login (post-brute-force breakin).
  v=$(_db "SELECT l.source_ip FROM logs l WHERE l.status='success' AND l.action='login' AND l.source_ip IN (SELECT source_ip FROM logs WHERE status='failure' AND action='login') GROUP BY l.source_ip ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && ATTACKER_SUCCESS_IP="$v"

  # User account targeted by the most failed logins (brute-force victim).
  v=$(_db "SELECT user_id FROM logs WHERE status='failure' AND action='login' GROUP BY user_id ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && BRUTE_TARGET="$v"

  # User with the most file_download events (likely data exfiltration actor).
  v=$(_db "SELECT user_id FROM logs WHERE action='file_download' GROUP BY user_id ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && EXFIL_USER="$v"

  # User with sudo_exec events (privilege escalation actor).
  v=$(_db "SELECT user_id FROM logs WHERE action='sudo_exec' GROUP BY user_id ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && PRIV_ESC_USER="$v"

  # Session with the most ssh_connect events (lateral movement session).
  v=$(_db "SELECT session_id FROM logs WHERE action='ssh_connect' AND session_id != '-' GROUP BY session_id ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && LATERAL_SESSION="$v"

  echo -e "  ${GREEN}Entity discovery complete${RESET}"
  echo "    BRUTE_IP=$BRUTE_IP  BRUTE_IP2=$BRUTE_IP2"
  echo "    ATTACKER_SUCCESS_IP=$ATTACKER_SUCCESS_IP"
  echo "    BRUTE_TARGET=$BRUTE_TARGET  EXFIL_USER=$EXFIL_USER"
  echo "    PRIV_ESC_USER=$PRIV_ESC_USER  LATERAL_SESSION=$LATERAL_SESSION"
}

# Fallback values (RFC 5737 documentation IPs; plausible but corpus-independent).
BRUTE_IP="192.0.2.10"
BRUTE_IP2="198.51.100.55"
ATTACKER_SUCCESS_IP="192.0.2.10"
BRUTE_TARGET="u0012_fin"
EXFIL_USER="u0099_eng"
PRIV_ESC_USER="u0042_hr"
LATERAL_SESSION="sess_000001"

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
  echo "$LAST_BODY" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    print('       summary:', d.get('summary', ''))
    tc = d.get('tool_calls_made') or d.get('tool_trace') or d.get('tools_used')
    if tc:
        print('       tools  :', json.dumps(tc))
    evts = d.get('matched_events', [])
    print('       events :', len(evts), 'matched' if evts else '(none)')
    pb = d.get('playbook_section')
    if pb:
        print('       playbook:', str(pb)[:120])
except Exception:
    print('       raw:', sys.stdin.read())
" 2>/dev/null || echo "       raw: $LAST_BODY"
}

# ── query banks ────────────────────────────────────────────────────────────────
# Each tier is an indexed bash array.  Add more entries freely — the script
# uses QUERIES_PER_TIER to decide how many to run, so the list can be as long
# as you like without changing the runtime footprint.

build_tiers() {
TIER1=(
  "Show me all failed logins for user ${BRUTE_TARGET}."
  "How many file_download events occurred from IP ${BRUTE_IP}?"
  "List all login events for user ${EXFIL_USER}."
  "What events were recorded from IP ${BRUTE_IP2}?"
  "Show me every privilege escalation event in the logs."
  "How many distinct users logged in successfully?"
  "List all file_access events involving engineering resources."
  "What is the most recent event in the log store?"
  "How many failed login attempts are in the corpus?"
  "How many total events are in the system?"
  "List all logout events for user ${PRIV_ESC_USER}."
  "Which source IPs generated the most failed login events?"
  "What is the distribution of actions across all log events?"
  "Which users have the highest number of events overall?"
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
  "Which users had more than 3 failed logins followed by a successful login?"
  "Were any sensitive files accessed within 1 hour of a privilege escalation event?"
  "Identify any sessions where a user logged in, escalated privileges, then logged out within 5 minutes."
  "Are there any file_upload events from IPs that had previous failed login attempts?"
)

TIER3=(
  "Did the successful login from ${ATTACKER_SUCCESS_IP} follow a brute-force attempt, and did that user then access sensitive files?"
  "Is there evidence of lateral movement following the privilege escalation events in the logs?"
  "Was the data exfiltration caused by an account that was first compromised via brute-force?"
  "Did the attacker from IP ${BRUTE_IP2} pivot to internal systems after the initial successful login?"
  "Is there a causal chain linking the failed logins to the privilege escalation and subsequent file access?"
  "Did any user escalate privileges and then access files outside their normal activity pattern?"
  "Was the account ${BRUTE_TARGET} involved in any multi-stage attack sequence across the full log history?"
  "Can you trace the full attack chain starting from the first brute-force login attempt and ending at data exfiltration?"
  "Did the suspicious activity from ${BRUTE_IP2} correlate with any internal lateral movement or privilege abuse?"
  "Is there evidence that a compromised insider account was used to facilitate external access by ${BRUTE_IP}?"
  "Can you link any successful logins from external IPs to subsequent file downloads in the same session?"
  "Correlate the timing of all failed logins, successful logins, privilege escalations, and file downloads to identify a complete attack narrative."
)
} # end build_tiers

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

section "Entity Discovery"
discover_entities
build_tiers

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
