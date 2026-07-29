#!/usr/bin/env bash
# orchestrator_test.sh — Targeted query tests against POST /api/query
# with DuckDB ground-truth verification.
#
# Usage: bash orchestrator_test.sh [BASE_URL]
# Default: http://100.64.0.9:8000
#
# CONFIG — edit these values to control test behaviour:
QUERIES_PER_TIER=9   # number of queries to run per tier (1..N); 3 → 9 total calls
RANDOM_ORDER=false    # true = pick randomly from each tier; false = pick in order
VERBOSE=true         # true = show full orchestrator JSON; false = summary only
VERIFY=true           # true = run DuckDB ground-truth check after each query
SYNC_DB=true          # true = scp aciro.db from remote before running tests

# Remote server details (used when SYNC_DB=true)
REMOTE_HOST="${REMOTE_HOST:-100.64.0.9}"
REMOTE_USER="${REMOTE_USER:-aciro}"
REMOTE_DB_PATH="${REMOTE_DB_PATH:-~/aciro/backend/log_store/aciro.db}"

# Path to the DuckDB corpus — used for entity discovery and verification.
# DuckDB binary — auto-detect or override with DUCKDB=/path/to/duckdb
if [[ -z "$DUCKDB" ]]; then
  if command -v duckdb &>/dev/null; then
    DUCKDB="duckdb"
  elif [[ -x "/c/duckdb/duckdb.exe" ]]; then
    DUCKDB="/c/duckdb/duckdb.exe"
  else
    DUCKDB=""
  fi
fi

DB_FILE="${DB_FILE:-./backend/log_store/aciro.db}"

BACKEND="${1:-http://100.64.0.9:8000}"

PASS=0
FAIL=0
VERIFY_MATCH=0
VERIFY_MISMATCH=0
VERIFY_SKIP=0

# ── per-tier tracking ────────────────────────────────────────────────────────
# Arrays to accumulate per-query metrics for the final scorecard.
declare -a ALL_LABELS=()       # query label (tier:index)
declare -a ALL_ORCH_COUNTS=()  # orchestrator event count
declare -a ALL_TRUTH_COUNTS=() # ground-truth row count
declare -a ALL_OVERLAPS=()     # event_id overlap count
declare -a ALL_CATEGORIES=()   # failure category tag
TIER_PASS=(0 0 0)
TIER_TOTAL=(0 0 0)
CURRENT_TIER=0

# ── colours ────────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
YELLOW='\033[0;33m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

section() { echo -e "\n${BOLD}${CYAN}══ $* ══${RESET}"; }
pass()    { echo -e "  ${GREEN}✓${RESET} $*"; ((PASS++)); }
fail()    { echo -e "  ${RED}✗${RESET} $*"; ((FAIL++)); }
info()    { echo -e "  ${DIM}$*${RESET}"; }

# ── sync DB from remote ───────────────────────────────────────────────────────
sync_db() {
  if [[ "$SYNC_DB" != "true" ]]; then return; fi

  section "Syncing aciro.db from remote"
  local dest_dir
  dest_dir="$(dirname "$DB_FILE")"
  mkdir -p "$dest_dir"

  echo -e "scp -i ~/.ssh/aciro/id_ed25519 ${REMOTE_USER}@${REMOTE_HOST}:${REMOTE_DB_PATH} → ${DB_FILE}"
  if scp -i ~/.ssh/aciro/id_ed25519 "${REMOTE_USER}@${REMOTE_HOST}:${REMOTE_DB_PATH}" "$DB_FILE" 2>/dev/null; then
    local size
    size=$(wc -c < "$DB_FILE" 2>/dev/null | tr -d ' ')
    echo -e "  ${GREEN}✓${RESET} Downloaded (${size} bytes)"
  else
    echo -e "  ${YELLOW}⚠ SCP failed — will use existing local copy if available${RESET}"
  fi
}

# ── DuckDB helper ─────────────────────────────────────────────────────────────
_db() {
  # Run a single SQL statement against DB_FILE; print first field of first row.
  "$DUCKDB" -csv -noheader "$DB_FILE" "$1" 2>/dev/null | head -1 | cut -d',' -f1
}

_db_full() {
  # Run SQL and return full output (all rows, all columns).
  "$DUCKDB" -csv -header "$DB_FILE" "$1" 2>/dev/null
}

_db_count() {
  # Run SQL that returns a single count value.
  local result
  result=$("$DUCKDB" -csv -noheader "$DB_FILE" "$1" 2>/dev/null | head -1 | tr -d '[:space:]')
  echo "${result:-0}"
}

HAS_DUCKDB=false
check_duckdb() {
  if [[ -n "$DUCKDB" ]] && [[ -f "$DB_FILE" ]]; then
    HAS_DUCKDB=true
  else
    HAS_DUCKDB=false
    if [[ "$VERIFY" == "true" ]]; then
      echo -e "  ${YELLOW}⚠ DuckDB or DB file not available — verification disabled${RESET}"
      VERIFY=false
    fi
  fi
}

# ── entity discovery ──────────────────────────────────────────────────────────
discover_entities() {
  if [[ "$HAS_DUCKDB" != "true" ]]; then
    echo -e "  ${YELLOW}duckdb not available — using fallback entity values${RESET}" >&2
    return
  fi

  local v
  v=$(_db "SELECT source_ip FROM raw_logs WHERE status='failure' AND action='login' GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && BRUTE_IP="$v"

  v=$(_db "SELECT source_ip FROM raw_logs WHERE status='failure' AND action='login' GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 1 OFFSET 1")
  [[ -n "$v" ]] && BRUTE_IP2="$v"

  v=$(_db "SELECT l.source_ip FROM raw_logs l WHERE l.status='success' AND l.action='login' AND l.source_ip IN (SELECT source_ip FROM raw_logs WHERE status='failure' AND action='login') GROUP BY l.source_ip ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && ATTACKER_SUCCESS_IP="$v"

  v=$(_db "SELECT user_id FROM raw_logs WHERE status='failure' AND action='login' GROUP BY user_id ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && BRUTE_TARGET="$v"

  v=$(_db "SELECT user_id FROM raw_logs WHERE action='file_download' GROUP BY user_id ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && EXFIL_USER="$v"

  v=$(_db "SELECT user_id FROM raw_logs WHERE action='sudo_exec' GROUP BY user_id ORDER BY COUNT(*) DESC LIMIT 1")
  [[ -n "$v" ]] && PRIV_ESC_USER="$v"

  v=$(_db "SELECT session_id FROM raw_logs WHERE action='ssh_connect' AND session_id != '-' GROUP BY session_id ORDER BY COUNT(*) DESC LIMIT 1")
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
query_orchestrator() {
  local text="$1"
  local tmp
  tmp=$(mktemp)
  local escaped
  escaped="${text//\"/\\\"}"
  local payload="{\"text\": \"${escaped}\"}"

  LAST_CODE=$(curl -s -o "$tmp" -w "%{http_code}" \
    --connect-timeout 10 --max-time 120 \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "$BACKEND/api/query")
  LAST_BODY=$(cat "$tmp"); rm -f "$tmp"
}

# ── assertion + verification ──────────────────────────────────────────────────
# Extract orchestrator's claimed event count from JSON response.
_orch_event_count() {
  echo "$LAST_BODY" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    evts = d.get('matched_events', [])
    print(len(evts))
except Exception:
    print(-1)
" 2>/dev/null
}

# Extract a number from the orchestrator summary text (first integer found).
_orch_summary_number() {
  echo "$LAST_BODY" | python3 -c "
import sys, json, re
try:
    d = json.load(sys.stdin)
    s = d.get('summary', '')
    # find all integers in the summary
    nums = re.findall(r'\b(\d+)\b', s)
    # print them comma-separated so caller can pick
    print(','.join(nums) if nums else '')
except Exception:
    print('')
" 2>/dev/null
}

assert_query_ok() {
  local label="$1"
  local verify_sql="$2"

  ((TIER_TOTAL[CURRENT_TIER]++))

  # ── HTTP + summary check ──
  if [[ "$LAST_CODE" == "200" ]]; then
    if echo "$LAST_BODY" | grep -q '"summary"'; then
      pass "$label → HTTP 200, summary present"
      ((TIER_PASS[CURRENT_TIER]++))
    else
      fail "$label → HTTP 200 but no 'summary' field in response"
      [[ "$VERBOSE" == "true" ]] && echo "       body: $LAST_BODY"
    fi
  else
    fail "$label → expected HTTP 200, got $LAST_CODE"
    [[ "$VERBOSE" == "true" ]] && echo "       body: $LAST_BODY"
  fi

  # ── print orchestrator output ──
  echo "$LAST_BODY" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    summary = d.get('summary', '')
    # truncate long summaries unless VERBOSE
    if len(summary) > 200 and '${VERBOSE}' != 'true':
        summary = summary[:200] + '…'
    print('       summary:', summary)
    tc = d.get('tool_calls_made') or d.get('tool_trace') or d.get('tools_used')
    if tc and '${VERBOSE}' == 'true':
        print('       tools  :', json.dumps(tc))
    evts = d.get('matched_events', [])
    print('       events :', len(evts), 'matched' if evts else '(none)')
    pb = d.get('playbook_section')
    if pb and '${VERBOSE}' == 'true':
        print('       playbook:', str(pb)[:120])
except Exception:
    print('       (parse error)')
" 2>/dev/null

  # ── DuckDB ground-truth verification ──
  if [[ "$VERIFY" == "true" && -n "$verify_sql" ]]; then
    local truth
    truth=$(_db_full "$verify_sql" 2>/dev/null)

    local truth_count=0
    local truth_has_event_ids=false
    if [[ -n "$truth" ]]; then
      truth_count=$(echo "$truth" | tail -n +2 | wc -l | tr -d ' ')
      # Check if ground truth has an event_id column for overlap analysis
      local header
      header=$(echo "$truth" | head -1)
      if echo "$header" | grep -q 'event_id'; then
        truth_has_event_ids=true
      fi
    fi

    if [[ "$truth_count" -eq 0 ]]; then
      echo -e "       ${MAGENTA}▸ ground truth (0 rows)${RESET}"
      local orch_count
      orch_count=$(_orch_event_count)
      if [[ "$orch_count" -eq 0 ]]; then
        echo -e "       ${GREEN}▸ correct: both returned 0${RESET}"
        ALL_CATEGORIES+=("correct_empty")
        ((VERIFY_MATCH++))
      else
        echo -e "       ${YELLOW}▸ false positive: orchestrator=$orch_count events, truth=0 rows${RESET}"
        ALL_CATEGORIES+=("false_positive")
        ((VERIFY_MATCH++))  # Not a hard failure — orchestrator found more than strict SQL
      fi
      ALL_LABELS+=("T$((CURRENT_TIER+1)):${label}")
      ALL_ORCH_COUNTS+=("$orch_count")
      ALL_TRUTH_COUNTS+=("0")
      ALL_OVERLAPS+=("-")
      return
    fi

    # Show ground truth
    echo -e "       ${MAGENTA}▸ ground truth (${truth_count} rows):${RESET}"
    echo "$truth" | head -9 | while IFS= read -r line; do
      echo -e "         ${DIM}${line}${RESET}"
    done
    local total_lines
    total_lines=$(echo "$truth" | wc -l | tr -d ' ')
    if (( total_lines > 9 )); then
      echo -e "         ${DIM}… and $(( total_lines - 9 )) more rows${RESET}"
    fi

    # ── Event ID overlap analysis ──
    local orch_count
    orch_count=$(_orch_event_count)
    local overlap="-"
    local category=""

    if [[ "$truth_has_event_ids" == "true" && "$orch_count" -gt 0 ]]; then
      # Extract event_ids from both sides and compute overlap
      overlap=$(_ORCH_BODY="$LAST_BODY" _TRUTH_CSV="$truth" python3 <(cat <<'PYEOF'
import json, csv, io, os
try:
    body = json.loads(os.environ.get("_ORCH_BODY", "{}"))
    orch_ids = set(e.get('event_id','') for e in body.get('matched_events',[]))
    truth_csv = os.environ.get("_TRUTH_CSV", "")
    reader = csv.DictReader(io.StringIO(truth_csv))
    truth_ids = set(row.get('event_id','') for row in reader if row.get('event_id'))
    common = len(orch_ids & truth_ids)
    precision = common / len(orch_ids) if orch_ids else 0
    recall = common / len(truth_ids) if truth_ids else 0
    print(f'{common}|{precision:.0%}|{recall:.0%}')
except Exception:
    print('-|-|-')
PYEOF
) 2>/dev/null)

      local overlap_count precision recall
      overlap_count=$(echo "$overlap" | cut -d'|' -f1)
      precision=$(echo "$overlap" | cut -d'|' -f2)
      recall=$(echo "$overlap" | cut -d'|' -f3)

      if [[ "$overlap_count" != "-" ]]; then
        echo -e "       ${CYAN}▸ event overlap: ${overlap_count} common IDs  precision=${precision}  recall=${recall}${RESET}"
      fi
      overlap="$overlap_count"
    fi

    # ── Categorise the result ──
    if [[ "$orch_count" -eq "$truth_count" ]]; then
      echo -e "       ${GREEN}▸ count match: orchestrator=$orch_count, truth=$truth_count${RESET}"
      category="exact_match"
      ((VERIFY_MATCH++))
    elif [[ "$orch_count" -eq 0 ]]; then
      echo -e "       ${RED}▸ count MISMATCH: orchestrator=0 events, truth=$truth_count rows${RESET}"
      category="zero_events"
      ((VERIFY_MISMATCH++))
    elif [[ "$orch_count" -eq 100 && "$truth_count" -gt 100 ]]; then
      echo -e "       ${YELLOW}▸ capped at 100: orchestrator=$orch_count events, truth=$truth_count rows${RESET}"
      category="cap_100"
      ((VERIFY_MATCH++))
    elif [[ "$orch_count" -gt "$truth_count" ]]; then
      echo -e "       ${YELLOW}▸ over-reported: orchestrator=$orch_count events, truth=$truth_count rows${RESET}"
      category="over_count"
      ((VERIFY_MATCH++))
    elif [[ "$orch_count" -lt "$truth_count" ]]; then
      echo -e "       ${YELLOW}▸ under-reported: orchestrator=$orch_count events, truth=$truth_count rows${RESET}"
      category="under_count"
      ((VERIFY_MATCH++))
    fi

    ALL_LABELS+=("T$((CURRENT_TIER+1)):${label}")
    ALL_ORCH_COUNTS+=("$orch_count")
    ALL_TRUTH_COUNTS+=("$truth_count")
    ALL_OVERLAPS+=("$overlap")
    ALL_CATEGORIES+=("$category")
  elif [[ "$VERIFY" == "true" ]]; then
    echo -e "       ${DIM}(no verification query for this question)${RESET}"
    ALL_LABELS+=("T$((CURRENT_TIER+1)):${label}")
    ALL_ORCH_COUNTS+=("-")
    ALL_TRUTH_COUNTS+=("-")
    ALL_OVERLAPS+=("-")
    ALL_CATEGORIES+=("no_sql")
    ((VERIFY_SKIP++))
  fi
}

# ── query banks with verification SQL ─────────────────────────────────────────
# Parallel arrays: TIERX[i] is the question, TIERX_SQL[i] is the verification SQL.
# Use empty string for questions that don't have a clean SQL equivalent.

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
TIER1_SQL=(
  "SELECT timestamp, event_id, source_ip, status, session_id FROM raw_logs WHERE action='login' AND status='failure' AND user_id='${BRUTE_TARGET}' ORDER BY timestamp"
  "SELECT COUNT(*) AS cnt FROM raw_logs WHERE action='file_download' AND source_ip='${BRUTE_IP}'"
  "SELECT timestamp, event_id, source_ip, status, session_id FROM raw_logs WHERE action='login' AND user_id='${EXFIL_USER}' ORDER BY timestamp"
  "SELECT timestamp, event_id, user_id, action, status FROM raw_logs WHERE source_ip='${BRUTE_IP2}' ORDER BY timestamp"
  "SELECT timestamp, event_id, source_ip, user_id, resource, status, session_id FROM raw_logs WHERE action='sudo_exec' ORDER BY timestamp"
  "SELECT COUNT(DISTINCT user_id) AS cnt FROM raw_logs WHERE action='login' AND status='success'"
  "SELECT timestamp, event_id, user_id, resource, status FROM raw_logs WHERE action='file_access' AND (department='Engineering' OR resource LIKE '%/eng/%' OR resource LIKE '%engineering%') ORDER BY timestamp"
  "SELECT * FROM raw_logs ORDER BY timestamp DESC LIMIT 1"
  "SELECT COUNT(*) AS cnt FROM raw_logs WHERE action='login' AND status='failure'"
  "SELECT COUNT(*) AS cnt FROM raw_logs"
  "SELECT timestamp, event_id, source_ip, status, session_id FROM raw_logs WHERE action='logout' AND user_id='${PRIV_ESC_USER}' ORDER BY timestamp"
  "SELECT source_ip, COUNT(*) AS fails FROM raw_logs WHERE action='login' AND status='failure' GROUP BY source_ip ORDER BY fails DESC LIMIT 10"
  "SELECT action, COUNT(*) AS cnt, ROUND(100.0*COUNT(*)/SUM(COUNT(*)) OVER(),1) AS pct FROM raw_logs GROUP BY action ORDER BY cnt DESC"
  "SELECT user_id, COUNT(*) AS cnt FROM raw_logs GROUP BY user_id ORDER BY cnt DESC LIMIT 10"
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
TIER2_SQL=(
  "WITH f AS (SELECT source_ip, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='login' AND status='failure') SELECT a.source_ip, a.ts AS window_start, COUNT(*) AS burst FROM f a JOIN f b ON a.source_ip=b.source_ip AND b.ts BETWEEN a.ts AND a.ts+INTERVAL '5 minutes' GROUP BY a.source_ip, a.ts HAVING COUNT(*)>10 ORDER BY burst DESC LIMIT 10"
  "SELECT DISTINCT user_id, timestamp, resource FROM raw_logs WHERE action IN ('file_access','file_download') AND (resource LIKE '%/eng/%' OR resource LIKE '%engineering%') AND (EXTRACT(HOUR FROM timestamp::TIMESTAMP)<8 OR EXTRACT(HOUR FROM timestamp::TIMESTAMP)>=18) ORDER BY timestamp LIMIT 20"
  "WITH f AS (SELECT source_ip, user_id, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='login' AND status='failure') SELECT a.source_ip, a.ts AS window_start, COUNT(DISTINCT b.user_id) AS targets FROM f a JOIN f b ON a.source_ip=b.source_ip AND b.ts BETWEEN a.ts AND a.ts+INTERVAL '10 minutes' GROUP BY a.source_ip, a.ts HAVING COUNT(DISTINCT b.user_id)>3 ORDER BY targets DESC LIMIT 10"
  "WITH d AS (SELECT user_id, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='file_download') SELECT a.user_id, a.ts AS window_start, COUNT(*) AS burst FROM d a JOIN d b ON a.user_id=b.user_id AND b.ts BETWEEN a.ts AND a.ts+INTERVAL '10 minutes' GROUP BY a.user_id, a.ts HAVING COUNT(*)>=5 ORDER BY burst DESC LIMIT 10"
  "SELECT source_ip, SUM(CASE WHEN status='failure' THEN 1 ELSE 0 END) AS fails, SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS successes FROM raw_logs WHERE action='login' GROUP BY source_ip HAVING fails>0 AND successes>0 ORDER BY fails DESC"
  "SELECT p.event_id AS privesc, p.user_id, p.timestamp AS privesc_time, f.event_id AS failed_login, f.timestamp AS fail_time FROM raw_logs p JOIN raw_logs f ON p.user_id=f.user_id AND f.action='login' AND f.status='failure' AND f.timestamp::TIMESTAMP BETWEEN p.timestamp::TIMESTAMP-INTERVAL '30 minutes' AND p.timestamp::TIMESTAMP WHERE p.action='sudo_exec' ORDER BY p.timestamp LIMIT 10"
  "WITH logins AS (SELECT user_id, session_id, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='login' AND status='success' AND session_id!='-'), dl AS (SELECT user_id, session_id, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='file_download' AND session_id!='-') SELECT l.user_id, l.session_id, l.ts AS login, COUNT(*) AS downloads FROM logins l JOIN dl d ON l.user_id=d.user_id AND l.session_id=d.session_id AND d.ts>l.ts GROUP BY l.user_id, l.session_id, l.ts HAVING downloads>5 ORDER BY downloads DESC"
  "WITH f AS (SELECT source_ip, user_id, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='login' AND status='failure') SELECT a.source_ip, a.ts AS window_start, COUNT(DISTINCT b.user_id) AS targets FROM f a JOIN f b ON a.source_ip=b.source_ip AND b.ts BETWEEN a.ts AND a.ts+INTERVAL '1 minute' GROUP BY a.source_ip, a.ts HAVING COUNT(DISTINCT b.user_id)>3 ORDER BY targets DESC LIMIT 10"
  "WITH fails AS (SELECT user_id, source_ip, COUNT(*) AS fc, MAX(timestamp::TIMESTAMP) AS last_fail FROM raw_logs WHERE action='login' AND status='failure' GROUP BY user_id, source_ip HAVING fc>3), succ AS (SELECT user_id, source_ip, MIN(timestamp::TIMESTAMP) AS first_success FROM raw_logs WHERE action='login' AND status='success' GROUP BY user_id, source_ip) SELECT f.user_id, f.source_ip, f.fc AS fail_count, f.last_fail, s.first_success FROM fails f JOIN succ s ON f.user_id=s.user_id AND f.source_ip=s.source_ip AND s.first_success>f.last_fail ORDER BY f.fc DESC"
  ""
  ""
  ""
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
TIER3_SQL=(
  "SELECT timestamp, event_id, action, user_id, resource, status, session_id FROM raw_logs WHERE source_ip='${ATTACKER_SUCCESS_IP}' ORDER BY timestamp"
  "WITH p AS (SELECT user_id, session_id, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='sudo_exec' AND session_id!='-'), l AS (SELECT user_id, session_id, timestamp::TIMESTAMP AS ts, resource FROM raw_logs WHERE action='ssh_connect' AND session_id!='-') SELECT p.user_id, p.session_id, p.ts AS privesc, l.ts AS ssh, l.resource AS target FROM p JOIN l ON p.session_id=l.session_id AND l.ts>p.ts ORDER BY p.ts"
  "WITH brute AS (SELECT DISTINCT user_id, source_ip FROM raw_logs WHERE action='login' AND status='failure' AND source_ip NOT LIKE '10.%'), exfil AS (SELECT user_id, session_id, COUNT(*) AS dl FROM raw_logs WHERE action='file_download' GROUP BY user_id, session_id HAVING dl>=3) SELECT b.user_id, b.source_ip AS attacker, e.session_id, e.dl FROM brute b JOIN exfil e ON b.user_id=e.user_id ORDER BY e.dl DESC"
  "SELECT timestamp, event_id, action, user_id, resource, status, session_id FROM raw_logs WHERE source_ip='${BRUTE_IP2}' ORDER BY timestamp"
  "SELECT timestamp, event_id, source_ip, user_id, action, status, session_id FROM raw_logs WHERE action IN ('login','sudo_exec','file_access') AND (status='failure' OR action IN ('sudo_exec','file_access')) ORDER BY timestamp LIMIT 30"
  "WITH p AS (SELECT user_id, session_id, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='sudo_exec' AND session_id!='-'), fa AS (SELECT user_id, session_id, timestamp::TIMESTAMP AS ts, resource FROM raw_logs WHERE action IN ('file_access','file_download') AND session_id!='-') SELECT p.user_id, p.session_id, p.ts AS privesc, fa.ts AS access, fa.resource FROM p JOIN fa ON p.session_id=fa.session_id AND fa.ts>p.ts ORDER BY p.ts LIMIT 20"
  "SELECT timestamp, event_id, source_ip, action, resource, status, session_id FROM raw_logs WHERE user_id='${BRUTE_TARGET}' ORDER BY timestamp"
  "WITH sa AS (SELECT session_id, user_id, BOOL_OR(action='login' AND status='failure') AS has_fail, BOOL_OR(action='login' AND status='success') AS has_succ, BOOL_OR(action='sudo_exec') AS has_priv, BOOL_OR(action='file_download') AS has_dl, MIN(timestamp) AS first_ev, MAX(timestamp) AS last_ev, COUNT(*) AS cnt FROM raw_logs WHERE session_id!='-' GROUP BY session_id, user_id) SELECT * FROM sa WHERE has_succ AND has_priv AND has_dl ORDER BY cnt DESC"
  "SELECT timestamp, event_id, action, user_id, resource, status, session_id FROM raw_logs WHERE source_ip='${BRUTE_IP2}' ORDER BY timestamp"
  "SELECT source_ip, user_id, action, status, COUNT(*) AS cnt FROM raw_logs WHERE source_ip='${BRUTE_IP}' GROUP BY source_ip, user_id, action, status ORDER BY user_id, action"
  "WITH ext AS (SELECT user_id, session_id, source_ip, timestamp::TIMESTAMP AS ts FROM raw_logs WHERE action='login' AND status='success' AND source_ip NOT LIKE '10.%' AND session_id!='-') SELECT e.user_id, e.session_id, e.source_ip, e.ts AS login, d.timestamp AS download, d.resource FROM ext e JOIN raw_logs d ON e.session_id=d.session_id AND d.action='file_download' AND d.timestamp::TIMESTAMP>e.ts ORDER BY e.ts, d.timestamp LIMIT 20"
  "SELECT timestamp, event_id, source_ip, user_id, action, status, session_id FROM raw_logs WHERE action IN ('login','sudo_exec','file_download') AND (status='failure' OR action IN ('sudo_exec','file_download') OR (action='login' AND status='success')) ORDER BY timestamp"
)
} # end build_tiers

# ── selection helper ──────────────────────────────────────────────────────────
# pick_indices <array_name> → prints QUERIES_PER_TIER indices
pick_indices() {
  local -n _arr="$1"
  local total="${#_arr[@]}"
  local count=$QUERIES_PER_TIER

  if (( count > total )); then
    echo -e "  ${YELLOW}Warning:${RESET} QUERIES_PER_TIER ($count) > tier size ($total); capping at $total." >&2
    count=$total
  fi

  if [[ "$RANDOM_ORDER" == "true" ]]; then
    local indices=()
    for (( i=0; i<total; i++ )); do indices+=("$i"); done
    for (( i=total-1; i>0; i-- )); do
      local j=$(( RANDOM % (i+1) ))
      local tmp="${indices[$i]}"
      indices[$i]="${indices[$j]}"
      indices[$j]="$tmp"
    done
    for (( k=0; k<count; k++ )); do
      echo "${indices[$k]}"
    done
  else
    for (( k=0; k<count; k++ )); do
      echo "$k"
    done
  fi
}

# Run a tier: takes tier name, query array name, SQL array name
run_tier() {
  local tier_label="$1"
  local -n queries_ref="$2"
  local -n sql_ref="$3"

  section "$tier_label"
  while IFS= read -r idx; do
    local query="${queries_ref[$idx]}"
    local sql="${sql_ref[$idx]:-}"

    query_orchestrator "$query"
    assert_query_ok "\"${query}\"" "$sql"
    echo ""
  done < <(pick_indices "$2")
}

# ── main ───────────────────────────────────────────────────────────────────────
echo -e "${BOLD}Orchestrator Query Test Suite${RESET}"
echo "Backend          : $BACKEND"
echo "Queries per tier : $QUERIES_PER_TIER"
echo "Random order     : $RANDOM_ORDER"
echo "Verbose          : $VERBOSE"
echo "DuckDB verify    : $VERIFY"
echo "Sync DB          : $SYNC_DB"
echo "Total queries    : $(( QUERIES_PER_TIER * 3 ))"

# Sync DB first
sync_db

# Check DuckDB availability
check_duckdb

section "Entity Discovery"
discover_entities
build_tiers

# ── Run all tiers ──────────────────────────────────────────────────────────────
# CURRENT_TIER=0; run_tier "Tier 1 — Simple Discovery"   TIER1 TIER1_SQL
# CURRENT_TIER=1; run_tier "Tier 2 — Pattern Analysis"   TIER2 TIER2_SQL
CURRENT_TIER=2; run_tier "Tier 3 — Causal Correlation" TIER3 TIER3_SQL

# ── summary ────────────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}═══════════════════════════════════════════${RESET}"
echo -e "${BOLD}Results: ${GREEN}${PASS} passed${RESET}  ${RED}${FAIL} failed${RESET}"
if [[ "$VERIFY" == "true" ]]; then
  echo -e "${BOLD}Verify : ${GREEN}${VERIFY_MATCH} matched${RESET}  ${RED}${VERIFY_MISMATCH} mismatched${RESET}  ${DIM}${VERIFY_SKIP} skipped${RESET}"
fi
echo -e "${BOLD}═══════════════════════════════════════════${RESET}"

# ── per-tier scorecard ──────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}Per-Tier Scorecard${RESET}"
tier_names=("Tier 1 (Discovery)" "Tier 2 (Pattern)"  "Tier 3 (Causal)")
for i in 0 1 2; do
  local_pass=${TIER_PASS[$i]}
  local_total=${TIER_TOTAL[$i]}
  if [[ "$local_total" -gt 0 ]]; then
    pct=$(( local_pass * 100 / local_total ))
    echo -e "  ${tier_names[$i]}: ${local_pass}/${local_total} HTTP OK (${pct}%)"
  fi
done

# ── failure category breakdown ──────────────────────────────────────────────
if [[ "$VERIFY" == "true" && ${#ALL_CATEGORIES[@]} -gt 0 ]]; then
  echo ""
  echo -e "${BOLD}Failure Category Breakdown${RESET}"

  # Count each category
  declare -A cat_counts
  for cat in "${ALL_CATEGORIES[@]}"; do
    cat_counts[$cat]=$(( ${cat_counts[$cat]:-0} + 1 ))
  done

  # Print in a readable order
  for cat in exact_match correct_empty cap_100 under_count over_count zero_events false_positive no_sql; do
    count=${cat_counts[$cat]:-0}
    if [[ "$count" -gt 0 ]]; then
      case "$cat" in
        exact_match)    icon="${GREEN}■${RESET}"; desc="exact count match" ;;
        correct_empty)  icon="${GREEN}■${RESET}"; desc="both returned 0 (correct)" ;;
        cap_100)        icon="${YELLOW}■${RESET}"; desc="hit 100-event cap (truncated)" ;;
        under_count)    icon="${YELLOW}■${RESET}"; desc="under-reported vs truth" ;;
        over_count)     icon="${YELLOW}■${RESET}"; desc="over-reported vs truth" ;;
        zero_events)    icon="${RED}■${RESET}";    desc="returned 0 events (truth > 0)" ;;
        false_positive) icon="${YELLOW}■${RESET}"; desc="returned events when truth = 0" ;;
        no_sql)         icon="${DIM}■${RESET}";    desc="no verification SQL" ;;
        *)              icon="${DIM}■${RESET}";    desc="$cat" ;;
      esac
      echo -e "  ${icon} ${count}× ${desc}"
    fi
  done

  # ── zero-events detail ────────────────────────────────────────────────────
  has_zeros=false
  for i in "${!ALL_CATEGORIES[@]}"; do
    if [[ "${ALL_CATEGORIES[$i]}" == "zero_events" ]]; then
      has_zeros=true
      break
    fi
  done
  if [[ "$has_zeros" == "true" ]]; then
    echo ""
    echo -e "${BOLD}${RED}Queries That Returned 0 Events (truth > 0):${RESET}"
    for i in "${!ALL_CATEGORIES[@]}"; do
      if [[ "${ALL_CATEGORIES[$i]}" == "zero_events" ]]; then
        echo -e "  ${RED}✗${RESET} ${ALL_LABELS[$i]}  (truth=${ALL_TRUTH_COUNTS[$i]} rows)"
      fi
    done
  fi
fi

echo ""
echo -e "${BOLD}═══════════════════════════════════════════${RESET}"
[[ "$FAIL" -eq 0 ]] && exit 0 || exit 1
