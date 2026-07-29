-- ============================================================================
-- duckdb_queries.sql — Ground-truth verification queries for aciro.db
-- Usage:  duckdb backend/log_store/aciro.db < duckdb_queries.sql
--    or:  duckdb backend/log_store/aciro.db   (then paste individual queries)
--
-- Table: raw_logs  (all columns VARCHAR)
-- Columns: timestamp, event_id, source_ip, user_id, department, seniority,
--          action, resource, status, session_id
-- ============================================================================

-- ╔══════════════════════════════════════════════════════════════════════════════╗
-- ║  0. CORPUS OVERVIEW                                                        ║
-- ╚══════════════════════════════════════════════════════════════════════════════╝

-- Total event count
SELECT COUNT(*) AS total_events FROM raw_logs;

-- Attack vs benign event counts
SELECT
    CASE WHEN event_id LIKE 'ATK-%' THEN 'attack' ELSE 'benign' END AS event_type,
    COUNT(*) AS cnt
FROM raw_logs
GROUP BY 1;

-- Date range of corpus
SELECT
    MIN(timestamp) AS earliest,
    MAX(timestamp) AS latest
FROM raw_logs;

-- Action distribution
SELECT action, COUNT(*) AS cnt
FROM raw_logs
GROUP BY action
ORDER BY cnt DESC;

-- Status distribution
SELECT status, COUNT(*) AS cnt
FROM raw_logs
GROUP BY status
ORDER BY cnt DESC;

-- Department distribution
SELECT department, COUNT(*) AS cnt
FROM raw_logs
GROUP BY department
ORDER BY cnt DESC;

-- Seniority distribution
SELECT seniority, COUNT(*) AS cnt
FROM raw_logs
GROUP BY seniority
ORDER BY cnt DESC;

-- Distinct entity counts
SELECT
    COUNT(DISTINCT source_ip)  AS unique_ips,
    COUNT(DISTINCT user_id)    AS unique_users,
    COUNT(DISTINCT session_id) AS unique_sessions
FROM raw_logs;

-- ╔══════════════════════════════════════════════════════════════════════════════╗
-- ║  1. TIER 1 — SIMPLE DISCOVERY  (verify orchestrator single-filter queries) ║
-- ╚══════════════════════════════════════════════════════════════════════════════╝

-- "Show me all failed logins for user X"
SELECT COUNT(*) AS failed_logins
FROM raw_logs
WHERE action = 'login' AND status = 'failure'
  AND user_id = 'u0012_fin';   -- replace with actual BRUTE_TARGET

-- "How many file_download events occurred from IP X?"
SELECT COUNT(*) AS downloads
FROM raw_logs
WHERE action = 'file_download'
  AND source_ip = '192.0.2.10';  -- replace with actual BRUTE_IP

-- "List all login events for user X"
SELECT timestamp, event_id, source_ip, status, session_id
FROM raw_logs
WHERE action = 'login'
  AND user_id = 'u0099_eng'     -- replace with actual EXFIL_USER
ORDER BY timestamp;

-- "Show me every privilege escalation event"
SELECT timestamp, event_id, source_ip, user_id, resource, status, session_id
FROM raw_logs
WHERE action = 'sudo_exec'
ORDER BY timestamp;

-- "How many distinct users logged in successfully?"
SELECT COUNT(DISTINCT user_id) AS unique_successful_users
FROM raw_logs
WHERE action = 'login' AND status = 'success';

-- "List all file_access events involving engineering resources"
SELECT timestamp, event_id, user_id, resource, status
FROM raw_logs
WHERE action = 'file_access'
  AND (department = 'Engineering' OR resource LIKE '%/eng/%' OR resource LIKE '%engineering%')
ORDER BY timestamp;

-- "What is the most recent event in the log store?"
SELECT *
FROM raw_logs
ORDER BY timestamp DESC
LIMIT 1;

-- "How many failed login attempts are in the corpus?"
SELECT COUNT(*) AS total_failed_logins
FROM raw_logs
WHERE action = 'login' AND status = 'failure';

-- "How many total events are in the system?"
SELECT COUNT(*) AS total FROM raw_logs;

-- "Which source IPs generated the most failed login events?"
SELECT source_ip, COUNT(*) AS fails
FROM raw_logs
WHERE action = 'login' AND status = 'failure'
GROUP BY source_ip
ORDER BY fails DESC
LIMIT 10;

-- "What is the distribution of actions across all log events?"
SELECT action, COUNT(*) AS cnt,
       ROUND(100.0 * COUNT(*) / SUM(COUNT(*)) OVER (), 1) AS pct
FROM raw_logs
GROUP BY action
ORDER BY cnt DESC;

-- "Which users have the highest number of events overall?"
SELECT user_id, COUNT(*) AS cnt
FROM raw_logs
GROUP BY user_id
ORDER BY cnt DESC
LIMIT 10;


-- ╔══════════════════════════════════════════════════════════════════════════════╗
-- ║  2. TIER 2 — PATTERN ANALYSIS  (windowed / multi-condition queries)        ║
-- ╚══════════════════════════════════════════════════════════════════════════════╝

-- "More than 10 failed logins from the same IP within any 5-minute window?"
-- Strategy: self-join on the same IP, count events within 5min of each anchor.
WITH failed AS (
    SELECT source_ip, timestamp::TIMESTAMP AS ts
    FROM raw_logs
    WHERE action = 'login' AND status = 'failure'
)
SELECT a.source_ip,
       a.ts AS window_start,
       COUNT(*) AS burst_count
FROM failed a
JOIN failed b
  ON a.source_ip = b.source_ip
 AND b.ts BETWEEN a.ts AND a.ts + INTERVAL '5 minutes'
GROUP BY a.source_ip, a.ts
HAVING COUNT(*) > 10
ORDER BY burst_count DESC
LIMIT 20;

-- "Which users accessed engineering files outside of business hours?"
-- Business hours: 08:00–17:59 local (timestamps are UTC; adjust if needed)
SELECT DISTINCT user_id, timestamp, resource
FROM raw_logs
WHERE action IN ('file_access', 'file_download')
  AND (resource LIKE '%/eng/%' OR resource LIKE '%engineering%')
  AND (EXTRACT(HOUR FROM timestamp::TIMESTAMP) < 8
       OR EXTRACT(HOUR FROM timestamp::TIMESTAMP) >= 18)
ORDER BY timestamp;

-- "Did any single IP attempt logins against >3 users within 10 minutes?"
WITH logins AS (
    SELECT source_ip, user_id, timestamp::TIMESTAMP AS ts
    FROM raw_logs
    WHERE action = 'login' AND status = 'failure'
)
SELECT a.source_ip,
       a.ts AS window_start,
       COUNT(DISTINCT b.user_id) AS targets
FROM logins a
JOIN logins b
  ON a.source_ip = b.source_ip
 AND b.ts BETWEEN a.ts AND a.ts + INTERVAL '10 minutes'
GROUP BY a.source_ip, a.ts
HAVING COUNT(DISTINCT b.user_id) > 3
ORDER BY targets DESC
LIMIT 20;

-- "Repeated file_download events from the same user within 10 minutes?"
WITH dl AS (
    SELECT user_id, timestamp::TIMESTAMP AS ts
    FROM raw_logs
    WHERE action = 'file_download'
)
SELECT a.user_id,
       a.ts AS window_start,
       COUNT(*) AS burst
FROM dl a
JOIN dl b
  ON a.user_id = b.user_id
 AND b.ts BETWEEN a.ts AND a.ts + INTERVAL '10 minutes'
GROUP BY a.user_id, a.ts
HAVING COUNT(*) >= 5
ORDER BY burst DESC
LIMIT 20;

-- "Which IPs appear in both failed AND successful logins?"
SELECT source_ip,
       SUM(CASE WHEN status='failure' THEN 1 ELSE 0 END) AS fails,
       SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS successes
FROM raw_logs
WHERE action = 'login'
GROUP BY source_ip
HAVING fails > 0 AND successes > 0
ORDER BY fails DESC;

-- "Privilege escalation preceded by a failed login within 30 minutes?"
SELECT p.event_id AS privesc_event,
       p.user_id,
       p.timestamp AS privesc_time,
       f.event_id AS failed_login_event,
       f.timestamp AS failed_login_time
FROM raw_logs p
JOIN raw_logs f
  ON p.user_id = f.user_id
 AND f.action = 'login' AND f.status = 'failure'
 AND f.timestamp::TIMESTAMP BETWEEN p.timestamp::TIMESTAMP - INTERVAL '30 minutes'
                                 AND p.timestamp::TIMESTAMP
WHERE p.action = 'sudo_exec'
ORDER BY p.timestamp
LIMIT 20;

-- "Users who logged in and immediately downloaded more than 5 files"
-- (same session, downloads after login)
WITH logins AS (
    SELECT user_id, session_id, timestamp::TIMESTAMP AS login_ts
    FROM raw_logs
    WHERE action = 'login' AND status = 'success'
      AND session_id != '-'
),
downloads AS (
    SELECT user_id, session_id, timestamp::TIMESTAMP AS dl_ts
    FROM raw_logs
    WHERE action = 'file_download'
      AND session_id != '-'
)
SELECT l.user_id, l.session_id, l.login_ts,
       COUNT(*) AS downloads_after_login
FROM logins l
JOIN downloads d
  ON l.user_id = d.user_id
 AND l.session_id = d.session_id
 AND d.dl_ts > l.login_ts
GROUP BY l.user_id, l.session_id, l.login_ts
HAVING downloads_after_login > 5
ORDER BY downloads_after_login DESC;

-- "Users with >3 failed logins followed by a successful login"
WITH fails AS (
    SELECT user_id, source_ip, COUNT(*) AS fail_count,
           MAX(timestamp::TIMESTAMP) AS last_fail
    FROM raw_logs
    WHERE action = 'login' AND status = 'failure'
    GROUP BY user_id, source_ip
    HAVING fail_count > 3
),
successes AS (
    SELECT user_id, source_ip, MIN(timestamp::TIMESTAMP) AS first_success
    FROM raw_logs
    WHERE action = 'login' AND status = 'success'
    GROUP BY user_id, source_ip
)
SELECT f.user_id, f.source_ip, f.fail_count,
       f.last_fail, s.first_success
FROM fails f
JOIN successes s
  ON f.user_id = s.user_id
 AND f.source_ip = s.source_ip
 AND s.first_success > f.last_fail
ORDER BY f.fail_count DESC;


-- ╔══════════════════════════════════════════════════════════════════════════════╗
-- ║  3. TIER 3 — CAUSAL / MULTI-STAGE ATTACK CHAIN QUERIES                    ║
-- ╚══════════════════════════════════════════════════════════════════════════════╝

-- "Full brute-force → login → sensitive access chain from an attacker IP"
-- Shows the complete sequence of events from a single external IP.
SELECT timestamp, event_id, action, user_id, resource, status, session_id
FROM raw_logs
WHERE source_ip = '192.0.2.10'   -- replace with actual ATTACKER_SUCCESS_IP
ORDER BY timestamp;

-- "Lateral movement after privilege escalation"
-- Find sessions with sudo_exec followed by ssh_connect to different hosts.
WITH privesc AS (
    SELECT user_id, session_id, timestamp::TIMESTAMP AS ts
    FROM raw_logs
    WHERE action = 'sudo_exec' AND session_id != '-'
),
lateral AS (
    SELECT user_id, session_id, timestamp::TIMESTAMP AS ts, resource
    FROM raw_logs
    WHERE action = 'ssh_connect' AND session_id != '-'
)
SELECT p.user_id, p.session_id,
       p.ts AS privesc_time,
       l.ts AS ssh_time,
       l.resource AS ssh_target
FROM privesc p
JOIN lateral l
  ON p.session_id = l.session_id
 AND l.ts > p.ts
ORDER BY p.ts;

-- "Data exfiltration from brute-forced accounts"
-- Users who had failed logins from external IPs, then file_download events.
WITH brute AS (
    SELECT DISTINCT user_id, source_ip
    FROM raw_logs
    WHERE action = 'login' AND status = 'failure'
      AND source_ip NOT LIKE '10.%'
),
exfil AS (
    SELECT user_id, session_id, COUNT(*) AS dl_count
    FROM raw_logs
    WHERE action = 'file_download'
    GROUP BY user_id, session_id
    HAVING dl_count >= 3
)
SELECT b.user_id, b.source_ip AS attacker_ip,
       e.session_id, e.dl_count
FROM brute b
JOIN exfil e ON b.user_id = e.user_id
ORDER BY e.dl_count DESC;

-- "Complete attack narrative for a specific user"
-- Every event for BRUTE_TARGET, ordered chronologically.
SELECT timestamp, event_id, source_ip, action, resource, status, session_id
FROM raw_logs
WHERE user_id = 'u0012_fin'   -- replace with actual BRUTE_TARGET
ORDER BY timestamp;

-- "Multi-stage attack: brute-force → success → privesc → file download"
-- Find sessions that contain this full sequence.
WITH session_actions AS (
    SELECT session_id, user_id,
           BOOL_OR(action = 'login' AND status = 'failure')   AS has_fail,
           BOOL_OR(action = 'login' AND status = 'success')   AS has_success,
           BOOL_OR(action = 'sudo_exec')                      AS has_privesc,
           BOOL_OR(action = 'file_download')                   AS has_download,
           MIN(timestamp) AS first_event,
           MAX(timestamp) AS last_event,
           COUNT(*) AS event_count
    FROM raw_logs
    WHERE session_id != '-'
    GROUP BY session_id, user_id
)
SELECT *
FROM session_actions
WHERE has_success AND has_privesc AND has_download
ORDER BY event_count DESC;

-- "Sessions with brute-force entry (failed logins from same IP, then success)"
WITH per_session AS (
    SELECT session_id, source_ip, user_id,
           SUM(CASE WHEN action='login' AND status='failure' THEN 1 ELSE 0 END) AS fails,
           SUM(CASE WHEN action='login' AND status='success' THEN 1 ELSE 0 END) AS successes
    FROM raw_logs
    WHERE action = 'login' AND session_id != '-'
    GROUP BY session_id, source_ip, user_id
)
SELECT * FROM per_session
WHERE fails >= 3 AND successes >= 1
ORDER BY fails DESC;

-- "Correlate ALL failed logins, successes, privescs, and downloads by time"
-- Master timeline of suspicious event types, useful for visual inspection.
SELECT timestamp, event_id, source_ip, user_id, action, status, session_id
FROM raw_logs
WHERE action IN ('login', 'sudo_exec', 'file_download')
  AND (status = 'failure' OR action IN ('sudo_exec', 'file_download')
       OR (action = 'login' AND status = 'success'))
ORDER BY timestamp;

-- "Events from external IPs only (non-10.x.x.x)"
SELECT timestamp, event_id, source_ip, user_id, action, status, session_id
FROM raw_logs
WHERE source_ip NOT LIKE '10.%'
ORDER BY timestamp;

-- "Link successful external logins to subsequent file downloads in same session"
WITH ext_logins AS (
    SELECT user_id, session_id, source_ip, timestamp::TIMESTAMP AS ts
    FROM raw_logs
    WHERE action = 'login' AND status = 'success'
      AND source_ip NOT LIKE '10.%'
      AND session_id != '-'
)
SELECT el.user_id, el.session_id, el.source_ip,
       el.ts AS login_time,
       dl.timestamp AS download_time,
       dl.resource
FROM ext_logins el
JOIN raw_logs dl
  ON el.session_id = dl.session_id
 AND dl.action = 'file_download'
 AND dl.timestamp::TIMESTAMP > el.ts
ORDER BY el.ts, dl.timestamp;


-- ╔══════════════════════════════════════════════════════════════════════════════╗
-- ║  4. ENTITY DISCOVERY  (same as orchestrator_test.sh discover_entities)     ║
-- ╚══════════════════════════════════════════════════════════════════════════════╝

-- Top brute-force source IP
SELECT source_ip, COUNT(*) AS fails
FROM raw_logs
WHERE status = 'failure' AND action = 'login'
GROUP BY source_ip
ORDER BY fails DESC
LIMIT 2;

-- External IP with both failed and successful logins
SELECT l.source_ip, COUNT(*) AS success_count
FROM raw_logs l
WHERE l.status = 'success' AND l.action = 'login'
  AND l.source_ip IN (
      SELECT source_ip FROM raw_logs
      WHERE status = 'failure' AND action = 'login'
  )
GROUP BY l.source_ip
ORDER BY success_count DESC
LIMIT 1;

-- Most-targeted user (failed logins)
SELECT user_id, COUNT(*) AS fails
FROM raw_logs
WHERE status = 'failure' AND action = 'login'
GROUP BY user_id
ORDER BY fails DESC
LIMIT 1;

-- Top file downloader
SELECT user_id, COUNT(*) AS downloads
FROM raw_logs
WHERE action = 'file_download'
GROUP BY user_id
ORDER BY downloads DESC
LIMIT 1;

-- Privilege escalation actor
SELECT user_id, COUNT(*) AS privescs
FROM raw_logs
WHERE action = 'sudo_exec'
GROUP BY user_id
ORDER BY privescs DESC
LIMIT 1;

-- Lateral movement session
SELECT session_id, COUNT(*) AS ssh_events
FROM raw_logs
WHERE action = 'ssh_connect' AND session_id != '-'
GROUP BY session_id
ORDER BY ssh_events DESC
LIMIT 1;


-- ╔══════════════════════════════════════════════════════════════════════════════╗
-- ║  5. HANDY ONE-LINERS FOR SPOT-CHECKING ORCHESTRATOR OUTPUT                 ║
-- ╚══════════════════════════════════════════════════════════════════════════════╝

-- Count events on a specific date (e.g. July 28)
SELECT COUNT(*) AS events_on_date
FROM raw_logs
WHERE timestamp LIKE '2026-07-28%';

-- All brute-force events on July 28
SELECT timestamp, event_id, source_ip, user_id, status, session_id
FROM raw_logs
WHERE action = 'login' AND status = 'failure'
  AND timestamp LIKE '2026-07-28%'
ORDER BY timestamp;

-- Verify a specific event_id the orchestrator claims exists
-- SELECT * FROM raw_logs WHERE event_id = 'ATK-00042';

-- Count events per hour (activity heatmap)
SELECT EXTRACT(HOUR FROM timestamp::TIMESTAMP) AS hr,
       COUNT(*) AS cnt
FROM raw_logs
GROUP BY hr
ORDER BY hr;

-- Events per day
SELECT timestamp::DATE AS day, COUNT(*) AS cnt
FROM raw_logs
GROUP BY day
ORDER BY day;
