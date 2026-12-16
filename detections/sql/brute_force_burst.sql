-- Brute-force burst (docs/plan.md 7.4): 10+ failed ConsoleLogins within 5 minutes
-- per IP (all users, including hidden) or per known user (user_known = TRUE),
-- escalating to critical when a follow-up Success arrives within 30 minutes of
-- the threshold-crossing failure. Columns follow docs/data-dictionary.md.
WITH scoped_auth AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    src_ip,
    user_name,
    user_known,
    status_id,
    _staged_at
  FROM $authentication
  WHERE event_time >= $day_start AND event_time < $day_end
    AND event_time BETWEEN $context_start AND $context_end
    AND NOT contains($allow_src_ip, coalesce(src_ip, ''))
    AND NOT contains($allow_principal_key, coalesce(principal_key, ''))
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND status_id IN (1, 2)
),
failures AS (
  SELECT
    account_id,
    'ip' AS group_type,
    src_ip AS group_value,
    event_uid,
    event_time,
    _staged_at
  FROM scoped_auth
  WHERE status_id = 2
    AND src_ip IS NOT NULL
    AND src_ip <> ''
  UNION ALL
  SELECT
    account_id,
    'user' AS group_type,
    user_name AS group_value,
    event_uid,
    event_time,
    _staged_at
  FROM scoped_auth
  WHERE status_id = 2
    AND user_known = TRUE
    AND user_name IS NOT NULL
    AND user_name <> ''
),
successes AS (
  SELECT
    account_id,
    'ip' AS group_type,
    src_ip AS group_value,
    event_uid,
    event_time,
    _staged_at
  FROM scoped_auth
  WHERE status_id = 1
    AND src_ip IS NOT NULL
    AND src_ip <> ''
  UNION ALL
  SELECT
    account_id,
    'user' AS group_type,
    user_name AS group_value,
    event_uid,
    event_time,
    _staged_at
  FROM scoped_auth
  WHERE status_id = 1
    AND user_known = TRUE
    AND user_name IS NOT NULL
    AND user_name <> ''
),
windowed AS (
  SELECT
    account_id,
    group_type,
    group_value,
    event_uid,
    event_time,
    count(*) OVER (
      PARTITION BY account_id, group_type, group_value
      ORDER BY event_time ASC
      RANGE BETWEEN INTERVAL '1' MINUTE * $param_window_minutes PRECEDING AND CURRENT ROW
    ) AS window_count,
    max(_staged_at) OVER (
      PARTITION BY account_id, group_type, group_value
      ORDER BY event_time ASC
      RANGE BETWEEN INTERVAL '1' MINUTE * $param_window_minutes PRECEDING AND CURRENT ROW
    ) AS window_max_staged_at
  FROM failures
),
with_prev AS (
  SELECT
    *,
    lag(window_count, 1, 0) OVER (
      PARTITION BY account_id, group_type, group_value
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_window_count,
    lag(event_time) OVER (
      PARTITION BY account_id, group_type, group_value
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_event_time
  FROM windowed
),
crossings AS (
  SELECT
    account_id,
    group_type,
    group_value,
    event_uid,
    event_time,
    window_count,
    window_max_staged_at
  FROM with_prev
  WHERE window_count >= $param_min_failures
    AND (
      CASE
        WHEN prev_event_time IS NULL
          OR prev_event_time < event_time - INTERVAL '1' MINUTE * $param_window_minutes
        THEN 0
        ELSE prev_window_count
      END
    ) < $param_min_failures
    AND event_time BETWEEN $anchor_start AND $anchor_end
),
followup_candidates AS (
  SELECT
    c.account_id,
    c.group_type,
    c.group_value,
    c.event_uid,
    s.event_uid AS success_uid,
    s.event_time AS success_time,
    s._staged_at AS success_staged_at,
    row_number() OVER (
      PARTITION BY c.account_id, c.group_type, c.event_uid
      ORDER BY s.event_time ASC, s.event_uid ASC
    ) AS rn
  FROM crossings AS c
  INNER JOIN successes AS s
    ON c.account_id = s.account_id
    AND c.group_type = s.group_type
    AND c.group_value = s.group_value
    AND s.event_time > c.event_time
    AND s.event_time <= c.event_time + INTERVAL '1' MINUTE * $param_success_followup_minutes
),
earliest_followup AS (
  SELECT
    account_id,
    group_type,
    event_uid,
    success_uid,
    success_time,
    success_staged_at
  FROM followup_candidates
  WHERE rn = 1
),
crossing_evidence_ranked AS (
  SELECT
    c.account_id,
    c.group_type,
    c.group_value,
    c.event_uid,
    c.event_time,
    c.window_count,
    c.window_max_staged_at,
    fs.success_uid,
    fs.success_time,
    fs.success_staged_at,
    f.event_uid AS failure_uid,
    row_number() OVER (
      PARTITION BY c.account_id, c.group_type, c.event_uid
      ORDER BY
        CASE WHEN f.event_uid = c.event_uid THEN 0 ELSE 1 END ASC,
        f.event_time DESC,
        f.event_uid ASC
    ) AS ev_rn
  FROM crossings AS c
  LEFT JOIN earliest_followup AS fs
    ON c.account_id = fs.account_id
    AND c.group_type = fs.group_type
    AND c.event_uid = fs.event_uid
  INNER JOIN failures AS f
    ON c.account_id = f.account_id
    AND c.group_type = f.group_type
    AND c.group_value = f.group_value
    AND f.event_time >= c.event_time - INTERVAL '1' MINUTE * $param_window_minutes
    AND f.event_time <= c.event_time
),
crossing_evidence AS (
  SELECT
    account_id,
    group_type,
    group_value,
    event_uid,
    event_time,
    window_count,
    window_max_staged_at,
    success_uid,
    success_time,
    success_staged_at,
    array_sort(array_agg(failure_uid)) AS failure_uids
  FROM crossing_evidence_ranked
  WHERE ev_rn <= CASE WHEN success_uid IS NOT NULL THEN 49 ELSE 50 END
  GROUP BY
    account_id,
    group_type,
    group_value,
    event_uid,
    event_time,
    window_count,
    window_max_staged_at,
    success_uid,
    success_time,
    success_staged_at
)
SELECT
  concat(group_type, ':', event_uid) AS occurrence_key,
  event_time AS anchor_time,
  account_id,
  group_type,
  group_value,
  CASE WHEN success_uid IS NOT NULL THEN 'critical' ELSE 'medium' END AS severity,
  coalesce(success_time, event_time) AS condition_event_time,
  CASE
    WHEN success_staged_at IS NOT NULL
    THEN greatest(window_max_staged_at, success_staged_at)
    ELSE window_max_staged_at
  END AS condition_staged_at,
  CASE
    WHEN success_uid IS NOT NULL
    THEN json_format(CAST(concat(failure_uids, ARRAY[success_uid]) AS JSON))
    ELSE json_format(CAST(failure_uids AS JSON))
  END AS evidence_event_uids,
  CAST(window_count + CASE WHEN success_uid IS NOT NULL THEN 1 ELSE 0 END AS integer) AS event_count,
  CAST(NULL AS varchar) AS geo_version
FROM crossing_evidence
