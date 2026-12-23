-- Discovery burst (docs/plan.md 7.4): >= $param_min_distinct_ops distinct
-- List, Describe, or Get service:operation pairs or >= $param_min_denied
-- AccessDenied-family errors per principal within a $param_window_minutes-minute
-- preceding range window. Columns follow docs/data-dictionary.md.
WITH scoped_api AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    event_source,
    event_name,
    error_code,
    _staged_at
  FROM $api_activity
  WHERE event_time >= $day_start AND event_time < $day_end
    AND event_time BETWEEN $context_start AND $context_end
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND principal_key IS NOT NULL
    AND principal_key <> ''
    AND event_source IS NOT NULL
    AND event_source <> ''
    AND event_name IS NOT NULL
    AND event_name <> ''
    AND NOT contains($allow_principal_key, principal_key)
    AND NOT contains($allow_operations, concat(event_source, ':', event_name))
),
discovery_events AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    concat(event_source, ':', event_name) AS operation,
    _staged_at
  FROM scoped_api
  WHERE event_name LIKE 'List%'
    OR event_name LIKE 'Describe%'
    OR event_name LIKE 'Get%'
),
discovery_windowed AS (
  SELECT
    e.account_id,
    e.principal_key,
    CAST('distinct_ops' AS varchar) AS burst_type,
    e.event_uid,
    e.event_time,
    count(DISTINCT p.operation) AS window_count,
    count(*) AS window_event_count,
    max(p._staged_at) AS window_max_staged_at
  FROM discovery_events AS e
  INNER JOIN discovery_events AS p
    ON p.account_id = e.account_id
    AND p.principal_key = e.principal_key
    AND p.event_time >= e.event_time - INTERVAL '1' MINUTE * $param_window_minutes
    AND p.event_time <= e.event_time
  WHERE e.event_time >= $anchor_start - INTERVAL '1' MINUTE * $param_window_minutes
  GROUP BY e.account_id, e.principal_key, e.event_uid, e.event_time
),
discovery_with_prev AS (
  SELECT
    *,
    lag(window_count, 1, 0) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_window_count,
    lag(event_time) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_event_time
  FROM discovery_windowed
),
discovery_crossings AS (
  SELECT
    account_id,
    principal_key,
    burst_type,
    event_uid,
    event_time,
    window_event_count,
    window_max_staged_at
  FROM discovery_with_prev
  WHERE window_count >= $param_min_distinct_ops
    AND (
      CASE
        WHEN prev_event_time IS NULL
          OR prev_event_time < event_time - INTERVAL '1' MINUTE * $param_window_minutes
        THEN 0
        ELSE prev_window_count
      END
    ) < $param_min_distinct_ops
    AND event_time BETWEEN $anchor_start AND $anchor_end
),
denied_events AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    _staged_at
  FROM scoped_api
  WHERE error_code IS NOT NULL
    AND contains($param_denied_error_codes, error_code)
),
denied_windowed AS (
  SELECT
    account_id,
    principal_key,
    CAST('denied' AS varchar) AS burst_type,
    event_uid,
    event_time,
    count(*) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC
      RANGE BETWEEN INTERVAL '1' MINUTE * $param_window_minutes PRECEDING AND CURRENT ROW
    ) AS window_count,
    count(*) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC
      RANGE BETWEEN INTERVAL '1' MINUTE * $param_window_minutes PRECEDING AND CURRENT ROW
    ) AS window_event_count,
    max(_staged_at) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC
      RANGE BETWEEN INTERVAL '1' MINUTE * $param_window_minutes PRECEDING AND CURRENT ROW
    ) AS window_max_staged_at
  FROM denied_events
),
denied_with_prev AS (
  SELECT
    *,
    lag(window_count, 1, 0) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_window_count,
    lag(event_time) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_event_time
  FROM denied_windowed
),
denied_crossings AS (
  SELECT
    account_id,
    principal_key,
    burst_type,
    event_uid,
    event_time,
    window_event_count,
    window_max_staged_at
  FROM denied_with_prev
  WHERE window_count >= $param_min_denied
    AND (
      CASE
        WHEN prev_event_time IS NULL
          OR prev_event_time < event_time - INTERVAL '1' MINUTE * $param_window_minutes
        THEN 0
        ELSE prev_window_count
      END
    ) < $param_min_denied
    AND event_time BETWEEN $anchor_start AND $anchor_end
),
crossings AS (
  SELECT * FROM discovery_crossings
  UNION ALL
  SELECT * FROM denied_crossings
),
branch_events AS (
  SELECT
    account_id,
    principal_key,
    CAST('distinct_ops' AS varchar) AS burst_type,
    event_uid,
    event_time
  FROM discovery_events
  UNION ALL
  SELECT
    account_id,
    principal_key,
    CAST('denied' AS varchar) AS burst_type,
    event_uid,
    event_time
  FROM denied_events
),
crossing_evidence_ranked AS (
  SELECT
    c.account_id,
    c.principal_key,
    c.burst_type,
    c.event_uid,
    c.event_time,
    c.window_event_count,
    c.window_max_staged_at,
    f.event_uid AS evidence_uid,
    row_number() OVER (
      PARTITION BY c.account_id, c.principal_key, c.burst_type, c.event_uid
      ORDER BY
        CASE WHEN f.event_uid = c.event_uid THEN 0 ELSE 1 END ASC,
        f.event_time DESC,
        f.event_uid ASC
    ) AS ev_rn
  FROM crossings AS c
  INNER JOIN branch_events AS f
    ON c.account_id = f.account_id
    AND c.principal_key = f.principal_key
    AND c.burst_type = f.burst_type
    AND f.event_time >= c.event_time - INTERVAL '1' MINUTE * $param_window_minutes
    AND f.event_time <= c.event_time
),
crossing_evidence AS (
  SELECT
    account_id,
    principal_key,
    burst_type,
    event_uid,
    event_time,
    window_event_count,
    window_max_staged_at,
    array_sort(array_agg(evidence_uid)) AS evidence_uids
  FROM crossing_evidence_ranked
  WHERE ev_rn <= 50
  GROUP BY
    account_id,
    principal_key,
    burst_type,
    event_uid,
    event_time,
    window_event_count,
    window_max_staged_at
)
SELECT
  concat(burst_type, ':', event_uid) AS occurrence_key,
  event_time AS anchor_time,
  account_id,
  principal_key,
  burst_type,
  CAST('medium' AS varchar) AS severity,
  event_time AS condition_event_time,
  window_max_staged_at AS condition_staged_at,
  json_format(CAST(evidence_uids AS JSON)) AS evidence_event_uids,
  CAST(window_event_count AS integer) AS event_count,
  CAST(NULL AS varchar) AS geo_version
FROM crossing_evidence
