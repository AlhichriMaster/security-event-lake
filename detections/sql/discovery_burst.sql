-- Discovery burst (docs/plan.md 7.4): >= $param_min_distinct_ops distinct
-- List, Describe, or Get service:operation pairs or >= $param_min_denied
-- AccessDenied-family errors per principal within a $param_window_minutes-minute
-- preceding range window. Columns follow docs/data-dictionary.md.
--
-- Distinct-op counting coalesces each (account_id, principal_key, operation)
-- into maximal runs (consecutive gaps <= window_minutes), expands each run into
-- window-sized time buckets [start_b, end_b + 1], and hash-equi-joins anchors
-- on (account_id, principal_key, bucket) with exact range filtering. An
-- operation appears in [t - window, t] iff some run satisfies
-- run_start <= t <= run_end + window (exact, bounding work to one window per
-- bucket for both continuous callers and periodic pollers).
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
discovery_op_times AS (
  SELECT DISTINCT
    account_id,
    principal_key,
    operation,
    event_time
  FROM discovery_events
),
discovery_op_gaps AS (
  SELECT
    account_id,
    principal_key,
    operation,
    event_time,
    CASE
      WHEN lag(event_time) OVER (
        PARTITION BY account_id, principal_key, operation
        ORDER BY event_time ASC
      ) IS NULL
      OR lag(event_time) OVER (
        PARTITION BY account_id, principal_key, operation
        ORDER BY event_time ASC
      ) < event_time - INTERVAL '1' MINUTE * $param_window_minutes
      THEN 1
      ELSE 0
    END AS is_new_run
  FROM discovery_op_times
),
discovery_op_run_ids AS (
  SELECT
    account_id,
    principal_key,
    operation,
    event_time,
    sum(is_new_run) OVER (
      PARTITION BY account_id, principal_key, operation
      ORDER BY event_time ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS run_id
  FROM discovery_op_gaps
),
discovery_op_runs AS (
  SELECT
    account_id,
    principal_key,
    operation,
    min(event_time) AS run_start,
    max(event_time) AS run_end,
    CAST(floor(to_unixtime(min(event_time)) / (60.0 * $param_window_minutes)) AS bigint) AS start_bucket,
    CAST(floor(to_unixtime(max(event_time)) / (60.0 * $param_window_minutes)) AS bigint) AS end_bucket
  FROM discovery_op_run_ids
  GROUP BY account_id, principal_key, operation, run_id
),
discovery_op_buckets AS (
  SELECT
    r.account_id,
    r.principal_key,
    r.operation,
    r.run_start,
    r.run_end,
    b AS bucket
  FROM discovery_op_runs AS r
  CROSS JOIN UNNEST(sequence(r.start_bucket, r.end_bucket + 1)) AS t(b)
),
discovery_event_stats AS (
  SELECT
    account_id,
    principal_key,
    event_uid,
    event_time,
    CAST(floor(to_unixtime(event_time) / (60.0 * $param_window_minutes)) AS bigint) AS bucket,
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
  FROM discovery_events
),
discovery_windowed AS (
  SELECT
    e.account_id,
    e.principal_key,
    CAST('distinct_ops' AS varchar) AS burst_type,
    e.event_uid,
    e.event_time,
    count(DISTINCT r.operation) AS window_count,
    e.window_event_count,
    e.window_max_staged_at
  FROM discovery_event_stats AS e
  INNER JOIN discovery_op_buckets AS r
    ON r.account_id = e.account_id
    AND r.principal_key = e.principal_key
    AND r.bucket = e.bucket
    AND r.run_start <= e.event_time
    AND e.event_time <= r.run_end + INTERVAL '1' MINUTE * $param_window_minutes
  WHERE e.event_time >= $anchor_start - INTERVAL '1' MINUTE * $param_window_minutes
  GROUP BY
    e.account_id,
    e.principal_key,
    e.event_uid,
    e.event_time,
    e.window_event_count,
    e.window_max_staged_at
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
    concat(event_source, ':', event_name) AS operation,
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
    operation,
    event_uid,
    event_time
  FROM discovery_events
  UNION ALL
  SELECT
    account_id,
    principal_key,
    CAST('denied' AS varchar) AS burst_type,
    operation,
    event_uid,
    event_time
  FROM denied_events
),
crossing_evidence_deduped AS (
  SELECT
    c.account_id,
    c.principal_key,
    c.burst_type,
    c.event_uid,
    c.event_time,
    c.window_event_count,
    c.window_max_staged_at,
    f.event_uid AS evidence_uid,
    f.event_time AS evidence_time,
    row_number() OVER (
      PARTITION BY c.account_id, c.principal_key, c.burst_type, c.event_uid, f.operation
      ORDER BY
        CASE WHEN f.event_uid = c.event_uid THEN 0 ELSE 1 END ASC,
        f.event_time DESC,
        f.event_uid ASC
    ) AS op_rn
  FROM crossings AS c
  INNER JOIN branch_events AS f
    ON c.account_id = f.account_id
    AND c.principal_key = f.principal_key
    AND c.burst_type = f.burst_type
    AND f.event_time >= c.event_time - INTERVAL '1' MINUTE * $param_window_minutes
    AND f.event_time <= c.event_time
),
crossing_evidence_ranked AS (
  SELECT
    account_id,
    principal_key,
    burst_type,
    event_uid,
    event_time,
    window_event_count,
    window_max_staged_at,
    evidence_uid,
    row_number() OVER (
      PARTITION BY account_id, principal_key, burst_type, event_uid
      ORDER BY
        CASE WHEN evidence_uid = event_uid THEN 0 ELSE 1 END ASC,
        CASE WHEN burst_type = 'distinct_ops' AND op_rn = 1 THEN 0 ELSE 1 END ASC,
        evidence_time DESC,
        evidence_uid ASC
    ) AS ev_rn
  FROM crossing_evidence_deduped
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
