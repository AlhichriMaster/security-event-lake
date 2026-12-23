-- Unusual API call (docs/plan.md 7.4): first occurrence per
-- (account_id, principal_key, event_source, event_name) inside the horizon with
-- no prior use in exact [event_time - $param_baseline_days days, event_time).
-- Full interior days come from obs_principal_operation_daily; lower and upper
-- partial boundary days come from staged api_activity with exact timestamps.
WITH upper_boundary_events AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    event_source,
    event_name,
    _staged_at
  FROM $api_activity
  WHERE event_time >= CAST(date_trunc('day', $anchor_start) AS timestamp(6))
    AND event_time < $day_end
    AND event_time <= $anchor_end
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND principal_key IS NOT NULL
    AND principal_key <> ''
    AND event_source IS NOT NULL
    AND event_source <> ''
    AND event_name IS NOT NULL
    AND event_name <> ''
),
lower_boundary_events AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    event_source,
    event_name
  FROM $api_activity
  WHERE event_time >= date_add('day', -CAST($param_baseline_days AS integer), CAST(date_trunc('day', $anchor_start) AS timestamp(6)))
    AND event_time < date_add('day', 1 - CAST($param_baseline_days AS integer), CAST(date_trunc('day', $anchor_end) AS timestamp(6)))
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND principal_key IS NOT NULL
    AND principal_key <> ''
    AND event_source IS NOT NULL
    AND event_source <> ''
    AND event_name IS NOT NULL
    AND event_name <> ''
),
horizon_candidates AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    event_source,
    event_name,
    _staged_at,
    row_number() OVER (
      PARTITION BY account_id, principal_key, event_source, event_name
      ORDER BY event_time ASC, event_uid ASC
    ) AS rn
  FROM upper_boundary_events
  WHERE event_time BETWEEN $anchor_start AND $anchor_end
    AND NOT contains($allow_principal_key, principal_key)
    AND NOT contains($allow_operations, concat(event_source, ':', event_name))
),
first_candidates AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    event_source,
    event_name,
    _staged_at
  FROM horizon_candidates
  WHERE rn = 1
),
obs_window AS (
  SELECT
    obs_date,
    account_id,
    principal_key,
    event_source,
    event_name
  FROM $obs_principal_operation_daily
  WHERE obs_date > CAST(date_add('day', -CAST($param_baseline_days AS integer), $anchor_start) AS DATE)
    AND obs_date < CAST($anchor_end AS DATE)
),
prior_from_obs AS (
  SELECT DISTINCT c.event_uid
  FROM first_candidates c
  JOIN obs_window o
    ON o.account_id = c.account_id
    AND o.principal_key = c.principal_key
    AND o.event_source = c.event_source
    AND o.event_name = c.event_name
    AND o.obs_date > CAST(date_add('day', -CAST($param_baseline_days AS integer), c.event_time) AS DATE)
    AND o.obs_date < CAST(c.event_time AS DATE)
),
prior_from_lower AS (
  SELECT DISTINCT c.event_uid
  FROM first_candidates c
  JOIN lower_boundary_events p
    ON p.account_id = c.account_id
    AND p.principal_key = c.principal_key
    AND p.event_source = c.event_source
    AND p.event_name = c.event_name
    AND p.event_time >= date_add('day', -CAST($param_baseline_days AS integer), c.event_time)
    AND p.event_time < c.event_time
),
prior_from_upper AS (
  SELECT DISTINCT c.event_uid
  FROM first_candidates c
  JOIN upper_boundary_events p
    ON p.account_id = c.account_id
    AND p.principal_key = c.principal_key
    AND p.event_source = c.event_source
    AND p.event_name = c.event_name
    AND p.event_time >= date_add('day', -CAST($param_baseline_days AS integer), c.event_time)
    AND p.event_time < c.event_time
),
prior_matched AS (
  SELECT event_uid FROM prior_from_obs
  UNION
  SELECT event_uid FROM prior_from_lower
  UNION
  SELECT event_uid FROM prior_from_upper
),
principal_earliest AS (
  SELECT
    account_id,
    principal_key,
    MIN(first_event_time) AS earliest_event_time
  FROM (
    SELECT
      account_id,
      principal_key,
      first_event_time
    FROM $obs_principal_operation_daily
    WHERE obs_date <= CAST(date_add('day', -CAST($param_baseline_days AS integer), $anchor_end) AS DATE)
    UNION ALL
    SELECT
      account_id,
      principal_key,
      event_time AS first_event_time
    FROM lower_boundary_events
  ) history
  GROUP BY account_id, principal_key
)
SELECT
  c.event_uid AS occurrence_key,
  c.event_time AS anchor_time,
  c.account_id,
  c.principal_key,
  c.event_source,
  c.event_name,
  CASE
    WHEN contains($param_sensitive_operations, concat(c.event_source, ':', c.event_name)) THEN CAST('high' AS varchar)
    WHEN pe.earliest_event_time IS NOT NULL
      AND pe.earliest_event_time <= date_add('day', -CAST($param_baseline_days AS integer), c.event_time)
      THEN CAST('medium' AS varchar)
    ELSE CAST('low' AS varchar)
  END AS severity,
  c.event_time AS condition_event_time,
  c._staged_at AS condition_staged_at,
  json_format(CAST(ARRAY[c.event_uid] AS JSON)) AS evidence_event_uids,
  CAST(1 AS integer) AS event_count,
  CAST(NULL AS varchar) AS geo_version,
  CASE
    WHEN pe.earliest_event_time IS NOT NULL
      AND pe.earliest_event_time <= date_add('day', -CAST($param_baseline_days AS integer), c.event_time)
      THEN CAST('high' AS varchar)
    ELSE CAST('low' AS varchar)
  END AS baseline_confidence
FROM first_candidates c
LEFT JOIN prior_matched pm
  ON pm.event_uid = c.event_uid
LEFT JOIN principal_earliest pe
  ON pe.account_id = c.account_id
  AND pe.principal_key = c.principal_key
WHERE pm.event_uid IS NULL
