-- GuardDuty correlation (docs/plan.md 7.4): correlate latest-version
-- AccessKey findings with same-account, same-access-key sensitive API calls
-- within [activity_first_seen - window, activity_last_seen + window].
-- Select the latest updated_at row per finding_id over ALL staged rows before
-- applying any resource_type, access_key_id, or activity-interval filter so
-- finding updates cleanly retract stale matches (docs/fixture-inventory.md).
WITH ranked_findings AS (
  SELECT
    finding_id,
    updated_at,
    account_id,
    type,
    severity,
    resource_type,
    access_key_id,
    activity_first_seen,
    activity_last_seen,
    _staged_at,
    row_number() OVER (
      PARTITION BY finding_id
      ORDER BY updated_at DESC, _staged_at DESC
    ) AS rn
  FROM $detection_finding
),
eligible_findings AS (
  SELECT
    finding_id,
    updated_at,
    account_id,
    type,
    severity,
    access_key_id,
    activity_first_seen,
    activity_last_seen,
    _staged_at
  FROM ranked_findings
  WHERE rn = 1
    AND finding_id IS NOT NULL
    AND finding_id <> ''
    AND resource_type = 'AccessKey'
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND access_key_id IS NOT NULL
    AND access_key_id <> ''
    AND activity_first_seen IS NOT NULL
    AND activity_last_seen IS NOT NULL
    AND activity_first_seen <= activity_last_seen
    AND activity_last_seen >= $anchor_start - INTERVAL '1' MINUTE * $param_window_minutes
    AND activity_first_seen <= $anchor_end + INTERVAL '1' MINUTE * $param_window_minutes
    AND NOT contains($allow_access_key_id, access_key_id)
    AND NOT (type IS NOT NULL AND contains($allow_finding_type, type))
),
sensitive_calls AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    event_source,
    event_name,
    _staged_at
  FROM $api_activity
  WHERE event_time >= $day_start
    AND event_time < $day_end
    AND event_time BETWEEN $anchor_start AND $anchor_end
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND access_key_id IS NOT NULL
    AND access_key_id <> ''
    AND event_source IS NOT NULL
    AND event_source <> ''
    AND event_name IS NOT NULL
    AND event_name <> ''
    AND contains($param_sensitive_operations, concat(event_source, ':', event_name))
    AND NOT contains($allow_access_key_id, access_key_id)
    AND NOT contains($allow_operations, concat(event_source, ':', event_name))
)
SELECT
  concat(f.finding_id, ':', c.event_uid) AS occurrence_key,
  c.event_time AS anchor_time,
  c.account_id,
  c.access_key_id,
  f.finding_id,
  CASE
    WHEN f.severity IS NOT NULL
      AND f.severity >= CAST($param_critical_finding_severity AS double)
      THEN CAST('critical' AS varchar)
    ELSE CAST('high' AS varchar)
  END AS severity,
  greatest(c.event_time, f.updated_at) AS condition_event_time,
  greatest(c._staged_at, f._staged_at) AS condition_staged_at,
  json_format(CAST(ARRAY[f.finding_id, c.event_uid] AS JSON)) AS evidence_event_uids,
  CAST(2 AS integer) AS event_count,
  CAST(NULL AS varchar) AS geo_version
FROM eligible_findings f
INNER JOIN sensitive_calls c
  ON c.account_id = f.account_id
  AND c.access_key_id = f.access_key_id
  AND c.event_time >= f.activity_first_seen - INTERVAL '1' MINUTE * $param_window_minutes
  AND c.event_time <= f.activity_last_seen + INTERVAL '1' MINUTE * $param_window_minutes
