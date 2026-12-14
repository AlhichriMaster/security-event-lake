-- Logging tampering (docs/plan.md 7.4): one occurrence per matching event,
-- successful or denied. Columns follow the result contract in
-- docs/data-dictionary.md (Detection occurrences).
WITH attempts AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    error_code,
    _staged_at,
    concat(event_source, ':', event_name) AS operation
  FROM $api_activity
  WHERE event_time >= $day_start AND event_time < $day_end
    AND event_time BETWEEN $anchor_start AND $anchor_end
    AND contains($param_events, concat(event_source, ':', event_name))
)
SELECT
  event_uid AS occurrence_key,
  event_time AS anchor_time,
  account_id,
  principal_key,
  CASE
    WHEN error_code IS NULL AND contains($param_critical, operation) THEN 'critical'
    ELSE 'high'
  END AS severity,
  event_time AS condition_event_time,
  _staged_at AS condition_staged_at,
  json_format(CAST(ARRAY[event_uid] AS JSON)) AS evidence_event_uids,
  1 AS event_count,
  CAST(NULL AS varchar) AS geo_version
FROM attempts
