-- Root calls inside the horizon, one occurrence per event (test fixture).
-- Columns follow the result contract in docs/data-dictionary.md.
WITH calls AS (
  SELECT event_uid, event_time, account_id, principal_key, event_source, _staged_at
  FROM $api_activity
  WHERE event_time >= $day_start AND event_time < $day_end
    AND event_time BETWEEN $context_start AND $context_end
    AND principal_key LIKE 'root:%'
    AND NOT contains($allow_event_name, event_name)
    AND NOT contains($allow_src_ip, coalesce(src_ip, ''))
    AND contains($param_sources, event_source)
    AND ($param_sensitive_only = FALSE OR read_only = FALSE)
    AND $param_ratio > 0 AND $param_label <> ''
)
SELECT
  event_uid AS occurrence_key,
  event_time AS anchor_time,
  account_id,
  principal_key,
  'high' AS severity,
  event_time AS condition_event_time,
  _staged_at AS condition_staged_at,
  json_format(CAST(slice(ARRAY[event_uid], 1, 50) AS JSON)) AS evidence_event_uids,
  $param_min_calls AS event_count,
  CAST(NULL AS varchar) AS geo_version
FROM calls
WHERE event_time BETWEEN $anchor_start AND $anchor_end
  AND $rule_id <> $rule_version
