-- Root account use (docs/plan.md 7.4): one occurrence per CloudTrail event
-- from an AWS account root identity across API calls and ConsoleLogins, minus
-- allow-listed operations. Columns follow docs/data-dictionary.md.
WITH root_events AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    _staged_at
  FROM $api_activity
  WHERE event_time >= $day_start AND event_time < $day_end
    AND event_time BETWEEN $anchor_start AND $anchor_end
    AND principal_key LIKE 'root:%'
    AND NOT contains($allow_operations, concat(event_source, ':', event_name))
  UNION ALL
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    _staged_at
  FROM $authentication
  WHERE event_time >= $day_start AND event_time < $day_end
    AND event_time BETWEEN $anchor_start AND $anchor_end
    AND principal_key LIKE 'root:%'
    AND NOT contains($allow_operations, concat(event_source, ':', event_name))
)
SELECT
  event_uid AS occurrence_key,
  event_time AS anchor_time,
  account_id,
  principal_key,
  'high' AS severity,
  event_time AS condition_event_time,
  _staged_at AS condition_staged_at,
  json_format(CAST(ARRAY[event_uid] AS JSON)) AS evidence_event_uids,
  1 AS event_count,
  CAST(NULL AS varchar) AS geo_version
FROM root_events
