-- Root calls inside the horizon, one occurrence per event (test fixture).
-- Columns follow the result contract in docs/data-dictionary.md.
WITH calls AS (
  SELECT event_uid, event_time, account_id, principal_key, event_source, _staged_at
  FROM "sec_live_staged"."api_activity"
  WHERE event_time >= CAST(TIMESTAMP '2026-12-12 00:00:00.000000' AS timestamp(6)) AND event_time < CAST(TIMESTAMP '2026-12-14 00:00:00.000000' AS timestamp(6))
    AND event_time BETWEEN CAST(TIMESTAMP '2026-12-12 14:00:00.000000' AS timestamp(6)) AND CAST(TIMESTAMP '2026-12-13 14:35:00.000000' AS timestamp(6))
    AND principal_key LIKE 'root:%'
    AND NOT contains(ARRAY['GetCallerIdentity'], event_name)
    AND NOT contains(CAST(ARRAY[] AS array(varchar)), coalesce(src_ip, ''))
    AND contains(ARRAY['iam.amazonaws.com', 'sts.amazonaws.com'], event_source)
    AND (FALSE = FALSE OR read_only = FALSE)
    AND 0.5 > 0 AND 'o''root' <> ''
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
  1 AS event_count,
  CAST(NULL AS varchar) AS geo_version
FROM calls
WHERE event_time BETWEEN CAST(TIMESTAMP '2026-12-12 14:05:00.000000' AS timestamp(6)) AND CAST(TIMESTAMP '2026-12-13 14:05:00.000000' AS timestamp(6))
  AND 'fixture_root_use' <> '1'
