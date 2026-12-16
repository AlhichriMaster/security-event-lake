-- Consecutive successful logins per principal within $param_max_gap_hours hours
-- exceeding $param_min_distance_km km and $param_max_speed_kmh km/h (zero-gap -> infinite speed).
-- Exposes the `consecutive_pairs` CTE before geo, ASN, distance, and speed filters.
WITH successful_logins AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    geo_lat,
    geo_lon,
    asn,
    geo_version,
    _staged_at
  FROM $v_authentication
  WHERE event_time >= $day_start AND event_time < $day_end
    AND event_time BETWEEN $context_start AND $context_end
    AND status_id = 1
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND principal_key IS NOT NULL
    AND principal_key <> ''
    AND NOT contains($allow_principal_key, principal_key)
),
ordered_logins AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    principal_key,
    geo_lat,
    geo_lon,
    asn,
    geo_version,
    _staged_at,
    lag(event_uid) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_event_uid,
    lag(event_time) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_event_time,
    lag(_staged_at) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_staged_at,
    lag(geo_lat) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_geo_lat,
    lag(geo_lon) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_geo_lon,
    lag(asn) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_asn,
    lag(geo_version) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY event_time ASC, event_uid ASC
    ) AS prev_geo_version
  FROM successful_logins
),
consecutive_pairs AS (
  SELECT
    account_id,
    principal_key,
    prev_event_uid,
    prev_event_time,
    prev_staged_at,
    prev_geo_lat,
    prev_geo_lon,
    prev_asn,
    prev_geo_version,
    event_uid,
    event_time,
    _staged_at,
    geo_lat,
    geo_lon,
    asn,
    geo_version,
    date_diff('millisecond', prev_event_time, event_time) AS gap_ms
  FROM ordered_logins
  WHERE prev_event_uid IS NOT NULL
    AND event_time BETWEEN $anchor_start AND $anchor_end
    AND date_diff('millisecond', prev_event_time, event_time) >= 0
    AND date_diff('millisecond', prev_event_time, event_time) <= CAST($param_max_gap_hours AS bigint) * CAST(3600000 AS bigint)
),
scored_pairs AS (
  SELECT
    account_id,
    principal_key,
    prev_event_uid,
    prev_staged_at,
    prev_geo_version,
    event_uid,
    event_time,
    _staged_at,
    geo_version,
    gap_ms,
    2.0 * 6371.0088 * asin(
      sqrt(
        greatest(
          0.0,
          least(
            1.0,
            power(sin(radians(geo_lat - prev_geo_lat) / 2.0), 2)
            + cos(radians(prev_geo_lat)) * cos(radians(geo_lat))
            * power(sin(radians(geo_lon - prev_geo_lon) / 2.0), 2)
          )
        )
      )
    ) AS distance_km
  FROM consecutive_pairs
  WHERE geo_lat IS NOT NULL
    AND geo_lon IS NOT NULL
    AND prev_geo_lat IS NOT NULL
    AND prev_geo_lon IS NOT NULL
    AND NOT (
      asn IS NOT NULL
      AND prev_asn IS NOT NULL
      AND asn = prev_asn
      AND contains($allow_asn, CAST(asn AS varchar))
    )
)
SELECT
  concat(prev_event_uid, ':', event_uid) AS occurrence_key,
  event_time AS anchor_time,
  account_id,
  principal_key,
  CAST('high' AS varchar) AS severity,
  event_time AS condition_event_time,
  greatest(prev_staged_at, _staged_at) AS condition_staged_at,
  json_format(CAST(ARRAY[prev_event_uid, event_uid] AS JSON)) AS evidence_event_uids,
  CAST(2 AS integer) AS event_count,
  coalesce(geo_version, prev_geo_version) AS geo_version
FROM scored_pairs
WHERE distance_km >= CAST($param_min_distance_km AS double)
  AND (
    gap_ms = 0
    OR (distance_km * 3600000.0) / CAST(gap_ms AS double) > CAST($param_max_speed_kmh AS double)
  )
