-- Key used from new place (docs/plan.md 7.4): independent country and ASN
-- novelty for long-term IAM access keys (AKIA prefix) per
-- (account_id, access_key_id) inside the horizon with no prior use of that
-- dimension value in exact [event_time - $param_baseline_days days,
-- Full interior days come from obs_key_location_daily when geo_version
-- matches the candidate; mismatched or missing interior days fall back to
-- v_api_activity scoped strictly to candidate (account_id, access_key_id)
-- pairs so weekly GeoLite refreshes stay version-consistent without scanning
-- unrelated principals. Lower and upper partial boundary days come from
-- v_api_activity with exact timestamps.
WITH upper_boundary_events AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    principal_key,
    geo_country,
    asn,
    geo_version,
    _staged_at
  FROM $v_api_activity
  WHERE event_time >= CAST(date_trunc('day', $anchor_start) AS timestamp(6))
    AND event_time < $day_end
    AND event_time <= $anchor_end
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND access_key_id IS NOT NULL
    AND access_key_id <> ''
    AND access_key_id LIKE 'AKIA%'
),
lower_boundary_events AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    geo_country,
    asn
  FROM $v_api_activity
  WHERE event_time >= date_add('day', -CAST($param_baseline_days AS integer), CAST(date_trunc('day', $anchor_start) AS timestamp(6)))
    AND event_time < date_add('day', 1 - CAST($param_baseline_days AS integer), CAST(date_trunc('day', $anchor_end) AS timestamp(6)))
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND access_key_id IS NOT NULL
    AND access_key_id <> ''
    AND access_key_id LIKE 'AKIA%'
),
upper_boundary_locations AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    principal_key,
    CAST('country' AS varchar) AS location_kind,
    CAST('new_country' AS varchar) AS dimension,
    geo_country AS location_value,
    geo_version,
    _staged_at
  FROM upper_boundary_events
  WHERE geo_country IS NOT NULL
    AND geo_country <> ''

  UNION ALL

  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    principal_key,
    CAST('asn' AS varchar) AS location_kind,
    CAST('new_asn' AS varchar) AS dimension,
    CAST(asn AS varchar) AS location_value,
    geo_version,
    _staged_at
  FROM upper_boundary_events
  WHERE asn IS NOT NULL
),
lower_boundary_locations AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    CAST('country' AS varchar) AS location_kind,
    geo_country AS location_value
  FROM lower_boundary_events
  WHERE geo_country IS NOT NULL
    AND geo_country <> ''

  UNION ALL

  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    CAST('asn' AS varchar) AS location_kind,
    CAST(asn AS varchar) AS location_value
  FROM lower_boundary_events
  WHERE asn IS NOT NULL
),
horizon_candidates AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    location_kind,
    dimension,
    location_value,
    geo_version,
    _staged_at,
    row_number() OVER (
      PARTITION BY account_id, access_key_id, location_kind, location_value
      ORDER BY event_time ASC, event_uid ASC
    ) AS rn
  FROM upper_boundary_locations
  WHERE event_time BETWEEN $anchor_start AND $anchor_end
    AND NOT contains($allow_access_key_id, access_key_id)
    AND NOT (principal_key IS NOT NULL AND contains($allow_principal_key, principal_key))
    AND NOT (location_kind = 'country' AND contains($allow_geo_country, location_value))
    AND NOT (location_kind = 'asn' AND contains($allow_asn, location_value))
),
first_candidates AS (
  SELECT
    event_uid,
    event_time,
    account_id,
    access_key_id,
    location_kind,
    dimension,
    location_value,
    geo_version,
    _staged_at
  FROM horizon_candidates
  WHERE rn = 1
),
obs_window AS (
  SELECT
    obs_date,
    account_id,
    access_key_id,
    location_kind,
    location_value,
    geo_version
  FROM $obs_key_location_daily
  WHERE obs_date > CAST(date_add('day', -CAST($param_baseline_days AS integer), $anchor_start) AS DATE)
    AND obs_date < CAST($anchor_end AS DATE)
),
candidate_keys AS (
  SELECT DISTINCT
    account_id,
    access_key_id
  FROM first_candidates
),
current_geo_versions AS (
  SELECT DISTINCT geo_version
  FROM first_candidates
  WHERE geo_version IS NOT NULL
),
expected_interior_dates AS (
  SELECT
    CAST(
      date_add(
        'day',
        CAST(d AS integer),
        CAST(date_add('day', 1 - CAST($param_baseline_days AS integer), $anchor_start) AS DATE)
      ) AS DATE
    ) AS obs_date
  FROM UNNEST(
    sequence(
      0,
      date_diff(
        'day',
        CAST(date_add('day', 1 - CAST($param_baseline_days AS integer), $anchor_start) AS DATE),
        CAST(date_add('day', -1, $anchor_end) AS DATE)
      )
    )
  ) AS t(d)
),
obs_date_status AS (
  SELECT
    o.obs_date,
    cg.geo_version AS candidate_geo_version,
    COUNT(*) AS total_rows,
    SUM(
      CASE
        WHEN o.geo_version IS NULL OR o.geo_version <> cg.geo_version THEN 1
        ELSE 0
      END
    ) AS mismatched_rows
  FROM obs_window o
  CROSS JOIN current_geo_versions cg
  GROUP BY o.obs_date, cg.geo_version
),
mismatched_obs_dates AS (
  SELECT
    e.obs_date,
    cg.geo_version AS candidate_geo_version
  FROM expected_interior_dates e
  CROSS JOIN current_geo_versions cg
  LEFT JOIN obs_date_status s
    ON s.obs_date = e.obs_date
    AND s.candidate_geo_version = cg.geo_version
  WHERE s.total_rows IS NULL
    OR s.mismatched_rows > 0
),
stale_interior_events AS (
  SELECT
    v.event_time,
    v.account_id,
    v.access_key_id,
    v.geo_country,
    v.asn,
    m.obs_date,
    m.candidate_geo_version
  FROM $v_api_activity v
  INNER JOIN candidate_keys ck
    ON ck.account_id = v.account_id
    AND ck.access_key_id = v.access_key_id
  INNER JOIN mismatched_obs_dates m
    ON CAST(v.event_time AS DATE) = m.obs_date
  WHERE v.event_time >= date_add('day', -CAST($param_baseline_days AS integer), CAST(date_trunc('day', $anchor_start) AS timestamp(6)))
    AND v.event_time < CAST($anchor_end AS timestamp(6))
    AND v.account_id IS NOT NULL
    AND v.account_id <> ''
    AND v.access_key_id IS NOT NULL
    AND v.access_key_id <> ''
    AND v.access_key_id LIKE 'AKIA%'
),
stale_interior_locations AS (
  SELECT
    account_id,
    access_key_id,
    CAST('country' AS varchar) AS location_kind,
    geo_country AS location_value,
    obs_date,
    candidate_geo_version
  FROM stale_interior_events
  WHERE geo_country IS NOT NULL
    AND geo_country <> ''

  UNION ALL

  SELECT
    account_id,
    access_key_id,
    CAST('asn' AS varchar) AS location_kind,
    CAST(asn AS varchar) AS location_value,
    obs_date,
    candidate_geo_version
  FROM stale_interior_events
  WHERE asn IS NOT NULL
),
prior_from_obs AS (
  SELECT DISTINCT
    c.event_uid,
    c.location_kind
  FROM first_candidates c
  JOIN obs_window o
    ON o.account_id = c.account_id
    AND o.access_key_id = c.access_key_id
    AND o.location_kind = c.location_kind
    AND o.location_value = c.location_value
    AND o.geo_version = c.geo_version
    AND o.obs_date > CAST(date_add('day', -CAST($param_baseline_days AS integer), c.event_time) AS DATE)
    AND o.obs_date < CAST(c.event_time AS DATE)
),
prior_from_stale_interior AS (
  SELECT DISTINCT
    c.event_uid,
    c.location_kind
  FROM first_candidates c
  JOIN stale_interior_locations p
    ON p.account_id = c.account_id
    AND p.access_key_id = c.access_key_id
    AND p.location_kind = c.location_kind
    AND p.location_value = c.location_value
    AND p.candidate_geo_version = c.geo_version
    AND p.obs_date > CAST(date_add('day', -CAST($param_baseline_days AS integer), c.event_time) AS DATE)
    AND p.obs_date < CAST(c.event_time AS DATE)
),
prior_from_lower AS (
  SELECT DISTINCT
    c.event_uid,
    c.location_kind
  FROM first_candidates c
  JOIN lower_boundary_locations p
    ON p.account_id = c.account_id
    AND p.access_key_id = c.access_key_id
    AND p.location_kind = c.location_kind
    AND p.location_value = c.location_value
    AND p.event_time >= date_add('day', -CAST($param_baseline_days AS integer), c.event_time)
    AND p.event_time < c.event_time
),
prior_from_upper AS (
  SELECT DISTINCT
    c.event_uid,
    c.location_kind
  FROM first_candidates c
  JOIN upper_boundary_locations p
    ON p.account_id = c.account_id
    AND p.access_key_id = c.access_key_id
    AND p.location_kind = c.location_kind
    AND p.location_value = c.location_value
    AND p.event_time >= date_add('day', -CAST($param_baseline_days AS integer), c.event_time)
    AND p.event_time < c.event_time
),
prior_matched AS (
  SELECT event_uid, location_kind FROM prior_from_obs
  UNION
  SELECT event_uid, location_kind FROM prior_from_stale_interior
  UNION
  SELECT event_uid, location_kind FROM prior_from_lower
  UNION
  SELECT event_uid, location_kind FROM prior_from_upper
),
key_earliest AS (
  SELECT
    account_id,
    access_key_id,
    MIN(first_event_time) AS earliest_event_time
  FROM (
    SELECT
      account_id,
      access_key_id,
      first_event_time
    FROM $obs_key_location_daily
    WHERE obs_date <= CAST(date_add('day', -CAST($param_baseline_days AS integer), $anchor_end) AS DATE)
      AND access_key_id LIKE 'AKIA%'
    UNION ALL
    SELECT
      account_id,
      access_key_id,
      event_time AS first_event_time
    FROM lower_boundary_locations
  ) history
  GROUP BY account_id, access_key_id
)
SELECT
  concat(c.dimension, ':', c.event_uid) AS occurrence_key,
  c.event_time AS anchor_time,
  c.account_id,
  c.access_key_id,
  c.dimension,
  CASE
    WHEN ke.earliest_event_time IS NOT NULL
      AND ke.earliest_event_time <= date_add('day', -CAST($param_baseline_days AS integer), c.event_time)
      THEN CAST('medium' AS varchar)
    ELSE CAST('low' AS varchar)
  END AS severity,
  c.event_time AS condition_event_time,
  c._staged_at AS condition_staged_at,
  json_format(CAST(ARRAY[c.event_uid] AS JSON)) AS evidence_event_uids,
  CAST(1 AS integer) AS event_count,
  c.geo_version AS geo_version,
  CASE
    WHEN ke.earliest_event_time IS NOT NULL
      AND ke.earliest_event_time <= date_add('day', -CAST($param_baseline_days AS integer), c.event_time)
      THEN CAST('high' AS varchar)
    ELSE CAST('low' AS varchar)
  END AS baseline_confidence
FROM first_candidates c
LEFT JOIN prior_matched pm
  ON pm.event_uid = c.event_uid
  AND pm.location_kind = c.location_kind
LEFT JOIN key_earliest ke
  ON ke.account_id = c.account_id
  AND ke.access_key_id = c.access_key_id
WHERE pm.event_uid IS NULL
