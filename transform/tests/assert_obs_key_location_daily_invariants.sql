-- Enforce grain uniqueness, count/time bounds, location validity, and source date consistency on obs_key_location_daily (#33).

WITH dupes AS (
  SELECT
    'duplicate_grain' AS violation,
    obs_date,
    account_id,
    access_key_id,
    location_kind,
    location_value
  FROM {{ ref('obs_key_location_daily') }}
  GROUP BY obs_date, account_id, access_key_id, location_kind, location_value
  HAVING COUNT(*) > 1
),
bad_rows AS (
  SELECT
    CASE
      WHEN event_count < 1 THEN 'non_positive_event_count'
      WHEN first_event_time > last_event_time THEN 'inverted_event_times'
      WHEN CAST(first_event_time AS DATE) <> obs_date THEN 'first_event_date_mismatch'
      WHEN CAST(last_event_time AS DATE) <> obs_date THEN 'last_event_date_mismatch'
      WHEN location_value = '' THEN 'empty_location_value'
      WHEN location_kind = 'asn' AND TRY_CAST(location_value AS BIGINT) IS NULL THEN 'invalid_asn_value'
      WHEN geo_version IS NULL OR geo_version = '' THEN 'missing_geo_version'
      WHEN _source_start_date > obs_date OR obs_date > _source_end_date THEN 'source_date_bounds_invalid'
      ELSE 'unknown'
    END AS violation,
    obs_date,
    account_id,
    access_key_id,
    location_kind,
    location_value
  FROM {{ ref('obs_key_location_daily') }}
  WHERE event_count < 1
     OR first_event_time > last_event_time
     OR CAST(first_event_time AS DATE) <> obs_date
     OR CAST(last_event_time AS DATE) <> obs_date
     OR location_value = ''
     OR (location_kind = 'asn' AND TRY_CAST(location_value AS BIGINT) IS NULL)
     OR geo_version IS NULL
     OR geo_version = ''
     OR _source_start_date > obs_date
     OR obs_date > _source_end_date
)
SELECT * FROM dupes
UNION ALL
SELECT * FROM bad_rows
