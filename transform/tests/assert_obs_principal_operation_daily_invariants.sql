-- Enforce grain uniqueness, count/time bounds, and source date consistency on obs_principal_operation_daily (#33).

WITH dupes AS (
  SELECT
    'duplicate_grain' AS violation,
    obs_date,
    account_id,
    principal_key,
    event_source,
    event_name
  FROM {{ ref('obs_principal_operation_daily') }}
  GROUP BY obs_date, account_id, principal_key, event_source, event_name
  HAVING COUNT(*) > 1
),
bad_rows AS (
  SELECT
    CASE
      WHEN event_count < 1 THEN 'non_positive_event_count'
      WHEN success_count < 0 OR success_count > event_count THEN 'invalid_success_count'
      WHEN first_event_time > last_event_time THEN 'inverted_event_times'
      WHEN CAST(first_event_time AS DATE) <> obs_date THEN 'first_event_date_mismatch'
      WHEN CAST(last_event_time AS DATE) <> obs_date THEN 'last_event_date_mismatch'
      WHEN _source_start_date > obs_date OR obs_date > _source_end_date THEN 'source_date_bounds_invalid'
      ELSE 'unknown'
    END AS violation,
    obs_date,
    account_id,
    principal_key,
    event_source,
    event_name
  FROM {{ ref('obs_principal_operation_daily') }}
  WHERE event_count < 1
     OR success_count < 0
     OR success_count > event_count
     OR first_event_time > last_event_time
     OR CAST(first_event_time AS DATE) <> obs_date
     OR CAST(last_event_time AS DATE) <> obs_date
     OR _source_start_date > obs_date
     OR obs_date > _source_end_date
)
SELECT * FROM dupes
UNION ALL
SELECT * FROM bad_rows
