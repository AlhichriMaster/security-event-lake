-- Singular dbt test verifying SCD2 invariants on dim_principal (0 rows = pass).
WITH ordered AS (
  SELECT
    *,
    lag(valid_to) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY valid_from ASC
    ) AS prev_valid_to,
    lag(valid_from) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY valid_from ASC
    ) AS prev_valid_from
  FROM {{ ref('dim_principal') }}
),
row_violations AS (
  SELECT
    account_id,
    principal_key,
    valid_from,
    CASE
      WHEN principal_version_id IS NULL
        OR account_id IS NULL
        OR principal_key IS NULL
        OR principal_arn IS NULL
        OR principal_id IS NULL
        OR principal_type IS NULL
        OR principal_name IS NULL
        OR valid_from IS NULL
        OR is_current IS NULL
        OR is_deleted IS NULL
        OR principal_state_known IS NULL
        THEN 'null_required_column'
      WHEN valid_to IS NOT NULL AND valid_from >= valid_to
        THEN 'invalid_interval_bounds'
      WHEN (is_current AND valid_to IS NOT NULL) OR (NOT is_current AND valid_to IS NULL)
        THEN 'is_current_mismatch'
      WHEN NOT principal_state_known AND valid_from <> TIMESTAMP '1970-01-01 00:00:00'
        THEN 'unknown_state_bad_valid_from'
      WHEN NOT principal_state_known AND valid_to IS NULL
        THEN 'unknown_state_null_valid_to'
      WHEN NOT principal_state_known AND (is_current OR is_deleted)
        THEN 'unknown_state_invalid_flags'
      WHEN (NOT principal_state_known OR is_deleted) AND (
        has_console IS NOT NULL
        OR mfa_enabled IS NOT NULL
        OR access_key_ids IS NOT NULL
        OR active_access_key_count IS NOT NULL
        OR policies IS NOT NULL
        OR permissions_boundary_arn IS NOT NULL
        OR groups IS NOT NULL
      )
        THEN 'non_null_posture_when_unknown_or_deleted'
      ELSE NULL
    END AS violation
  FROM ordered
),
adjacent_violations AS (
  SELECT
    account_id,
    principal_key,
    valid_from,
    CASE
      WHEN prev_valid_from IS NOT NULL AND prev_valid_to IS NULL
        THEN 'earlier_row_has_null_valid_to'
      WHEN prev_valid_to IS NOT NULL AND prev_valid_to > valid_from
        THEN 'overlapping_intervals'
      WHEN prev_valid_to IS NOT NULL AND prev_valid_to < valid_from
        THEN 'gap_between_intervals'
      ELSE NULL
    END AS violation
  FROM ordered
  WHERE prev_valid_from IS NOT NULL
),
current_count_violations AS (
  SELECT
    account_id,
    principal_key,
    max(valid_from) AS valid_from,
    'expected_exactly_one_current_row' AS violation
  FROM ordered
  GROUP BY account_id, principal_key
  HAVING sum(CASE WHEN is_current THEN 1 ELSE 0 END) <> 1
)
SELECT account_id, principal_key, valid_from, violation
FROM row_violations
WHERE violation IS NOT NULL
UNION ALL
SELECT account_id, principal_key, valid_from, violation
FROM adjacent_violations
WHERE violation IS NOT NULL
UNION ALL
SELECT account_id, principal_key, valid_from, violation
FROM current_count_violations
