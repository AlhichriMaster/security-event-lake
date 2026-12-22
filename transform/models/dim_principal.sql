{%- set bound_start = var('start', none) -%}
{%- set bound_end = var('end', none) -%}
{%- set stage_suffix = var('stage_suffix', none) -%}
{%- set stage_location = var('stage_location', none) -%}
{%- set is_bounded = (bound_start is not none or bound_end is not none) -%}
{%- set model_alias = (
  'dim_principal__window_'
  ~ ((bound_start | replace('-', '')) if bound_start is not none else 'begin')
  ~ '_'
  ~ ((bound_end | replace('-', '')) if bound_end is not none else 'latest')
  if is_bounded
  else ('dim_principal' ~ stage_suffix if stage_suffix is not none else 'dim_principal')
) -%}
{{
  config(
    materialized='table',
    table_type='iceberg',
    format='parquet',
    write_compression='zstd',
    alias=model_alias,
    external_location=(
      stage_location
      if (not is_bounded and stage_suffix is not none and stage_location is not none)
      else none
    )
  )
}}

-- SCD2 dim_principal built directly from all archived IAM snapshots (#26, docs/plan.md 6.5).
-- Recomputable via full backfill or bounded --vars '{start: YYYY-MM-DD, end: YYYY-MM-DD}'.
WITH raw_rows AS (
  SELECT *
  FROM {{ source('landing', 'iam_inventory') }}
  WHERE 1 = 1
  {% if var('start', none) is not none %}
    AND ingest_date >= '{{ var("start") }}'
  {% endif %}
  {% if var('end', none) is not none %}
    AND ingest_date <= '{{ var("end") }}'
  {% endif %}
),
source_bounds AS (
  SELECT
    min(ingest_date) AS _source_start_date,
    max(ingest_date) AS _source_end_date
  FROM raw_rows
),
account_snapshots_ranked AS (
  SELECT
    account_id,
    snapshot_at,
    snapshot_run_id,
    row_number() OVER (
      PARTITION BY account_id, snapshot_at
      ORDER BY snapshot_run_id DESC
    ) AS _run_rn
  FROM raw_rows
  WHERE record_type = 'account_snapshot'
),
account_snapshots AS (
  SELECT
    account_id,
    snapshot_at,
    snapshot_run_id,
    row_number() OVER (
      PARTITION BY account_id
      ORDER BY snapshot_at ASC
    ) AS snapshot_seq,
    min(snapshot_at) OVER (
      PARTITION BY account_id
    ) AS first_snapshot_at
  FROM account_snapshots_ranked
  WHERE _run_rn = 1
),
principal_observations_ranked AS (
  SELECT
    p.account_id,
    s.snapshot_seq,
    s.snapshot_at,
    s.first_snapshot_at,
    p.principal_key,
    p.principal_arn,
    p.principal_id,
    p.principal_type,
    p.principal_name,
    p.path,
    p.created_at,
    p.has_console,
    p.mfa_enabled,
    p.access_key_ids,
    p.active_access_key_count,
    p.policies,
    p.permissions_boundary_arn,
    p.groups,
    row_number() OVER (
      PARTITION BY p.account_id, s.snapshot_seq, p.principal_key
      ORDER BY p.principal_id ASC
    ) AS _obs_rn
  FROM raw_rows AS p
  INNER JOIN account_snapshots AS s
    ON p.account_id = s.account_id
   AND p.snapshot_at = s.snapshot_at
   AND p.snapshot_run_id = s.snapshot_run_id
  WHERE p.record_type = 'principal'
    AND p.principal_key IS NOT NULL
),
principal_observations AS (
  SELECT
    account_id,
    snapshot_seq,
    snapshot_at,
    first_snapshot_at,
    principal_key,
    principal_arn,
    principal_id,
    principal_type,
    principal_name,
    path,
    created_at,
    has_console,
    mfa_enabled,
    access_key_ids,
    active_access_key_count,
    policies,
    permissions_boundary_arn,
    groups
  FROM principal_observations_ranked
  WHERE _obs_rn = 1
),
observed_principals AS (
  SELECT
    account_id,
    principal_key,
    min(snapshot_seq) AS first_observed_seq
  FROM principal_observations
  GROUP BY account_id, principal_key
),
principal_grid AS (
  SELECT
    op.account_id,
    op.principal_key,
    op.first_observed_seq,
    s.snapshot_seq,
    s.snapshot_at,
    s.first_snapshot_at,
    obs.principal_key IS NULL AS is_deleted,
    last_value(obs.principal_arn) IGNORE NULLS OVER (
      PARTITION BY op.account_id, op.principal_key
      ORDER BY s.snapshot_seq ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS principal_arn,
    last_value(obs.principal_id) IGNORE NULLS OVER (
      PARTITION BY op.account_id, op.principal_key
      ORDER BY s.snapshot_seq ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS principal_id,
    last_value(obs.principal_type) IGNORE NULLS OVER (
      PARTITION BY op.account_id, op.principal_key
      ORDER BY s.snapshot_seq ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS principal_type,
    last_value(obs.principal_name) IGNORE NULLS OVER (
      PARTITION BY op.account_id, op.principal_key
      ORDER BY s.snapshot_seq ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS principal_name,
    last_value(obs.path) IGNORE NULLS OVER (
      PARTITION BY op.account_id, op.principal_key
      ORDER BY s.snapshot_seq ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS path,
    last_value(obs.created_at) IGNORE NULLS OVER (
      PARTITION BY op.account_id, op.principal_key
      ORDER BY s.snapshot_seq ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS created_at,
    CASE WHEN obs.principal_key IS NOT NULL THEN obs.has_console ELSE CAST(NULL AS boolean) END AS has_console,
    CASE WHEN obs.principal_key IS NOT NULL THEN obs.mfa_enabled ELSE CAST(NULL AS boolean) END AS mfa_enabled,
    CASE WHEN obs.principal_key IS NOT NULL THEN obs.access_key_ids ELSE CAST(NULL AS ARRAY(VARCHAR)) END AS access_key_ids,
    CASE WHEN obs.principal_key IS NOT NULL THEN obs.active_access_key_count ELSE CAST(NULL AS integer) END AS active_access_key_count,
    CASE WHEN obs.principal_key IS NOT NULL THEN obs.policies ELSE CAST(NULL AS ARRAY(VARCHAR)) END AS policies,
    CASE WHEN obs.principal_key IS NOT NULL THEN obs.permissions_boundary_arn ELSE CAST(NULL AS varchar) END AS permissions_boundary_arn,
    CASE WHEN obs.principal_key IS NOT NULL THEN obs.groups ELSE CAST(NULL AS ARRAY(VARCHAR)) END AS groups
  FROM observed_principals AS op
  INNER JOIN account_snapshots AS s
    ON op.account_id = s.account_id
   AND s.snapshot_seq >= op.first_observed_seq
  LEFT JOIN principal_observations AS obs
    ON op.account_id = obs.account_id
   AND op.principal_key = obs.principal_key
   AND s.snapshot_seq = obs.snapshot_seq
),
signed_states AS (
  SELECT
    account_id,
    principal_key,
    first_observed_seq,
    snapshot_seq,
    snapshot_at,
    first_snapshot_at,
    principal_arn,
    principal_id,
    principal_type,
    principal_name,
    path,
    created_at,
    has_console,
    mfa_enabled,
    access_key_ids,
    active_access_key_count,
    policies,
    permissions_boundary_arn,
    groups,
    is_deleted,
    json_format(CAST(ARRAY[
      CASE WHEN is_deleted THEN '1' ELSE '0' END,
      coalesce(concat('s:', principal_arn), 'n'),
      coalesce(concat('s:', principal_id), 'n'),
      coalesce(concat('s:', principal_type), 'n'),
      coalesce(concat('s:', principal_name), 'n'),
      coalesce(concat('s:', path), 'n'),
      coalesce(date_format(created_at, '%Y-%m-%dT%H:%i:%sZ'), 'n'),
      CASE WHEN has_console IS NULL THEN 'n' WHEN has_console THEN '1' ELSE '0' END,
      CASE WHEN mfa_enabled IS NULL THEN 'n' WHEN mfa_enabled THEN '1' ELSE '0' END,
      CASE WHEN access_key_ids IS NULL THEN 'n' ELSE concat('a:', json_format(CAST(access_key_ids AS JSON))) END,
      coalesce(concat('i:', CAST(active_access_key_count AS varchar)), 'n'),
      CASE WHEN policies IS NULL THEN 'n' ELSE concat('a:', json_format(CAST(policies AS JSON))) END,
      coalesce(concat('s:', permissions_boundary_arn), 'n'),
      CASE WHEN groups IS NULL THEN 'n' ELSE concat('a:', json_format(CAST(groups AS JSON))) END
    ] AS JSON)) AS state_signature
  FROM principal_grid
),
state_transitions AS (
  SELECT
    *,
    lag(state_signature) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY snapshot_seq ASC
    ) AS prev_state_signature
  FROM signed_states
),
known_intervals AS (
  SELECT
    account_id,
    principal_key,
    principal_arn,
    principal_id,
    principal_type,
    principal_name,
    path,
    created_at,
    has_console,
    mfa_enabled,
    access_key_ids,
    active_access_key_count,
    policies,
    permissions_boundary_arn,
    groups,
    snapshot_at AS valid_from,
    lead(snapshot_at) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY snapshot_seq ASC
    ) AS valid_to,
    lead(snapshot_at) OVER (
      PARTITION BY account_id, principal_key
      ORDER BY snapshot_seq ASC
    ) IS NULL AS is_current,
    is_deleted,
    true AS principal_state_known
  FROM state_transitions
  WHERE prev_state_signature IS NULL
     OR prev_state_signature <> state_signature
),
pre_snapshot_unknown AS (
  SELECT
    account_id,
    principal_key,
    principal_arn,
    principal_id,
    principal_type,
    principal_name,
    path,
    created_at,
    CAST(NULL AS boolean) AS has_console,
    CAST(NULL AS boolean) AS mfa_enabled,
    CAST(NULL AS ARRAY(VARCHAR)) AS access_key_ids,
    CAST(NULL AS integer) AS active_access_key_count,
    CAST(NULL AS ARRAY(VARCHAR)) AS policies,
    CAST(NULL AS varchar) AS permissions_boundary_arn,
    CAST(NULL AS ARRAY(VARCHAR)) AS groups,
    TIMESTAMP '1970-01-01 00:00:00' AS valid_from,
    first_snapshot_at AS valid_to,
    false AS is_current,
    false AS is_deleted,
    false AS principal_state_known
  FROM principal_observations
  WHERE snapshot_seq = 1
    AND first_snapshot_at > TIMESTAMP '1970-01-01 00:00:00'
    AND (created_at IS NULL OR created_at < first_snapshot_at)
),
combined AS (
  SELECT * FROM pre_snapshot_unknown
  UNION ALL
  SELECT * FROM known_intervals
)
SELECT
  concat(
    c.account_id,
    '|',
    c.principal_key,
    '|',
    date_format(c.valid_from, '%Y-%m-%dT%H:%i:%sZ'),
    '|',
    CASE WHEN c.principal_state_known THEN 'known' ELSE 'unknown' END
  ) AS principal_version_id,
  c.account_id,
  c.principal_key,
  c.principal_arn,
  c.principal_id,
  c.principal_type,
  c.principal_name,
  c.path,
  CAST(c.created_at AS timestamp(6)) AS created_at,
  c.has_console,
  c.mfa_enabled,
  c.access_key_ids,
  c.active_access_key_count,
  c.policies,
  c.permissions_boundary_arn,
  c.groups,
  CAST(c.valid_from AS timestamp(6)) AS valid_from,
  CAST(c.valid_to AS timestamp(6)) AS valid_to,
  c.is_current,
  c.is_deleted,
  c.principal_state_known,
  '{{ invocation_id }}' AS _run_id,
  {% if var('built_at', none) is not none %}
  CAST(TIMESTAMP '{{ var("built_at") }}' AS timestamp(6)) AS _built_at,
  {% else %}
  CAST(CURRENT_TIMESTAMP AS timestamp(6)) AS _built_at,
  {% endif %}
  b._source_start_date,
  b._source_end_date
FROM combined AS c
CROSS JOIN source_bounds AS b
