{%- set start_var = var('start', none) -%}
{%- set end_var = var('end', none) -%}
{%- set touched_raw = var('obs_touched_dates', none) -%}
{%- set staged_cutoff = var('obs_staged_cutoff', none) -%}
{%- set has_bounds = start_var is not none or end_var is not none -%}
{%- set touched = (touched_raw | sort) if touched_raw is not none else none -%}
{%- if has_bounds -%}
  {%- set inc_preds = [] -%}
  {%- if start_var is not none -%}
    {%- do inc_preds.append("target.obs_date >= DATE '" ~ start_var ~ "'") -%}
  {%- endif -%}
  {%- if end_var is not none -%}
    {%- do inc_preds.append("target.obs_date <= DATE '" ~ end_var ~ "'") -%}
  {%- endif -%}
{%- elif touched is not none -%}
  {%- if touched | length == 0 -%}
    {%- set inc_preds = ['1 = 0'] -%}
  {%- else -%}
    {%- set inc_preds = ["target.obs_date IN (DATE '" ~ (touched | join("', DATE '")) ~ "')"] -%}
  {%- endif -%}
{%- else -%}
  {%- set inc_preds = none -%}
{%- endif -%}
{{
  config(
    materialized='incremental',
    table_type='iceberg',
    incremental_strategy='merge',
    format='parquet',
    write_compression='zstd',
    partitioned_by=['obs_date'],
    unique_key=['obs_date', 'account_id', 'principal_key', 'event_source', 'event_name'],
    incremental_predicates=inc_preds
  )
}}

WITH scoped_events AS (
  SELECT
    CAST(event_time AS DATE) AS obs_date,
    account_id,
    principal_key,
    event_source,
    event_name,
    error_code,
    event_time,
    _staged_at
  FROM {{ source('staged', 'api_activity') }}
  WHERE event_time IS NOT NULL
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND principal_key IS NOT NULL
    AND principal_key <> ''
    AND event_source IS NOT NULL
    AND event_source <> ''
    AND event_name IS NOT NULL
    AND event_name <> ''
    {%- if has_bounds %}
      {%- if start_var is not none %}
    AND event_time >= CAST(TIMESTAMP '{{ start_var }} 00:00:00' AS timestamp(6))
      {%- endif %}
      {%- if end_var is not none %}
    AND event_time < CAST(TIMESTAMP '{{ end_var }} 00:00:00' AS timestamp(6)) + INTERVAL '1' DAY
      {%- endif %}
    {%- elif is_incremental() and touched is not none %}
      {%- if touched | length == 0 %}
    AND 1 = 0
      {%- else %}
    AND event_time >= CAST(TIMESTAMP '{{ touched[0] }} 00:00:00' AS timestamp(6))
    AND event_time < CAST(TIMESTAMP '{{ touched[-1] }} 00:00:00' AS timestamp(6)) + INTERVAL '1' DAY
    AND CAST(event_time AS DATE) IN (DATE '{{ touched | join("', DATE '") }}')
        {%- if staged_cutoff is not none %}
    AND _staged_at <= CAST(TIMESTAMP '{{ staged_cutoff }}' AS timestamp(6))
        {%- endif %}
      {%- endif %}
    {%- elif staged_cutoff is not none %}
    AND _staged_at <= CAST(TIMESTAMP '{{ staged_cutoff }}' AS timestamp(6))
    {%- endif %}
),
aggregated AS (
  SELECT
    obs_date,
    account_id,
    principal_key,
    event_source,
    event_name,
    COUNT(*) AS event_count,
    SUM(CASE WHEN error_code IS NULL THEN 1 ELSE 0 END) AS success_count,
    CAST(MIN(event_time) AS timestamp(6)) AS first_event_time,
    CAST(MAX(event_time) AS timestamp(6)) AS last_event_time,
    CAST(MAX(_staged_at) AS timestamp(6)) AS max_staged_at
  FROM scoped_events
  GROUP BY obs_date, account_id, principal_key, event_source, event_name
)
SELECT
  obs_date,
  account_id,
  principal_key,
  event_source,
  event_name,
  event_count,
  success_count,
  first_event_time,
  last_event_time,
  max_staged_at,
  '{{ invocation_id }}' AS _run_id,
  {%- if var('built_at', none) is not none %}
  CAST(TIMESTAMP '{{ var("built_at") }}' AS timestamp(6)) AS _built_at,
  {%- else %}
  CAST(CURRENT_TIMESTAMP AS timestamp(6)) AS _built_at,
  {%- endif %}
  MIN(obs_date) OVER () AS _source_start_date,
  MAX(obs_date) OVER () AS _source_end_date
FROM aggregated
