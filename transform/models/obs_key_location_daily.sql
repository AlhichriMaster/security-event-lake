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
    unique_key=['obs_date', 'account_id', 'access_key_id', 'location_kind', 'location_value'],
    incremental_predicates=inc_preds
  )
}}

WITH scoped_events AS (
  SELECT
    CAST(event_time AS DATE) AS obs_date,
    account_id,
    access_key_id,
    geo_country,
    asn,
    geo_version,
    event_time,
    _staged_at
  FROM {{ ref('v_api_activity') }}
  WHERE event_time IS NOT NULL
    AND account_id IS NOT NULL
    AND account_id <> ''
    AND access_key_id IS NOT NULL
    AND access_key_id <> ''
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
locations AS (
  SELECT
    obs_date,
    account_id,
    access_key_id,
    'country' AS location_kind,
    geo_country AS location_value,
    geo_version,
    event_time,
    _staged_at
  FROM scoped_events
  WHERE geo_country IS NOT NULL
    AND geo_country <> ''

  UNION ALL

  SELECT
    obs_date,
    account_id,
    access_key_id,
    'asn' AS location_kind,
    CAST(asn AS VARCHAR) AS location_value,
    geo_version,
    event_time,
    _staged_at
  FROM scoped_events
  WHERE asn IS NOT NULL
),
aggregated AS (
  SELECT
    obs_date,
    account_id,
    access_key_id,
    location_kind,
    location_value,
    COUNT(*) AS event_count,
    CAST(MIN(event_time) AS timestamp(6)) AS first_event_time,
    CAST(MAX(event_time) AS timestamp(6)) AS last_event_time,
    CAST(MAX(_staged_at) AS timestamp(6)) AS max_staged_at,
    MAX(geo_version) AS geo_version
  FROM locations
  GROUP BY obs_date, account_id, access_key_id, location_kind, location_value
)
SELECT
  obs_date,
  account_id,
  access_key_id,
  location_kind,
  location_value,
  event_count,
  first_event_time,
  last_event_time,
  max_staged_at,
  geo_version,
  '{{ invocation_id }}' AS _run_id,
  {%- if var('built_at', none) is not none %}
  CAST(TIMESTAMP '{{ var("built_at") }}' AS timestamp(6)) AS _built_at,
  {%- else %}
  CAST(CURRENT_TIMESTAMP AS timestamp(6)) AS _built_at,
  {%- endif %}
  MIN(obs_date) OVER () AS _source_start_date,
  MAX(obs_date) OVER () AS _source_end_date
FROM aggregated
