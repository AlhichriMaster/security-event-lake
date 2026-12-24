{%- set stage_suffix = var('stage_suffix', none) -%}
{{
  config(
    materialized='table',
    table_type='iceberg',
    format='parquet',
    write_compression='zstd',
    partitioned_by=['range_kind'],
    alias=('geo_ranges' ~ stage_suffix if stage_suffix is not none else 'geo_ranges')
  )
}}

WITH city_block_runs AS (
  SELECT
    ingest_date,
    refresh_run_id,
    data_origin,
    MAX(ingested_at) AS ingested_at
  FROM {{ source('landing', 'geoip_city_blocks_ipv4') }}
  {% if var('ingest_date', none) is not none %}
  WHERE ingest_date = '{{ var("ingest_date") }}'
  {% endif %}
  GROUP BY ingest_date, refresh_run_id, data_origin
),
city_location_runs AS (
  SELECT
    ingest_date,
    refresh_run_id,
    data_origin,
    MAX(ingested_at) AS ingested_at
  FROM {{ source('landing', 'geoip_city_locations_en') }}
  {% if var('ingest_date', none) is not none %}
  WHERE ingest_date = '{{ var("ingest_date") }}'
  {% endif %}
  GROUP BY ingest_date, refresh_run_id, data_origin
),
asn_block_runs AS (
  SELECT
    ingest_date,
    refresh_run_id,
    data_origin,
    MAX(ingested_at) AS ingested_at
  FROM {{ source('landing', 'geoip_asn_blocks_ipv4') }}
  {% if var('ingest_date', none) is not none %}
  WHERE ingest_date = '{{ var("ingest_date") }}'
  {% endif %}
  GROUP BY ingest_date, refresh_run_id, data_origin
),
complete_runs AS (
  SELECT
    cb.ingest_date,
    cb.refresh_run_id,
    cb.data_origin,
    cb.ingested_at
  FROM city_block_runs AS cb
  INNER JOIN city_location_runs AS cl
    ON cb.ingest_date = cl.ingest_date
    AND cb.refresh_run_id = cl.refresh_run_id
    AND cb.data_origin = cl.data_origin
  INNER JOIN asn_block_runs AS ab
    ON cb.ingest_date = ab.ingest_date
    AND cb.refresh_run_id = ab.refresh_run_id
    AND cb.data_origin = ab.data_origin
),
recent_chosen_run AS (
  SELECT
    ingest_date,
    refresh_run_id,
    data_origin
  FROM complete_runs
  {% if var('ingest_date', none) is not none and var('refresh_run_id', none) is not none %}
  WHERE ingest_date = '{{ var("ingest_date") }}'
    AND refresh_run_id = '{{ var("refresh_run_id") }}'
  ORDER BY ingest_date DESC, (CASE WHEN data_origin = 'synthetic' THEN 1 ELSE 0 END) ASC, ingested_at DESC, refresh_run_id DESC
  {% elif var('ingest_date', none) is not none %}
  WHERE ingest_date = '{{ var("ingest_date") }}'
  ORDER BY ingest_date DESC, ingested_at DESC, (CASE WHEN data_origin = 'synthetic' THEN 1 ELSE 0 END) ASC, refresh_run_id DESC
  {% elif var('refresh_run_id', none) is not none %}
  WHERE refresh_run_id = '{{ var("refresh_run_id") }}'
  ORDER BY ingest_date DESC, (CASE WHEN data_origin = 'synthetic' THEN 1 ELSE 0 END) ASC, ingested_at DESC, refresh_run_id DESC
  {% elif var('built_at', none) is not none %}
  WHERE ingest_date >= date_format(CAST(TIMESTAMP '{{ var("built_at") }}' AS DATE) - INTERVAL '35' DAY, '%Y-%m-%d')
  ORDER BY ingest_date DESC, ingested_at DESC, (CASE WHEN data_origin = 'synthetic' THEN 1 ELSE 0 END) ASC, refresh_run_id DESC
  {% else %}
  WHERE ingest_date >= date_format(CURRENT_DATE - INTERVAL '35' DAY, '%Y-%m-%d')
  ORDER BY ingest_date DESC, ingested_at DESC, (CASE WHEN data_origin = 'synthetic' THEN 1 ELSE 0 END) ASC, refresh_run_id DESC
  {% endif %}
  LIMIT 1
),
fallback_chosen_run AS (
  SELECT
    ingest_date,
    refresh_run_id,
    data_origin
  FROM complete_runs
  {% if var('ingest_date', none) is not none or var('refresh_run_id', none) is not none %}
  WHERE 1 = 0
  {% endif %}
  ORDER BY ingest_date DESC, ingested_at DESC, (CASE WHEN data_origin = 'synthetic' THEN 1 ELSE 0 END) ASC, refresh_run_id DESC
  LIMIT 1
),
chosen_run AS (
  SELECT ingest_date, refresh_run_id, data_origin FROM recent_chosen_run
  UNION ALL
  SELECT ingest_date, refresh_run_id, data_origin
  FROM fallback_chosen_run
  WHERE NOT EXISTS (SELECT 1 FROM recent_chosen_run)
),
locations AS (
  SELECT
    l.geoname_id,
    l.country_iso_code,
    l.city_name
  FROM {{ source('landing', 'geoip_city_locations_en') }} AS l
  INNER JOIN chosen_run AS r
    ON l.ingest_date = r.ingest_date
    AND l.refresh_run_id = r.refresh_run_id
    AND l.data_origin = r.data_origin
  {% if var('ingest_date', none) is not none %}
  WHERE l.ingest_date = '{{ var("ingest_date") }}'
  {% endif %}
),
city_ranges AS (
  SELECT
    'city' AS range_kind,
    CAST(t.ip_bucket_16 AS INTEGER) AS ip_bucket_16,
    CAST(cb.ip_start_int AS BIGINT) AS ip_start_int,
    CAST(cb.ip_end_int AS BIGINT) AS ip_end_int,
    cb.network,
    COALESCE(
      loc_primary.country_iso_code,
      loc_registered.country_iso_code,
      loc_represented.country_iso_code
    ) AS geo_country,
    COALESCE(
      loc_primary.city_name,
      loc_registered.city_name,
      loc_represented.city_name
    ) AS geo_city,
    CAST(cb.latitude AS DOUBLE) AS geo_lat,
    CAST(cb.longitude AS DOUBLE) AS geo_lon,
    CAST(NULL AS BIGINT) AS asn,
    CAST(NULL AS VARCHAR) AS asn_org,
    cb.geo_version,
    r.ingest_date AS _source_ingest_date
  FROM {{ source('landing', 'geoip_city_blocks_ipv4') }} AS cb
  INNER JOIN chosen_run AS r
    ON cb.ingest_date = r.ingest_date
    AND cb.refresh_run_id = r.refresh_run_id
    AND cb.data_origin = r.data_origin
  LEFT JOIN locations AS loc_primary
    ON cb.geoname_id = loc_primary.geoname_id
  LEFT JOIN locations AS loc_registered
    ON cb.registered_country_geoname_id = loc_registered.geoname_id
  LEFT JOIN locations AS loc_represented
    ON cb.represented_country_geoname_id = loc_represented.geoname_id
  CROSS JOIN UNNEST(sequence(CAST(cb.start_bucket_16 AS INTEGER), CAST(cb.end_bucket_16 AS INTEGER))) AS t(ip_bucket_16)
  {% if var('ingest_date', none) is not none %}
  WHERE cb.ingest_date = '{{ var("ingest_date") }}'
  {% endif %}
),
asn_ranges AS (
  SELECT
    'asn' AS range_kind,
    CAST(t.ip_bucket_16 AS INTEGER) AS ip_bucket_16,
    CAST(ab.ip_start_int AS BIGINT) AS ip_start_int,
    CAST(ab.ip_end_int AS BIGINT) AS ip_end_int,
    ab.network,
    CAST(NULL AS VARCHAR) AS geo_country,
    CAST(NULL AS VARCHAR) AS geo_city,
    CAST(NULL AS DOUBLE) AS geo_lat,
    CAST(NULL AS DOUBLE) AS geo_lon,
    CAST(ab.autonomous_system_number AS BIGINT) AS asn,
    ab.autonomous_system_organization AS asn_org,
    ab.geo_version,
    r.ingest_date AS _source_ingest_date
  FROM {{ source('landing', 'geoip_asn_blocks_ipv4') }} AS ab
  INNER JOIN chosen_run AS r
    ON ab.ingest_date = r.ingest_date
    AND ab.refresh_run_id = r.refresh_run_id
    AND ab.data_origin = r.data_origin
  CROSS JOIN UNNEST(sequence(CAST(ab.start_bucket_16 AS INTEGER), CAST(ab.end_bucket_16 AS INTEGER))) AS t(ip_bucket_16)
  {% if var('ingest_date', none) is not none %}
  WHERE ab.ingest_date = '{{ var("ingest_date") }}'
  {% endif %}
),
combined AS (
  SELECT * FROM city_ranges
  UNION ALL
  SELECT * FROM asn_ranges
)
SELECT
  range_kind,
  ip_bucket_16,
  ip_start_int,
  ip_end_int,
  network,
  geo_country,
  geo_city,
  geo_lat,
  geo_lon,
  asn,
  asn_org,
  geo_version,
  _source_ingest_date,
  '{{ invocation_id }}' AS _run_id,
  {% if var('built_at', none) is not none %}
  CAST(TIMESTAMP '{{ var("built_at") }}' AS timestamp(6)) AS _built_at
  {% else %}
  CAST(CURRENT_TIMESTAMP AS timestamp(6)) AS _built_at
  {% endif %}
FROM combined
ORDER BY range_kind, ip_bucket_16, ip_start_int
