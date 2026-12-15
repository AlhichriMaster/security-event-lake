{{
  config(
    materialized='view'
  )
}}

SELECT
  e.*,
  g_city.geo_country,
  g_city.geo_city,
  g_city.geo_lat,
  g_city.geo_lon,
  g_asn.asn,
  g_asn.asn_org,
  COALESCE(g_city.geo_version, g_asn.geo_version) AS geo_version
FROM {{ source('staged', 'authentication') }} AS e
LEFT JOIN {{ ref('geo_ranges') }} AS g_city
  ON g_city.range_kind = 'city'
  AND e.src_ip IS NOT NULL
  AND regexp_like(e.src_ip, '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$')
  AND TRY_CAST(split_part(e.src_ip, '.', 1) AS BIGINT) BETWEEN 0 AND 255
  AND TRY_CAST(split_part(e.src_ip, '.', 2) AS BIGINT) BETWEEN 0 AND 255
  AND TRY_CAST(split_part(e.src_ip, '.', 3) AS BIGINT) BETWEEN 0 AND 255
  AND TRY_CAST(split_part(e.src_ip, '.', 4) AS BIGINT) BETWEEN 0 AND 255
  AND g_city.ip_bucket_16 = (
    TRY_CAST(split_part(e.src_ip, '.', 1) AS INTEGER) * 256
    + TRY_CAST(split_part(e.src_ip, '.', 2) AS INTEGER)
  )
  AND (
    TRY_CAST(split_part(e.src_ip, '.', 1) AS BIGINT) * CAST(16777216 AS BIGINT)
    + TRY_CAST(split_part(e.src_ip, '.', 2) AS BIGINT) * CAST(65536 AS BIGINT)
    + TRY_CAST(split_part(e.src_ip, '.', 3) AS BIGINT) * CAST(256 AS BIGINT)
    + TRY_CAST(split_part(e.src_ip, '.', 4) AS BIGINT)
  ) BETWEEN g_city.ip_start_int AND g_city.ip_end_int
LEFT JOIN {{ ref('geo_ranges') }} AS g_asn
  ON g_asn.range_kind = 'asn'
  AND e.src_ip IS NOT NULL
  AND regexp_like(e.src_ip, '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$')
  AND TRY_CAST(split_part(e.src_ip, '.', 1) AS BIGINT) BETWEEN 0 AND 255
  AND TRY_CAST(split_part(e.src_ip, '.', 2) AS BIGINT) BETWEEN 0 AND 255
  AND TRY_CAST(split_part(e.src_ip, '.', 3) AS BIGINT) BETWEEN 0 AND 255
  AND TRY_CAST(split_part(e.src_ip, '.', 4) AS BIGINT) BETWEEN 0 AND 255
  AND g_asn.ip_bucket_16 = (
    TRY_CAST(split_part(e.src_ip, '.', 1) AS INTEGER) * 256
    + TRY_CAST(split_part(e.src_ip, '.', 2) AS INTEGER)
  )
  AND (
    TRY_CAST(split_part(e.src_ip, '.', 1) AS BIGINT) * CAST(16777216 AS BIGINT)
    + TRY_CAST(split_part(e.src_ip, '.', 2) AS BIGINT) * CAST(65536 AS BIGINT)
    + TRY_CAST(split_part(e.src_ip, '.', 3) AS BIGINT) * CAST(256 AS BIGINT)
    + TRY_CAST(split_part(e.src_ip, '.', 4) AS BIGINT)
  ) BETWEEN g_asn.ip_start_int AND g_asn.ip_end_int
