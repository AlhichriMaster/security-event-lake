-- Singular invariant check for curated.geo_ranges (#27).
-- Returns violating rows; zero rows means all invariants hold.
WITH ordered AS (
  SELECT
    range_kind,
    ip_bucket_16,
    ip_start_int,
    ip_end_int,
    network,
    geo_version,
    _source_ingest_date,
    MAX(ip_end_int) OVER (
      PARTITION BY range_kind, ip_bucket_16
      ORDER BY ip_start_int ASC, ip_end_int ASC, network ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
    ) AS prev_max_end_int
  FROM {{ ref('geo_ranges') }}
)
SELECT
  'city' AS range_kind,
  -1 AS ip_bucket_16,
  CAST(-1 AS BIGINT) AS ip_start_int,
  CAST(-1 AS BIGINT) AS ip_end_int,
  '' AS network,
  'missing_city_ranges' AS violation
FROM {{ ref('geo_ranges') }}
HAVING COALESCE(SUM(CASE WHEN range_kind = 'city' THEN 1 ELSE 0 END), 0) = 0

UNION ALL

SELECT
  'asn' AS range_kind,
  -1 AS ip_bucket_16,
  CAST(-1 AS BIGINT) AS ip_start_int,
  CAST(-1 AS BIGINT) AS ip_end_int,
  '' AS network,
  'missing_asn_ranges' AS violation
FROM {{ ref('geo_ranges') }}
HAVING COALESCE(SUM(CASE WHEN range_kind = 'asn' THEN 1 ELSE 0 END), 0) = 0

UNION ALL

SELECT
  range_kind,
  ip_bucket_16,
  ip_start_int,
  ip_end_int,
  network,
  'invalid_bounds_or_metadata' AS violation
FROM ordered
WHERE range_kind NOT IN ('city', 'asn')
  OR ip_bucket_16 IS NULL
  OR ip_bucket_16 < 0
  OR ip_bucket_16 > 65535
  OR ip_start_int IS NULL
  OR ip_end_int IS NULL
  OR ip_start_int < 0
  OR ip_end_int > CAST(4294967295 AS BIGINT)
  OR ip_start_int > ip_end_int
  OR ip_bucket_16 < CAST(FLOOR(CAST(ip_start_int AS DOUBLE) / 65536.0) AS INTEGER)
  OR ip_bucket_16 > CAST(FLOOR(CAST(ip_end_int AS DOUBLE) / 65536.0) AS INTEGER)
  OR geo_version IS NULL
  OR geo_version = ''
  OR _source_ingest_date IS NULL
  OR _source_ingest_date = ''

UNION ALL

SELECT
  range_kind,
  ip_bucket_16,
  ip_start_int,
  ip_end_int,
  network,
  'overlapping_range_in_bucket' AS violation
FROM ordered
WHERE prev_max_end_int IS NOT NULL
  AND prev_max_end_int >= ip_start_int

UNION ALL

SELECT
  range_kind,
  -1 AS ip_bucket_16,
  ip_start_int,
  ip_end_int,
  network,
  'incomplete_bucket_replication' AS violation
FROM {{ ref('geo_ranges') }}
GROUP BY range_kind, network, ip_start_int, ip_end_int
HAVING COUNT(DISTINCT ip_bucket_16)
  <> (
    CAST(FLOOR(CAST(ip_end_int AS DOUBLE) / 65536.0) AS BIGINT)
    - CAST(FLOOR(CAST(ip_start_int AS DOUBLE) / 65536.0) AS BIGINT)
    + 1
  )
