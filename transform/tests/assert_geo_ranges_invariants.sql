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
  OR ip_start_int > ip_end_int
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
