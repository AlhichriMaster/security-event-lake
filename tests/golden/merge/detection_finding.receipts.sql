WITH receipts AS (
  SELECT arrival_date, arrival_hour, object_hash, source_file,
    element_at(rows_per_table, 'detection_finding') AS expected
  FROM "sec_live_landing"."receipts" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6))
), landed AS (
  SELECT arrival_date, arrival_hour,
    regexp_extract("$path", '/([0-9a-f]{64})[.]parquet$', 1) AS object_hash,
    "_source_file" AS source_file, count(*) AS actual
  FROM "sec_live_landing"."detection_finding" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6))
  GROUP BY 1, 2, 3, 4
)
SELECT count(*) AS violations,
  coalesce(sum(receipts.expected), 0) AS expected,
  coalesce(sum(coalesce(landed.actual, 0)), 0) AS actual
FROM receipts LEFT JOIN landed
  ON receipts.arrival_date = landed.arrival_date AND receipts.arrival_hour = landed.arrival_hour
  AND receipts.object_hash = landed.object_hash AND receipts.source_file = landed.source_file
WHERE receipts.expected IS NULL OR receipts.expected <> coalesce(landed.actual, 0)
