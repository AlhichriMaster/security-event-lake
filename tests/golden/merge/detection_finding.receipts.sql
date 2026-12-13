WITH receipts AS (
  SELECT arrival_date, arrival_hour, object_hash, source_file, "_run_id", "_ingested_at",
    element_at(rows_per_table, 'detection_finding') AS expected
  FROM "sec_live_landing"."receipts" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:17:45.000000' AS timestamp(6))
), landed AS (
  SELECT arrival_date, arrival_hour,
    regexp_extract("$path", '/([0-9a-f]{64})[.]parquet$', 1) AS object_hash,
    "_source_file" AS source_file, "_run_id", "_ingested_at", count(*) AS actual
  FROM "sec_live_landing"."detection_finding" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01'))
  GROUP BY 1, 2, 3, 4, 5, 6
)
SELECT count(*) AS violations,
  coalesce(sum(receipts.expected), 0) AS expected,
  coalesce(sum(coalesce(landed.actual, 0)), 0) AS actual
FROM receipts LEFT JOIN landed
  ON receipts.arrival_date = landed.arrival_date AND receipts.arrival_hour = landed.arrival_hour
  AND receipts.object_hash = landed.object_hash AND receipts.source_file = landed.source_file
  AND receipts."_run_id" = landed."_run_id"
  AND receipts."_ingested_at" = landed."_ingested_at"
WHERE (receipts.expected IS NULL OR receipts.expected <> coalesce(landed.actual, 0))
  AND NOT EXISTS (
    SELECT 1 FROM landed newer
    WHERE newer.arrival_date = receipts.arrival_date AND newer.arrival_hour = receipts.arrival_hour
      AND newer.object_hash = receipts.object_hash AND newer.source_file = receipts.source_file
      AND newer."_run_id" <> receipts."_run_id"
      AND newer."_ingested_at" > receipts."_ingested_at"
  )
