SELECT count(*) AS violations FROM (
  SELECT 1 FROM "sec_live_staged"."detection_finding"
  WHERE event_time >= CAST(TIMESTAMP '2026-12-12 00:00:00.000000' AS timestamp(6)) AND event_time < CAST(TIMESTAMP '2026-12-14 00:00:00.000000' AS timestamp(6))
    AND ("_staged_at" = CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6)) OR CAST(event_time AS date) IN (SELECT DISTINCT CAST(event_time AS date) FROM (SELECT * FROM "sec_live_landing"."detection_finding" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:17:45.000000' AS timestamp(6)))))
    AND ("finding_id" IS NULL OR "updated_at" IS NULL OR "event_uid" IS NULL OR "event_time" IS NULL)
  UNION ALL
  SELECT 1 FROM "sec_live_staged"."detection_finding"
  WHERE event_time IS NULL AND "_staged_at" = CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6))
) invalid_rows
