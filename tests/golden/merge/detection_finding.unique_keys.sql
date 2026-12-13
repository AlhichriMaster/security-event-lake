SELECT count(*) AS violations FROM (
  SELECT "finding_id", "updated_at" FROM "sec_live_staged"."detection_finding"
  WHERE event_time >= CAST(TIMESTAMP '2026-12-12 00:00:00.000000' AS timestamp(6)) AND event_time < CAST(TIMESTAMP '2026-12-14 00:00:00.000000' AS timestamp(6))
    AND CAST(event_time AS date) IN (SELECT DISTINCT CAST(event_time AS date) FROM (SELECT * FROM "sec_live_landing"."detection_finding" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:17:45.000000' AS timestamp(6))))
  GROUP BY "finding_id", "updated_at" HAVING count(*) > 1
) duplicates
