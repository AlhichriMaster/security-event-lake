SELECT count(*) AS violations FROM (
  SELECT "finding_id", "updated_at" FROM "sec_live_staged"."detection_finding"
  WHERE CAST(event_time AS date) IN (SELECT DISTINCT CAST(event_time AS date) FROM (SELECT * FROM "sec_live_landing"."detection_finding" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6))))
  GROUP BY "finding_id", "updated_at" HAVING count(*) > 1
) duplicates
