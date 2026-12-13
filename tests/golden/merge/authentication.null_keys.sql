SELECT count(*) AS violations FROM "sec_live_staged"."authentication"
WHERE ("_staged_at" = CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6)) OR CAST(event_time AS date) IN (SELECT DISTINCT CAST(event_time AS date) FROM (SELECT * FROM "sec_live_landing"."authentication" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6)))))
  AND ("event_uid" IS NULL OR "event_time" IS NULL)
