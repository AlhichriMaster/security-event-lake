SELECT count(*) AS violations FROM (
  SELECT DISTINCT "event_uid" FROM (SELECT * FROM "sec_live_landing"."authentication" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:17:45.000000' AS timestamp(6)))
) source
WHERE NOT EXISTS (SELECT 1 FROM "sec_live_staged"."authentication" target WHERE target."event_uid" = source."event_uid"
  AND target.event_time BETWEEN CAST(TIMESTAMP '2026-12-12 23:00:00.000' AS timestamp(6)) AND CAST(TIMESTAMP '2026-12-13 01:00:00.000' AS timestamp(6)))
