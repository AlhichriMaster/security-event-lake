SELECT count(*) AS violations FROM (
  SELECT DISTINCT "event_uid" FROM (SELECT * FROM "sec_live_landing"."api_activity" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')))
) source
WHERE NOT EXISTS (SELECT 1 FROM "sec_live_staged"."api_activity" target WHERE target."event_uid" = source."event_uid")
