SELECT count(*) AS violations FROM (
  SELECT "event_uid" FROM "sec_live_staged"."authentication"
  WHERE CAST(event_time AS date) IN (SELECT DISTINCT CAST(event_time AS date) FROM (SELECT * FROM "sec_live_landing"."authentication" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01'))))
  GROUP BY "event_uid" HAVING count(*) > 1
) duplicates
