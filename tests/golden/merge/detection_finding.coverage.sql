SELECT count(*) AS violations FROM (
  SELECT DISTINCT "finding_id", "updated_at" FROM (SELECT * FROM "sec_live_landing"."detection_finding" WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')))
) source
WHERE NOT EXISTS (SELECT 1 FROM "sec_live_staged"."detection_finding" target WHERE target."finding_id" = source."finding_id" AND target."updated_at" = source."updated_at")
