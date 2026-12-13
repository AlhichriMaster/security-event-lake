MERGE INTO "sec_live_staged"."detection_finding" AS target
USING (
  SELECT "finding_id", "updated_at", "created_at", "account_id", "region", "type", "severity", "title", "resource_type", "access_key_id", "principal_id", "user_name", "activity_first_seen", "activity_last_seen", "count", "archived", "event_uid", "event_time", "class_uid", "category_uid", "activity_id", "type_uid", "status_id", "_source_file", "_record_hash", "_run_id", "_ingested_at", "data_origin"
  FROM (
    SELECT *, row_number() OVER (
      PARTITION BY "finding_id", "updated_at" ORDER BY "_ingested_at", "_source_file"
    ) AS rn
    FROM "sec_live_landing"."detection_finding" AS source
    WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:17:45.000000' AS timestamp(6))
      AND (source.event_time BETWEEN CAST(TIMESTAMP '2026-12-12 23:00:00.000' AS timestamp(6)) AND CAST(TIMESTAMP '2026-12-13 01:00:00.000' AS timestamp(6)) OR source.event_time IS NULL)
  ) deduplicated
  WHERE rn = 1
) AS source
ON target."finding_id" = source."finding_id" AND target."updated_at" = source."updated_at"
  AND target.event_time BETWEEN CAST(TIMESTAMP '2026-12-12 23:00:00.000' AS timestamp(6)) AND CAST(TIMESTAMP '2026-12-13 01:00:00.000' AS timestamp(6))
WHEN NOT MATCHED THEN INSERT (
  "finding_id", "updated_at", "created_at", "account_id", "region", "type", "severity", "title", "resource_type", "access_key_id", "principal_id", "user_name", "activity_first_seen", "activity_last_seen", "count", "archived", "event_uid", "event_time", "class_uid", "category_uid", "activity_id", "type_uid", "status_id", "_source_file", "_record_hash", "_run_id", "_ingested_at", "data_origin", "_staged_at"
) VALUES (
  source."finding_id", CAST(source."updated_at" AS timestamp(6)), CAST(source."created_at" AS timestamp(6)), source."account_id", source."region", source."type", source."severity", source."title", source."resource_type", source."access_key_id", source."principal_id", source."user_name", CAST(source."activity_first_seen" AS timestamp(6)), CAST(source."activity_last_seen" AS timestamp(6)), source."count", source."archived", source."event_uid", CAST(source."event_time" AS timestamp(6)), source."class_uid", source."category_uid", source."activity_id", source."type_uid", source."status_id", source."_source_file", source."_record_hash", source."_run_id", CAST(source."_ingested_at" AS timestamp(6)), source."data_origin", CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6))
)
