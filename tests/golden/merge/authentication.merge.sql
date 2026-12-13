MERGE INTO "sec_live_staged"."authentication" AS target
USING (
  SELECT "event_uid", "event_time", "account_id", "principal_account_id", "region", "event_source", "event_name", "event_type", "principal_type", "principal_key", "principal_arn", "user_name", "user_known", "access_key_id", "src_ip", "src_endpoint_name", "user_agent", "error_code", "error_message", "request_parameters", "response_elements", "additional_event_data", "read_only", "outcome", "mfa_used", "login_to", "class_uid", "category_uid", "activity_id", "type_uid", "status_id", "_source_file", "_record_hash", "_run_id", "_ingested_at", "data_origin"
  FROM (
    SELECT *, row_number() OVER (
      PARTITION BY "event_uid" ORDER BY "_ingested_at", "_source_file"
    ) AS rn
    FROM "sec_live_landing"."authentication" AS source
    WHERE ((arrival_date = '2026-12-13' AND arrival_hour BETWEEN '00' AND '01')) AND "_ingested_at" <= CAST(TIMESTAMP '2026-12-13 01:17:45.000000' AS timestamp(6))
      AND (source.event_time BETWEEN CAST(TIMESTAMP '2026-12-12 23:00:00.000' AS timestamp(6)) AND CAST(TIMESTAMP '2026-12-13 01:00:00.000' AS timestamp(6)) OR source.event_time IS NULL)
  ) deduplicated
  WHERE rn = 1
) AS source
ON target."event_uid" = source."event_uid"
  AND target.event_time BETWEEN CAST(TIMESTAMP '2026-12-12 23:00:00.000' AS timestamp(6)) AND CAST(TIMESTAMP '2026-12-13 01:00:00.000' AS timestamp(6))
WHEN NOT MATCHED THEN INSERT (
  "event_uid", "event_time", "account_id", "principal_account_id", "region", "event_source", "event_name", "event_type", "principal_type", "principal_key", "principal_arn", "user_name", "user_known", "access_key_id", "src_ip", "src_endpoint_name", "user_agent", "error_code", "error_message", "request_parameters", "response_elements", "additional_event_data", "read_only", "outcome", "mfa_used", "login_to", "class_uid", "category_uid", "activity_id", "type_uid", "status_id", "_source_file", "_record_hash", "_run_id", "_ingested_at", "data_origin", "_staged_at"
) VALUES (
  source."event_uid", CAST(source."event_time" AS timestamp(6)), source."account_id", source."principal_account_id", source."region", source."event_source", source."event_name", source."event_type", source."principal_type", source."principal_key", source."principal_arn", source."user_name", source."user_known", source."access_key_id", source."src_ip", source."src_endpoint_name", source."user_agent", source."error_code", source."error_message", source."request_parameters", source."response_elements", source."additional_event_data", source."read_only", source."outcome", source."mfa_used", source."login_to", source."class_uid", source."category_uid", source."activity_id", source."type_uid", source."status_id", source."_source_file", source."_record_hash", source."_run_id", CAST(source."_ingested_at" AS timestamp(6)), source."data_origin", CAST(TIMESTAMP '2026-12-13 01:23:45.000000' AS timestamp(6))
)
