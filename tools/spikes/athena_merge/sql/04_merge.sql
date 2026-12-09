MERGE INTO ${database}.target AS target
USING (
  SELECT event_uid, event_time, principal_key, src_ip, operation, outcome, "_source_file"
  FROM (
    SELECT *, row_number() OVER (PARTITION BY event_uid ORDER BY "_source_file") AS rn
    FROM ${database}.landing
    WHERE arrival_date = '${window_date}'
      AND arrival_hour >= '${window_hour_start}' AND arrival_hour < '${window_hour_end}'
  ) deduplicated
  WHERE rn = 1
) AS source
ON target.event_uid = source.event_uid
WHEN NOT MATCHED THEN INSERT (
  event_uid, event_time, principal_key, src_ip, operation, outcome, "_source_file", "_staged_at"
) VALUES (
  source.event_uid, CAST(source.event_time AS timestamp(6)), source.principal_key,
  source.src_ip, source.operation, source.outcome, source."_source_file",
  CAST(TIMESTAMP '${staged_at}' AS timestamp(6))
)
