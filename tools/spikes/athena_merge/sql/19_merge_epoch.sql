MERGE INTO ${database}.target_epoch AS target
USING (
  SELECT event_uid, event_time_us, principal_key, src_ip, operation, outcome, "_source_file"
  FROM (
    SELECT event_uid, event_time_us, principal_key, src_ip, operation, outcome, "_source_file",
      row_number() OVER (PARTITION BY event_uid ORDER BY "_source_file") AS rn
    FROM ${database}.landing
    WHERE ${window_predicate}
  ) deduplicated
  WHERE rn = 1
) AS source
ON target.event_uid = source.event_uid
WHEN NOT MATCHED THEN INSERT (
  event_uid, event_time, principal_key, src_ip, operation, outcome, "_source_file", "_staged_at"
) VALUES (
  source.event_uid,
  CAST(from_unixtime_nanos(source.event_time_us * BIGINT '1000') AT TIME ZONE 'UTC' AS timestamp(6)),
  source.principal_key, source.src_ip, source.operation, source.outcome, source."_source_file",
  CAST(TIMESTAMP '${staged_at}' AS timestamp(6))
)
