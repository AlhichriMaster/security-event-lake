SELECT event_uid, substr(CAST(event_time AS varchar), 1, 23),
  principal_key, src_ip, operation, outcome, "_source_file",
  CAST("_staged_at" AS varchar)
FROM ${database}.target ORDER BY event_uid
