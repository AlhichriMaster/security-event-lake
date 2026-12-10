SELECT event_uid, substr(date_format(event_time, '%Y-%m-%d %H:%i:%s.%f'), 1, 23),
  principal_key, src_ip, operation, outcome, "_source_file",
  date_format("_staged_at", '%Y-%m-%d %H:%i:%s.%f')
FROM ${database}.target ORDER BY event_uid
