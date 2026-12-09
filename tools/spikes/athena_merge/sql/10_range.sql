SELECT event_uid, count(*) OVER (
  PARTITION BY src_ip ORDER BY event_time
  RANGE BETWEEN INTERVAL '5' MINUTE PRECEDING AND CURRENT ROW
) AS window_count
FROM ${database}.target ORDER BY event_uid
