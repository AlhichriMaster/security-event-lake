WITH counts AS (
  SELECT event_uid, src_ip, event_time, count(*) OVER (
    PARTITION BY src_ip ORDER BY event_time
    RANGE BETWEEN INTERVAL '5' MINUTE PRECEDING AND CURRENT ROW
  ) AS window_count FROM ${database}.target
), previous AS (
  SELECT *, lag(window_count, 1, 0) OVER (
    PARTITION BY src_ip ORDER BY event_time, event_uid
  ) AS previous_count FROM counts
)
SELECT event_uid FROM previous
WHERE window_count >= ${threshold} AND previous_count < ${threshold}
ORDER BY event_uid
