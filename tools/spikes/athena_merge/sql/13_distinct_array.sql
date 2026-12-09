SELECT event_uid, cardinality(array_distinct(array_agg(operation) OVER (
  PARTITION BY principal_key ORDER BY event_time
  RANGE BETWEEN INTERVAL '10' MINUTE PRECEDING AND CURRENT ROW
))) AS distinct_count
FROM ${database}.target ORDER BY event_uid
