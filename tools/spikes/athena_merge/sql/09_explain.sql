EXPLAIN (TYPE IO, FORMAT JSON)
SELECT sum(length(event_uid)) FROM ${database}.landing
WHERE arrival_date = '${window_date}'
  AND arrival_hour >= '${window_hour_start}' AND arrival_hour < '${window_hour_end}'
