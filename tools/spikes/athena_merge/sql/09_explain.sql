EXPLAIN (TYPE IO, FORMAT JSON)
SELECT sum(length(event_uid)) FROM ${database}.landing
WHERE ${window_predicate}
