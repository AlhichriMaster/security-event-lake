SELECT date_format(event_time, '%Y-%m-%d %H:%i:%s.%f') AS observed_event_time
FROM ${database}.${precision_table}
WHERE event_uid = '${precision_uid}' AND (${precision_predicate})
