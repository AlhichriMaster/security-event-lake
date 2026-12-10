SELECT CAST(event_time AS varchar) AS observed_event_time
FROM ${database}.${precision_table}
WHERE event_uid = '${precision_uid}' AND (${precision_predicate})
