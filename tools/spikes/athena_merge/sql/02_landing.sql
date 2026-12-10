CREATE EXTERNAL TABLE ${database}.landing (
  event_uid string,
  event_time timestamp,
  principal_key string,
  src_ip string,
  operation string,
  outcome string,
  `_source_file` string,
  event_time_us bigint
)
PARTITIONED BY (arrival_date string, arrival_hour string)
STORED AS PARQUET
LOCATION 's3://${bucket}/${prefix}/landing/activity/'
TBLPROPERTIES (
  'projection.enabled'='true',
  'projection.arrival_date.type'='date',
  'projection.arrival_date.format'='yyyy-MM-dd',
  'projection.arrival_date.range'='2026-01-01,2026-01-02',
  'projection.arrival_date.interval'='1',
  'projection.arrival_date.interval.unit'='DAYS',
  'projection.arrival_hour.type'='integer',
  'projection.arrival_hour.range'='0,23',
  'projection.arrival_hour.digits'='2',
  'storage.location.template'='s3://${bucket}/${prefix}/landing/activity/arrival_date=$${arrival_date}/arrival_hour=$${arrival_hour}/'
)
