CREATE TABLE ${database}.target_epoch (
  event_uid string,
  event_time timestamp,
  principal_key string,
  src_ip string,
  operation string,
  outcome string,
  `_source_file` string,
  `_staged_at` timestamp
)
LOCATION 's3://${bucket}/${prefix}/warehouse/precision-epoch/'
TBLPROPERTIES ('table_type'='ICEBERG', 'format'='parquet')
