# Landing files are owned by the normaliser; staged Iceberg tables belong to #16.
resource "aws_glue_catalog_database" "landing" {
  name = "${var.name_prefix}_${var.env}_landing"
}

locals {
  event_columns = jsondecode(file("${path.module}/../../../ingestion/normaliser/schemas.json"))
  landing_tables = {
    api_activity = {
      prefix  = "api_activity"
      format  = "parquet"
      columns = local.event_columns.api_activity
    }
    authentication = {
      prefix  = "authentication"
      format  = "parquet"
      columns = local.event_columns.authentication
    }
    detection_finding = {
      prefix  = "detection_finding"
      format  = "parquet"
      columns = local.event_columns.detection_finding
    }
    receipts = {
      prefix = "_receipts"
      format = "json"
      columns = [
        { name = "object_hash", type = "string" },
        { name = "source_file", type = "string" },
        { name = "source_bucket", type = "string" },
        { name = "source_key", type = "string" },
        { name = "source_version_id", type = "string" },
        { name = "etag", type = "string" },
        { name = "source_kind", type = "string" },
        { name = "source_record_count", type = "bigint" },
        { name = "rows_per_table", type = "map<string,bigint>" },
        { name = "rejected_count", type = "bigint" },
        { name = "rejects_by_reason", type = "map<string,bigint>" },
        { name = "_ingested_at", type = "timestamp" },
        { name = "_run_id", type = "string" },
        { name = "data_origin", type = "string" },
        { name = "normaliser_version", type = "string" },
      ]
    }
    rejects = {
      prefix = "_rejects"
      format = "json"
      columns = [
        { name = "reason", type = "string" },
        { name = "index", type = "bigint" },
        { name = "record", type = "string" },
      ]
    }
  }
}

resource "aws_glue_catalog_table" "landing" {
  for_each = local.landing_tables

  name          = each.key
  database_name = aws_glue_catalog_database.landing.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    "EXTERNAL"                              = "TRUE"
    "classification"                        = each.value.format
    "compressionType"                       = each.key == "rejects" ? "gzip" : each.value.format == "parquet" ? "snappy" : "none"
    "projection.enabled"                    = "true"
    "projection.arrival_date.type"          = "date"
    "projection.arrival_date.format"        = "yyyy-MM-dd"
    "projection.arrival_date.range"         = "2026-12-01,NOW"
    "projection.arrival_date.interval"      = "1"
    "projection.arrival_date.interval.unit" = "DAYS"
    "projection.arrival_hour.type"          = "integer"
    "projection.arrival_hour.range"         = "0,23"
    "projection.arrival_hour.digits"        = "2"
    "storage.location.template"             = "s3://${aws_s3_bucket.landing.id}/landing/${each.value.prefix}/arrival_date=$${arrival_date}/arrival_hour=$${arrival_hour}/"
  }

  partition_keys {
    name = "arrival_date"
    type = "string"
  }
  partition_keys {
    name = "arrival_hour"
    type = "string"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.landing.id}/landing/${each.value.prefix}/"
    input_format  = each.value.format == "parquet" ? "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat" : "org.apache.hadoop.mapred.TextInputFormat"
    output_format = each.value.format == "parquet" ? "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat" : "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
    compressed    = each.value.format == "parquet" || each.key == "rejects"

    ser_de_info {
      serialization_library = each.value.format == "parquet" ? "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe" : "org.openx.data.jsonserde.JsonSerDe"
      parameters = each.value.format == "json" ? {
        "timestamp.formats" = "yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z',yyyy-MM-dd'T'HH:mm:ss'Z'"
      } : {}
    }

    dynamic "columns" {
      for_each = each.value.columns
      content {
        name = columns.value.name
        type = columns.value.type
      }
    }
  }
}
