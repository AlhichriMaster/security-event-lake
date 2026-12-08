resource "aws_glue_catalog_database" "ops" {
  name        = "${var.name_prefix}_${var.env}_ops"
  description = "Operational tables shared by every job (run_log)."
}

# One row per job step per run (docs/plan.md 9.1). Written by each table's
# owning job through the writer workgroup.
resource "aws_glue_catalog_table" "run_log" {
  name          = "run_log"
  database_name = aws_glue_catalog_database.ops.name

  open_table_format_input {
    iceberg_input {
      metadata_operation = "CREATE"
      version            = "2"

      iceberg_table_input {
        location = "s3://${aws_s3_bucket.platform.bucket}/warehouse/${aws_glue_catalog_database.ops.name}/run_log"

        schema {
          fields {
            id       = 1
            name     = "run_id"
            type     = "string"
            required = true
          }
          fields {
            id       = 2
            name     = "job"
            type     = "string"
            required = true
          }
          fields {
            id       = 3
            name     = "step"
            type     = "string"
            required = true
          }
          fields {
            id       = 4
            name     = "status"
            type     = "string"
            required = true
          }
          fields {
            id       = 5
            name     = "started_at"
            type     = "timestamp"
            required = true
          }
          fields {
            id       = 6
            name     = "finished_at"
            type     = "timestamp"
            required = false
          }
          fields {
            id       = 7
            name     = "window_start"
            type     = "timestamp"
            required = false
          }
          fields {
            id       = 8
            name     = "window_end"
            type     = "timestamp"
            required = false
          }
          fields {
            id       = 9
            name     = "rows_in"
            type     = "long"
            required = false
          }
          fields {
            id       = 10
            name     = "rows_out"
            type     = "long"
            required = false
          }
          fields {
            id       = 11
            name     = "bytes_scanned"
            type     = "long"
            required = false
          }
          fields {
            id       = 12
            name     = "duration_ms"
            type     = "long"
            required = false
          }
          fields {
            id       = 13
            name     = "error"
            type     = "string"
            required = false
          }
        }

        partition_spec {
          fields {
            field_id  = 1000
            name      = "started_at_day"
            source_id = 5
            transform = "day"
          }
        }

        properties = {
          "format-version"                  = "2"
          "write.format.default"            = "parquet"
          "write.parquet.compression-codec" = "zstd"
        }
      }
    }
  }
}
