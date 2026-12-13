
output "landing_database_name" {
  description = "Glue database containing projected normaliser landing tables."
  value       = module.sec_lake.landing_database_name
}
