# Isolated replay resources; feed captures only after the host deploys and configures replay.
module "platform" {
  source = "../../modules/platform"
  env    = "replay"
}

module "sec_lake" {
  source      = "../../modules/sec_lake"
  env         = "replay"
  kms_key_arn = module.platform.kms_key_arn
  data_origin = var.data_origin
}
