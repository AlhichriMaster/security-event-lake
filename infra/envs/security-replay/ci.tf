resource "aws_iam_role" "ci_replay" {
  name = var.ci_replay_role_name
  assume_role_policy = templatefile("${path.module}/policies/github-trust.json.tftpl", {
    provider_arn         = "arn:aws:iam::${var.security_account_id}:oidc-provider/token.actions.githubusercontent.com"
    github_owner         = split("/", var.github_repository)[0]
    github_name          = split("/", var.github_repository)[1]
    github_owner_id      = var.github_owner_id
    github_repository_id = var.github_repository_id
  })
}

resource "aws_iam_role_policy" "ci_replay" {
  name = "replay"
  role = aws_iam_role.ci_replay.name
  policy = templatefile("${path.module}/policies/ci-replay.json.tftpl", {
    region                   = var.region
    account_id               = var.security_account_id
    raw_cloudtrail_rule_name = module.sec_lake.raw_cloudtrail_rule_name
    normaliser_arn           = "arn:aws:lambda:${var.region}:${var.security_account_id}:function:${module.sec_lake.normaliser_function_name}"
    merge_arn                = "arn:aws:lambda:${var.region}:${var.security_account_id}:function:${module.sec_lake.merge_function_name}"
    raw_bucket_arn           = module.sec_lake.raw_bucket_arn
    landing_bucket           = module.sec_lake.landing_bucket
    kms_key_arn              = module.platform.kms_key_arn
    raw_queue_arn            = module.sec_lake.raw_queue_arn
    raw_dlq_arn              = module.sec_lake.raw_dlq_arn
    cycle_start_arn          = "arn:aws:lambda:${var.region}:${var.security_account_id}:function:${module.sec_lake.cycle_start_function_name}"
    dbt_start_arn            = "arn:aws:lambda:${var.region}:${var.security_account_id}:function:${module.sec_lake.dbt_start_function_name}"
    cycle_exec_arn_wildcard  = "arn:aws:states:${var.region}:${var.security_account_id}:execution:sec-replay-cycle:*"
    dbt_exec_arn_wildcard    = "arn:aws:states:${var.region}:${var.security_account_id}:execution:sec-replay-daily-dbt:*"
    state_table_arn          = "arn:aws:dynamodb:${var.region}:${var.security_account_id}:table/${module.sec_lake.state_table_name}"
  })
}
