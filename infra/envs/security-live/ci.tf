resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "ci_plan" {
  name = var.ci_plan_role_name
  assume_role_policy = templatefile("${path.module}/policies/github-trust.json.tftpl", {
    provider_arn         = aws_iam_openid_connect_provider.github.arn
    github_owner         = split("/", var.github_repository)[0]
    github_name          = split("/", var.github_repository)[1]
    github_owner_id      = var.github_owner_id
    github_repository_id = var.github_repository_id
  })
}

resource "aws_iam_role_policy_attachment" "ci_plan_read_only" {
  role       = aws_iam_role.ci_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "ci_plan_deny_object_reads" {
  name = "deny-object-reads"
  role = aws_iam_role.ci_plan.name
  policy = templatefile("${path.module}/policies/deny-object-reads.json.tftpl", {
    state_bucket_name = var.state_bucket_name
  })
}

# Rule truth harness (#21): tools/rules_athena.py creates a throwaway ci_<run>
# Glue database with Iceberg tables, runs every rule's fixture cases in the CI
# workgroup, and drops it all. Same GitHub trust as the plan role.
resource "aws_iam_role" "ci_rules" {
  name = var.ci_rules_role_name
  assume_role_policy = templatefile("${path.module}/policies/github-trust.json.tftpl", {
    provider_arn         = aws_iam_openid_connect_provider.github.arn
    github_owner         = split("/", var.github_repository)[0]
    github_name          = split("/", var.github_repository)[1]
    github_owner_id      = var.github_owner_id
    github_repository_id = var.github_repository_id
  })
}

# Each Sid in ci-rules.json.tftpl has one purpose:
# CiQueries: queries in the CI workgroup only (GetWorkGroup finds its bucket).
# CiCatalog: create, use and delete ci_* databases and their tables only.
# CiObjects / CiList: Iceberg files under warehouse/ci_* and CI query results.
# BucketLocation, LakeKey: as for the pipeline roles (the bucket is SSE-KMS).
resource "aws_iam_role_policy" "ci_rules" {
  name = "rules-athena"
  role = aws_iam_role.ci_rules.name
  policy = templatefile("${path.module}/policies/ci-rules.json.tftpl", {
    glue_arn        = "arn:aws:glue:${var.region}:${var.security_account_id}"
    workgroup_arn   = "arn:aws:athena:${var.region}:${var.security_account_id}:workgroup/${module.platform.ci_workgroup}"
    platform_bucket = module.platform.platform_bucket
    kms_key_arn     = module.platform.kms_key_arn
  })
}
