resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "ci_plan" {
  name = "sec-ci-plan-management"
  assume_role_policy = templatefile("${path.module}/policies/github-trust.json.tftpl", {
    provider_arn         = aws_iam_openid_connect_provider.github.arn
    github_owner         = split("/", var.github_repository)[0]
    github_name          = split("/", var.github_repository)[1]
    github_owner_id      = var.github_owner_id
    github_repository_id = var.github_repository_id
  })
}

resource "aws_iam_role_policy_attachment" "read_only" {
  role       = aws_iam_role.ci_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "organizations_read" {
  name   = "organizations-read"
  role   = aws_iam_role.ci_plan.name
  policy = file("${path.module}/policies/organizations-read.json")
}
