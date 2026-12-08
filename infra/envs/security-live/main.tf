# security-live: the lake's live deployment in the security account
# (docs/plan.md 4.1). The sec_lake module joins in later issues (#7, #8).
module "platform" {
  source = "../../modules/platform"

  env = "live"
}
