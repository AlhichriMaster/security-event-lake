# Bootstrap

Manual steps done once, before any `terraform apply` except `bootstrap-state`. Plan reference: `docs/plan.md` section 4.1.

## Target organization layout

The organization already has a management account and `DEV` and `PROD` OUs. This project adds two OUs and two accounts and **never attaches its policies to Root, `DEV` or `PROD`**:

```text
Root
├── DEV            (existing, untouched)
├── PROD           (existing, untouched)
├── Security       (new OU)  → security   account: the lake, delegated admin for CloudTrail and GuardDuty
└── Sandbox        (new OU)  → sandbox    account: workloads and Stratus Red Team
management account (existing): organization administration and billing only
```

The project's SCPs (the region deny and the trail protection) attach to `Sandbox` and `Security` only.

## 0. Check what already exists (management account)

Settle these before creating anything, because some of them change the choices below:

```bash
aws organizations list-accounts-for-parent --parent-id <DEV OU id>     # and PROD: what lives there?
aws organizations describe-organization                                 # FeatureSet should be ALL
aws organizations list-roots                                            # PolicyTypes: is SERVICE_CONTROL_POLICY enabled?
aws cloudtrail describe-trails --include-shadow-trails                  # any IsOrganizationTrail = true already?
aws organizations list-delegated-administrators                         # anything delegated already?
aws guardduty list-detectors                                            # GuardDuty already on?
```

- **An organization trail already exists:** don't create a second one. The first copy of management events is free, but a second copy is billed per event. Point the lake at the existing trail's bucket instead, or replace that trail in week 1.
- **`DEV` and `PROD` hold real accounts:** an organization trail logs *every* account in the organization, so their activity will flow into the lake. That's good, realistic data, as long as you're comfortable keeping it. The alternative is account-level trails in `security` and `sandbox` only.
- **GuardDuty:** when `security` becomes delegated admin, turn **off** auto-enable for the whole organization and add only `sandbox` and `security` as members, so `DEV` and `PROD` accounts don't start billing.

## 1. OUs and accounts

1. Organizations console → create the OUs `Security` and `Sandbox` under Root.
2. Add account → `security` in `Security` and `sandbox` in `Sandbox`. Each needs a unique email address; plus-addressing on your existing mailbox works.
3. Turn on MFA for each new account's root user (do a password reset with the account email first).

## 2. Access (IAM Identity Center)

1. If it isn't already enabled, enable IAM Identity Center in the management account, in your home region.
2. Create a permission set `AdministratorAccess` with a session of 1–4 hours. Assign your user to `management`, `security` and `sandbox`.
3. Install **AWS CLI v2**: v1 lacks the `aws sso` commands. Then create one profile per account:

```bash
aws configure sso   # repeat for each account; name the profiles:
#   sec-management-admin  → management account
#   sec-security-admin    → security account
#   sec-sandbox-admin     → sandbox account
aws sso login --profile sec-security-admin
aws sts get-caller-identity --profile sec-security-admin   # confirm the account ID
```

## 3. Budget (management account)

Billing → Budgets → a cost budget of **$20/month** filtered to the `security` and `sandbox` linked accounts, with email alerts at 80% (forecast) and 100% (actual). Terraform takes this over later in the `platform` module.

## 4. Decide the home region (D2)

Pick one region for the lake, for example `eu-west-2`, `eu-central-1` or `us-east-1`. `us-east-1` is enabled regardless.

## 5. Day-1 organization trail (if none exists)

The aim is for live history to start accumulating now: the 30-day baseline rules need it.

CloudTrail console in the **management** account → Create trail:

- Name `sec-org-trail-bootstrap`, **Enable for all accounts in my organization**
- New S3 bucket (created in the management account for now), SSE-S3, log file validation **on**
- Management events, Read + Write; no data events; no Insights

In week 1, Terraform creates the real organization trail from the `security` account (as delegated admin), writing to the lake's raw bucket. At that point:
1. `aws s3 sync` this bucket's `AWSLogs/` into the raw bucket, to keep history continuous.
2. Delete the bootstrap trail within a few hours, because two organization trails bill the second copy.

## 6. Terraform state bucket

```bash
cp infra/envs/bootstrap-state/terraform.tfvars.example infra/envs/bootstrap-state/terraform.tfvars
# fill in aws_profile = "sec-security-admin", region, security_account_id
aws sso login --profile sec-security-admin
make bootstrap-state                     # review the plan, then approve
terraform -chdir=infra/envs/bootstrap-state output -raw backend_hcl
```

For each of `management`, `security-live`, `security-replay` and `sandbox`, copy `backend.hcl.example` to `backend.hcl`. Paste in the bucket name, keep the per-environment `key`, and leave `profile = "sec-security-admin"`: the state always lives in the security account. Then copy `terraform.tfvars.example` to `terraform.tfvars` with that environment's own profile and account ID.

The bootstrap state file stays local (`infra/envs/bootstrap-state/terraform.tfstate`, git-ignored). If it's lost, nothing breaks: import the bucket.
