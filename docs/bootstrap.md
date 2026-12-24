# Bootstrap

Manual steps done once, before any `terraform apply` except `bootstrap-state`. Plan reference: `docs/plan.md` section 4.1.

## Target organization layout

The existing structure stays as it is. No new OUs are needed:

```text
Root
├── DEV            → sandbox  account: workloads and Stratus Red Team
├── PROD           → security account: the lake, delegated admin for CloudTrail and GuardDuty
management account (existing): organization administration, billing and the existing Route53 domain
```

- The project's SCPs (the region deny and the trail protection) attach **directly to the `security` and `sandbox` accounts**, never to Root or to an OU. Moving an account between OUs, or adding other accounts to `DEV`/`PROD` later, changes nothing.
- The management account keeps its existing Route53 domain and is never used for the lake or for attacks. SCPs never apply to the management account, and Stratus Red Team only runs in `sandbox`, so the domain is unaffected. The organization trail will log the management account too, which is harmless.
- If `DEV` and `PROD` already contain an empty account each, reuse them as `sandbox` and `security`; otherwise create two new accounts.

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
- **GuardDuty:** when `security` becomes delegated admin, turn **off** auto-enable for the whole organization and enroll only `sandbox` as a member of `security`'s delegated detector, so `DEV` and `PROD` accounts don't start billing.

## 1. Accounts

Either reuse the existing account in each OU, or create new ones:

1. **Reusing:** if `DEV` and `PROD` each already hold an empty member account, use the one in `PROD` as `security` and the one in `DEV` as `sandbox`. Never use the management account for either.
2. **Creating:** Organizations console → Add account → `security` in `PROD` and `sandbox` in `DEV`. Each needs a unique email address; plus-addressing on your existing mailbox works.
3. Make sure MFA is on for each account's root user (for a new account, do a password reset with the account email first).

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

The home region is **`us-east-1`**. The region-deny SCP (management stack) denies regional calls from the security and sandbox accounts anywhere else, so every stack, backend and example uses `us-east-1`.

## 5. Day-1 organization trail (if none exists)

The aim is for live history to start accumulating now: the 30-day baseline rules need it.

CloudTrail console in the **management** account → Create trail:

- Name `sec-org-trail-bootstrap`, **Enable for all accounts in my organization**
- New S3 bucket (created in the management account for now), SSE-S3, log file validation **on**
- Management events, Read + Write; no data events; no Insights

After management has delegated CloudTrail administration to `security`:

1. Apply `security-live` with the management account ID, organization ID and new trail name (default `sec-org-trail`). This creates the raw bucket and the organization trail from the security account; management owns the trail.

   Known provider bug ([hashicorp/terraform-provider-aws#51505](https://github.com/hashicorp/terraform-provider-aws/issues/51505)): the first apply can fail right after `CreateTrail` with `InvalidTrailNameException ... Account number does not match caller's account`, because CloudTrail creates the management-owned copy a few seconds later. The trail is created correctly but saved as tainted. Do not let Terraform replace it: confirm it exists (`aws cloudtrail describe-trails --trail-name-list <trail ARN>`), then `terraform untaint 'module.sec_lake.aws_cloudtrail.organization[0]'` and plan again, which should show no changes.
2. Confirm that the new trail delivers logs from **all accounts** to the raw bucket under `cloudtrail/AWSLogs/`.
3. Copy the day-1 bucket's `AWSLogs/` into `s3://<raw bucket>/cloudtrail/AWSLogs/`, preserving the paths. Read with the management profile and write with the security profile using a local staging directory:

   ```bash
   aws s3 sync s3://<day-1 bucket>/AWSLogs/ <local staging directory>/AWSLogs/ --profile sec-management-admin
   aws s3 sync <local staging directory>/AWSLogs/ s3://<raw bucket>/cloudtrail/AWSLogs/ --profile sec-security-admin
   ```

   The raw bucket's default SSE-KMS encryption applies to the uploaded history. Confirm the copy completes before retiring the bootstrap trail.

   The copied digest files name the day-1 bucket, so `aws cloudtrail validate-logs` can prove the integrity of that history only against the day-1 bucket. Run it there before you delete that bucket, if you want the proof.
4. Delete `sec-org-trail-bootstrap` in the management account within hours, because two organization trails bill the second copy.
5. Set `organization_trail_name` in the management `terraform.tfvars` to the new trail name and re-apply management so its trail protection targets the new trail.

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

## CI terraform plan

The `terraform-plan` workflow plans `management`, `security-live` and `sandbox`
for same-repository PRs touching `infra/**`, `ingestion/**` or `.github/workflows/**`,
and on manual dispatch from `main` only. Fork PRs are skipped. Each account has
its own GitHub OIDC role: `sec-ci-plan-management` (already deployed), `sec-ci-plan-security` and
`sec-ci-plan-sandbox`. Only the security role reads the shared state bucket;
Terraform uses separate `ci-state` and `ci-target` credential profiles.
This repo uses GitHub's immutable OIDC subject, with owner and repository IDs
from `gh api repos/<repo>/actions/oidc/customization/sub`.

Host setup, in order:

1. Add `state_bucket_name` to the local, git-ignored security-live tfvars, using
   the existing state bucket. Apply `security-live` and `sandbox` locally to
   create their OIDC providers and plan roles; also apply `management` locally
   so all three trust policies use the immutable OIDC subject.
2. Set these repository Actions secrets (names only):
   `AWS_MANAGEMENT_ACCOUNT_ID`, `AWS_SECURITY_ACCOUNT_ID`, `AWS_SANDBOX_ACCOUNT_ID`,
   `TF_STATE_BUCKET`, `TFVARS_MANAGEMENT`, `TFVARS_SECURITY_LIVE`, `TFVARS_SANDBOX`.
   Each `TFVARS_*` secret holds that stack's full local `terraform.tfvars` contents.
   CI passes security-live's `state_bucket_name` from `TF_STATE_BUCKET`, so it need
   not be present in `TFVARS_SECURITY_LIVE`.
3. Open the PR and use its plan run as the acceptance test. If the normaliser zip
   differs from the local build (including file modes), fix the build; do not
   ignore the resulting change.

Refresh the corresponding secret after changing local tfvars:

```bash
gh secret set TFVARS_MANAGEMENT < infra/envs/management/terraform.tfvars
gh secret set TFVARS_SECURITY_LIVE < infra/envs/security-live/terraform.tfvars
gh secret set TFVARS_SANDBOX < infra/envs/sandbox/terraform.tfvars
```

CI plans run with `-lock=false`: these roles cannot write the state lock. Local
`make plan` and `make apply` still lock. Changes do not fail CI; plan errors do.
Public logs and job summaries contain only create/update/replace/delete/forget counts
and changed resource addresses with actions, with every string instance key
replaced by `["<redacted>"]` and numeric indexes preserved. Each resource keeps
its own line even when redacted addresses match. Email-like values in tfvars
are registered as log masks before Terraform runs. Full plan stdout is kept in a
private runner file, errors are printed only on failure with compact warnings,
and no plan or state artifacts are uploaded. Temporary credentials, tfvars and plans are removed at
job completion. Athena rule tests and `dbt build` arrive later.

## Running Stratus Red Team

After the management protections and `security-live` stack are in place, initialise, review and apply `infra/envs/sandbox` with `make init ENV=sandbox`, `make plan ENV=sandbox`, then `make apply ENV=sandbox`. GuardDuty membership for `sandbox` is managed from `security-live` (`aws_guardduty_member.sandbox`). The sandbox stack creates the Stratus runner role and a normal-activity Lambda that makes read-only calls to generate baseline CloudTrail events.

EventBridge invokes the Lambda on `rate(15 minutes)` by default. Set `normal_activity_schedule_enabled = false` to remove the schedule while keeping the function available for manual runs. The Terraform outputs `normal_activity_function_name`, `normal_activity_role_arn` and `normal_activity_schedule_rule_name` identify the function, execution role and schedule. The schedule output is null when scheduling is disabled. `normal_activity_reserved_concurrency` defaults to `null` so new member accounts with AWS's default `ConcurrentExecutions = 10` quota apply out of the box; set it to `1` only after `aws lambda get-account-settings --profile sec-sandbox-admin --region us-east-1` shows headroom above the unreserved minimum.

Add this profile to your local `~/.aws/config` (not this repo), using the `stratus_runner_role_arn` output for `role_arn`:

```ini
[profile sec-stratus-runner]
role_arn = arn:aws:iam::<sandbox-account-id>:role/sec-stratus-runner
source_profile = sec-sandbox-admin
role_session_name = stratus-<technique>
region = us-east-1
```

Replace `<technique>` with the technique for each run. Only the sandbox IAM Identity Center admin role can assume the runner, and the trust policy requires session names to start with `stratus-`. Sessions last at most one hour. The session label appears in CloudTrail, for example `assumed-role/sec-stratus-runner/stratus-aws.defense-evasion.cloudtrail-stop`, so captures can filter the run's principal.

The complete role session name must be at most 64 characters using only `[A-Za-z0-9_+=,.@-]`. Shorten long technique IDs in the session name, for example by dropping the leading `aws.`. Capture filtering relies only on the `stratus-` prefix; keep the full technique ID in Stratus commands.

Log in with `aws sso login --profile sec-sandbox-admin`, then run Stratus **only with the runner profile** in the sandbox account:

```bash
AWS_PROFILE=sec-stratus-runner stratus detonate <technique>
AWS_PROFILE=sec-stratus-runner stratus cleanup <technique>
AWS_PROFILE=sec-stratus-runner stratus status
```

Run `stratus cleanup <technique>` after each run, including failed runs, then use `stratus status` to confirm nothing is left warm or detonated. `stratus cleanup --all` cleans up everything; use the runner profile for cleanup and status too. Check AWS Budgets afterwards for leftover resource costs ([plan risk table](plan.md#11-risks)). The runner has AdministratorAccess for techniques that create and destroy resources; the sandbox account and organization SCPs are its limits, with an inline deny protecting the runner, IAM Identity Center roles and SAML provider, and the sandbox CI plan role and GitHub OIDC provider from direct IAM changes. The deny also protects the IAM snapshot read role and the normal-activity execution role, function, schedule and logs.

## Enabling GuardDuty (Week 3)

1. In local, git-ignored `infra/envs/management/terraform.tfvars`, set `enable_guardduty_delegation = true`, run `make plan ENV=management`, then `make apply ENV=management`.
2. In local `infra/envs/security-live/terraform.tfvars`, set `enable_guardduty = true`, `sandbox_account_id`, and `sandbox_account_email` **first** (so `module.sec_lake.aws_guardduty_detector.main[0]` exists in configuration when importing).
3. Designating `security` as delegated administrator may auto-create a GuardDuty detector in `security-live` (`us-east-1`). Check before planning:

```bash
aws guardduty list-detectors --region us-east-1 --profile sec-security-admin
```

If `DetectorIds` is non-empty, import the existing detector now:

```bash
terraform -chdir=infra/envs/security-live import 'module.sec_lake.aws_guardduty_detector.main[0]' <detector-id>
```

4. GuardDuty requires the `<raw_bucket>/guardduty/` folder marker to exist before creating the publishing destination (kept out of Terraform state so the CI plan role keeps `deny-object-reads`). Create it once:

```bash
aws s3api put-object \
  --bucket "$(terraform -chdir=infra/envs/security-live output -raw raw_bucket)" \
  --key guardduty/ \
  --server-side-encryption aws:kms \
  --ssekms-key-id "$(terraform -chdir=infra/envs/security-live output -json platform | jq -r .kms_key_arn)" \
  --profile sec-security-admin
```

5. Refresh `TFVARS_MANAGEMENT` and `TFVARS_SECURITY_LIVE` Actions secrets, run `make plan ENV=security-live`, review the plan, and run `make apply ENV=security-live`.
6. Verify after apply that `make plan ENV=security-live` shows no changes (confirming `sandbox` membership stays `Enabled`), and confirm org auto-enable `NONE`, `sandbox` member features `DISABLED`, and export `Status: PUBLISHING`:

```bash
aws guardduty describe-organization-configuration --detector-id "$(terraform -chdir=infra/envs/security-live output -raw guardduty_detector_id)" --region us-east-1 --profile sec-security-admin
aws guardduty get-member-detectors --detector-id "$(terraform -chdir=infra/envs/security-live output -raw guardduty_detector_id)" --account-ids <sandbox-account-id> --region us-east-1 --profile sec-security-admin
aws guardduty describe-publishing-destination --detector-id "$(terraform -chdir=infra/envs/security-live output -raw guardduty_detector_id)" --destination-id "$(terraform -chdir=infra/envs/security-live output -raw guardduty_publishing_destination_id)" --region us-east-1 --profile sec-security-admin
```

## Enabling Cross-Account IAM Snapshots (#26)

1. Apply `management` (`make plan ENV=management && make apply ENV=management`) to create `sec-iam-snapshot-read`.
2. In local, git-ignored `infra/envs/sandbox/terraform.tfvars`, set `security_account_id = "<security-account-id>"` and run `make plan ENV=sandbox && make apply ENV=sandbox` so `sandbox` deploys `sec-iam-snapshot-read`.
3. In local `infra/envs/security-live/terraform.tfvars`, set `enable_iam_snapshot = true`, refresh `TFVARS_SANDBOX` and `TFVARS_SECURITY_LIVE` Actions secrets, then run `make plan ENV=security-live && make apply ENV=security-live`.
4. Trigger a baseline snapshot and build `dim_principal`:

```bash
make iam-snapshot ENV=security-live PROFILE=sec-security-admin
make dim-principal ENV=security-live PROFILE=sec-security-admin
```

Note: passing `START=` or `END=` (`YYYY-MM-DD`) to `make dim-principal` or `dbt run` writes to a diagnostic window table (`dim_principal__window_<start|begin>_<end|latest>`) without modifying canonical `dim_principal`; canonical builds read all archived snapshots. `make dim-principal` executes in `sec-<env>-writer`, so run it outside a 5-minute cycle window (or expect `Guard` to skip overlapping cycles until completion / cancel queries older than 360 s).

## Enabling GeoLite2 Refresh and Enrichment Views (#27)

1. `enable_geoip_refresh` is enabled by default in `security-live` (`false` in `security-replay`). Apply `security-live` to create `sec-live-maxmind-geolite2`, `sec-live-geoip-refresh`, the Wednesday 04:00 UTC EventBridge schedule, and the three `geoip_*` Glue landing tables.
2. Store your MaxMind account ID and license key once in Secrets Manager (values are never committed to Terraform or logs):

```bash
aws secretsmanager put-secret-value \
  --secret-id sec-live-maxmind-geolite2 \
  --secret-string '{"account_id":"<maxmind-account-id>","license_key":"<maxmind-license-key>"}' \
  --region us-east-1 \
  --profile sec-security-admin
```

3. Run an initial GeoLite2 download and build `curated.geo_ranges`, `curated.v_authentication`, and `curated.v_api_activity`:

```bash
make geoip-refresh ENV=security-live PROFILE=sec-security-admin
make geo-enrichment ENV=security-live PROFILE=sec-security-admin
```

Until the scheduled dbt build job (`docs/plan.md` 6.5) is deployed (see below), the Wednesday 04:00 UTC EventBridge schedule refreshes only the raw `geoip/*` landing tables; once `sec-live-daily-dbt` is deployed, it is the sole live writer for `dim_principal`, `geo_ranges`, `v_authentication`, and `v_api_activity` (rebuilding daily at 05:00 UTC via staged build -> dbt tests -> atomic Glue promotion preserving a one-generation grace location for concurrent 5-minute `Detect` queries). Invoke `make dbt-daily ENV=security-live PROFILE=sec-security-admin` on demand; keep `make dim-principal` and `make geo-enrichment` for `security-replay`, bounded diagnostic window tables, or initial pre-dbt bootstrap only. Because `impossible_travel` queries `curated.v_authentication` (`SELECT e.*`) during every `Detect` cycle, run `make dbt-daily` on any fresh environment right after Terraform creates the Glue catalogs—and re-run whenever a Terraform deploy changes `staged.authentication` columns so Athena does not treat the view as stale.

## Daily dbt Job, Image Push, Local Airflow DAG, and dbt CI (#32)

1. Bootstrap the dedicated dbt workgroup and ECR repository before applying the container Lambda (repeat for `security-live` and `security-replay`):

```bash
terraform -chdir=infra/envs/security-live apply -target=module.platform -target=module.sec_lake.aws_ecr_repository.dbt -target=aws_iam_role_policy.ci_rules
make dbt-image-push ENV=security-live PROFILE=sec-security-admin
terraform -chdir=infra/envs/security-live apply
```

For subsequent model or handler updates, `make dbt-image-push ENV=<security-live|security-replay> PROFILE=sec-security-admin` pushes the image, resolves its immutable `@sha256:...` digest from ECR, and calls `lambda:update_function_code` (waiting for `function_updated_v2`). Running `terraform apply` afterward stays aligned via `data "aws_ecr_image" "dbt"`.

2. Trigger the daily Step Functions dbt state machine (`BuildDimensions` -> `BuildEnrichmentViews` -> `AuditRun`, with `Catch` -> `AuditFailure` -> `JobFailed`) on demand, run `dbt build` locally against `security-replay`, or run the CI `dbt build` harness against a throwaway `ci_dbt_*` database:

```bash
make dbt-daily ENV=security-replay PROFILE=sec-security-admin
make dbt-local ENV=security-replay PROFILE=sec-security-admin
AWS_PROFILE=sec-security-admin AWS_REGION=us-east-1 make dbt-ci
```

3. For the local Airflow UI mirroring the daily Step Functions graph (`security_event_lake_daily_dbt`), run `make dbt-airflow-config ENV=security-replay` once and see [`orchestration/airflow/README.md`](../orchestration/airflow/README.md).

To seed `security-replay` deterministically with a pinned GeoLite2 release, copy an archived `geoip/{city_blocks_ipv4,city_locations_en,asn_blocks_ipv4}/ingest_date=YYYY-MM-DD/` prefix into the replay raw bucket before running `make geo-enrichment ENV=security-replay PROFILE=sec-security-admin`.

Note: `make geo-enrichment` executes its `geo_ranges` CTAS in `sec-<env>-writer`, so run it outside a 5-minute cycle window (or expect `Guard` to skip overlapping cycles until completion and cancel writer queries running past `orphan_age_seconds = 360`).

## Synthetic Login Generator (`security-replay` Only, #28)

Generate synthetic CloudTrail `ConsoleLogin` records (`impossible_travel` and `brute_force_burst` scenarios) for `security-replay`:

```bash
# Inspect scenarios locally without touching AWS:
uv run python -m tools.synthetic_logins --list
make synthetic-logins SCENARIO=all DRY_RUN=1

# Seed synthetic RFC 5737 geography + upload all scenarios into sec-replay-raw-* (SSE-KMS):
make synthetic-logins SCENARIO=all SEED_GEO=1 PROFILE=sec-security-admin
make geo-enrichment ENV=security-replay PROFILE=sec-security-admin

# Capture one fresh RUN_ID and recent UTC base time per experiment (reusing an old
# RUN_ID with a new BASE_TIME leaves earlier events on the same principal):
RUN_ID="retract-$(date -u +%Y%m%d%H%M%S)"
BASE_TIME=$(date -u -d '10 minutes ago' +%Y-%m-%dT%H:%M:%SZ)

# Stage 1 (stage 1/2 require explicit BASE_TIME and RUN_ID):
make synthetic-logins SCENARIO=impossible_travel_late_intermediate STAGE=1 BASE_TIME="$BASE_TIME" RUN_ID="$RUN_ID" IP_SLOT=0 SEED_GEO=1 PROFILE=sec-security-admin
# 1) Confirm Stage 1's normaliser receipt landed in landing/_receipts/ with rejected_count == 0,
#    then wait merge_read_settle_seconds (120s) from that ingestion timestamp before cycle 1:
make geo-enrichment ENV=security-replay PROFILE=sec-security-admin
make cycle ENV=security-replay
# 2) `make cycle` only confirms the starter Lambda accepted the execution asynchronously (or returned duplicate),
#    and a Step Functions SUCCEEDED state can still be `Busy` (skipping Merge) or have skipped detection.
#    Verify cycle 1 proceeded past Guard, merged Stage 1 into sec_replay_staged.authentication (and ran detection
#    when validating retraction) before uploading Stage 2 with the exact same RUN_ID and BASE_TIME:
make synthetic-logins SCENARIO=impossible_travel_late_intermediate STAGE=2 BASE_TIME="$BASE_TIME" RUN_ID="$RUN_ID" IP_SLOT=0 PROFILE=sec-security-admin
# 3) Confirm Stage 2's normaliser receipt in landing/_receipts/ (rejected_count == 0), wait 120s from ingestion,
#    then trigger cycle 2 and verify Merge + detection completed (use a fresh RUN_ID for each new experiment):
make cycle ENV=security-replay
```

Note on replay verification scope: both `brute_force_burst` and `impossible_travel` evaluate live against staged CloudTrail `ConsoleLogin` batches and `sec_replay_curated.v_authentication` (using a recent UTC `BASE_TIME` inside `pipeline/detect.py`'s rolling `horizon_hours`, defaulting to `24` hours). Impossible-travel replay exercises normaliser ingestion, zero-reject receipts, `sec_replay_staged.authentication` merges, `sec_replay_curated.v_authentication` geo enrichment (`New York` -> `Ithaca` -> `Toronto`), initial firing on Stage 1, and retraction when Stage 2 inserts the intermediate Ithaca login.

Note: `SEED_GEO=1` writes a synthetic GeoLite2 snapshot under today's `ingest_date` partition, which becomes the active `geo_ranges` source on replay until restored. To restore `sec_replay_curated.geo_ranges` back to an archived GeoLite2 snapshot (even when both sit on the same `ingest_date`), pass both `INGEST_DATE=` and `REFRESH_RUN_ID=`:

```bash
make geo-enrichment ENV=security-replay INGEST_DATE=YYYY-MM-DD REFRESH_RUN_ID=<archive-run-id> PROFILE=sec-security-admin
```

Note on provenance, concurrency, and `event_uid` identity: the deployed `sec-replay-normaliser` tags all ingested replay CloudTrail batches with `data_origin = "capture"` (matching `infra/envs/security-replay/main.tf`), while `SEED_GEO=1` records carry `"data_origin": "synthetic"`. Distinct `RUN_ID`s isolate principal keys, and explicit `IP_SLOT=0..19` (`--ip-slot`) allocates strictly disjoint brute-force IP pools across both `192.0.2.1..100` (single/shared/hidden/quiet IP scenarios) and `198.51.100.41..240` (`brute_force_user_burst`) for up to 20 concurrent batches within 30 minutes (use the same `IP_SLOT` across Stage 1 and Stage 2); when `IP_SLOT` is omitted, slots are derived from `hash(RUN_ID) % 20` on a best-effort basis and can collide across distinct `RUN_ID`s. Because each synthetic `eventID` (`event_uid`) hashes `(run_id, scenario, seq, eventTime)`, reusing a `RUN_ID` with a different `BASE_TIME` yields new `event_uid`s while re-uploading the same `(RUN_ID, BASE_TIME)` is idempotently deduplicated by `pipeline/merge_sql.py`. `tools.synthetic_logins` refuses any environment other than `security-replay`, rejects non-replay S3 buckets, writes `synthetic-<scenario>-<run_id>.json.gz` (or `.stage1`/`.stage2.json.gz` for numbered stages) under `CloudTrail/us-east-1/`, namespaces synthetic GeoIP seeds under `refresh_run_id = synthgeo-<sha256[:24]>` with `seed.`-prefixed keys, and requires explicit `BASE_TIME` and `RUN_ID` whenever `STAGE=1` or `STAGE=2`.

## Weekly capture replay

The replay stack reuses the GitHub OIDC provider owned by security-live in the
security account. Provision that provider first, then the security-replay stack
with the daily dbt image available. Confirm the repository's immutable OIDC
subject IDs and the GitHub Actions secret `AWS_SECURITY_ACCOUNT_ID`.
The `ci_replay_role_arn` output identifies `sec-ci-replay-security`.

The replay workflow runs Sundays at 07:19 UTC and on relevant same-repository
pull requests. Dispatch from main with a capture name or `all`.
Runs serialize against the shared replay stack via the single
`replay-security-replay` concurrency group (`cancel-in-progress: false`); if a
PR push replaces a pending scheduled run, re-dispatch it manually from `main`.
The role discovers replay resources without
Terraform state, uploads only to the replay CloudTrail prefix, reads receipts
and detection state, and starts and monitors the cycle and daily dbt jobs.
Baseline-dependent rules trigger a warm-up when needed. Review the JSON summary
for missing or unexpected rules and missing alerts.

## Real AWS recovery checks in security-replay

After deploying the replay stack, run `make recovery PROFILE=<security-profile>`
with no other replay writers running. This uses real AWS resources, sends test
alerts and deliberately aborts executions. It may build the dbt baseline first.
Use `SCENARIO=baseline`, `abort-detect`, `abort-project` or `orphan-fence` to
select one case. Every recovery case first runs an uninterrupted baseline
and compares DynamoDB state and reader-visible Iceberg projections against it.

The replay-only `sec-replay-orphan-probe` Lambda starts a fixed read-only
Athena query and times out after 10 seconds. The suite checks that the guard
initially reports a busy writer, then cancels the aged query and logs the
fence. Allow at least six minutes for this case. If the query finishes early,
retry with `uv run python -m tools.recovery --scenario orphan-fence --iterations 9000`
(up to 10000, default 4500). The default `--orphan-margin` is 10 seconds.
