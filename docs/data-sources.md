# Data sources

Paths are relative to the selected deployment’s raw bucket unless marked local.
Live data stays private. AWS roles supply temporary credentials. Keep local
profiles, Terraform state, mapping files and raw payloads outside Git.

## Live inputs

| Source and terms | Cadence and limits | Path and handling |
| --- | --- | --- |
| Organization CloudTrail · private AWS audit data under AWS service terms | Continuous S3 delivery, no polling. SQS retries failed objects and routes exhausted retries to the DLQ. | `cloudtrail/AWSLogs/<org>/<account>/CloudTrail/<region>/YYYY/MM/DD/*.json.gz`. EventBridge selects event files and the normaliser rejects digests. |
| GuardDuty · private AWS findings under AWS service terms | Regional export, updated findings default to `FIFTEEN_MINUTES`. Delivery is asynchronous. | `guardduty/AWSLogs/<account>/GuardDuty/<region>/…/*.jsonl.gz`. The service writes encrypted objects. The normaliser reads them with its execution role. |
| IAM inventory · private account metadata under AWS service terms | Daily at 00:15 UTC by default. Paginated IAM reads are subject to service throttling. | `iam/inventory/ingest_date=<day>/<run_id>.json.gz`. Assume the inventory role in each account. Keep identifiers private. |
| MaxMind GeoLite2 City and ASN · [GeoLite terms and limits](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/) | Wednesday 04:00 UTC by default. Two editions per refresh, 30 database downloads per day per account. Observe attribution and stale-copy deletion requirements for archives too. | `geoip/archives/<edition>/ingest_date=<day>/` for ZIPs and `geoip/<dataset>/ingest_date=<day>/` for IPv4 blocks and city locations. Secrets Manager stores the account and licence key. Do not redistribute downloads. |
| Sandbox normal activity · project-generated calls, private AWS logs | Every 15 minutes by default. Eight read-only operations with bounded SDK retries. | Uses the Lambda role and the organization CloudTrail path above. No separate upload or static key. |

This product includes GeoLite2 data created by [MaxMind](https://www.maxmind.com/).
See the [dictionary](data-dictionary.md) for extracted datasets and enrichment semantics.

## Test and replay inputs

| Source and terms | Cadence and limits | Path and handling |
| --- | --- | --- |
| [Splunk Attack Data](https://github.com/splunk/attack_data/tree/34687547f01df0c3fe36710f23ee8bda1698acc1) · Apache-2.0 | Offline, pinned to `34687547f01df0c3fe36710f23ee8bda1698acc1`. No scheduled fetch. Respect GitHub limits when updating. | External checkout under `datasets/`. [Inventory](fixture-inventory.md) records per-file hashes. No raw upload, repository copy or embedded token. |
| [Stratus captures](../captures/README.md) · project-owned sandbox logs, [Stratus Red Team](https://github.com/DataDog/stratus-red-team) tooling under Apache-2.0 | On demand, subject to sandbox API quotas. Clean up each run. | Sanitised `captures/<name>/records.json` plus manifest. Keep identity mappings private. Replay writes `cloudtrail/AWSLogs/<replay-org>/<account>/CloudTrail/<region>/YYYY/MM/DD/*.json.gz`. |
| [Synthetic logins](../tools/synthetic_logins/) · project-generated test data | On demand, no external data API. Replay S3 quotas apply. | Same replay CloudTrail path, documentation IPs and synthetic identities. Optional seed files under `geoip/<dataset>/ingest_date=<day>/` use generated geography. Use the replay role. |
| [flaws.cloud](https://flaws.cloud/) · deferred stretch goal | No download or refresh. Verify reuse terms, attribution and host limits before import. | No current raw path or credentials. Any future import belongs only in replay. |
