# Security Event Lake Data Dictionary

The normaliser writes landing files, receipts and rejects to the external
tables in `<prefix>_<env>_landing`. The cycle merges events into staged Iceberg
tables. Daily dbt maintains dimensions and observations. DynamoDB owns alert
state and the cycle publishes its Iceberg projections.

The three event tables contain only flat snake_case scalar columns. The OCSF
paths below describe their semantic mapping; these files are not nested OCSF
JSON. `unmapped.*` identifies project/source extensions without a direct OCSF
attribute, and is not a new standard OCSF field. Authentication uses the subject
`user.*` paths where API activity uses `actor.user.*`.

All Parquet timestamps, including provenance, are `timestamp[us, UTC]` and have
Hive type `timestamp`. There is no `event_time_us`. CloudTrail eventTime has
whole-second resolution and GuardDuty times have millisecond resolution: Hive's
millisecond read loses none of those source times. `_ingested_at` can contain
microseconds in the file; Hive reads that provenance time at millisecond precision.
Golden timestamps and JSON receipt timestamps use ISO-8601 UTC with `Z`.

Other Arrow/Hive pairs are string/string, bool/boolean, int32/int,
int64/bigint and float64/double. Missing optional scalars are null. Malformed
optional text or containers become null/empty mappings rather than record rejects.
JSON-valued CloudTrail columns retain their values as compact sorted-key UTF-8
JSON strings. `arrival_date` and `arrival_hour` are virtual string columns on
all five Glue tables, sourced from the UTC landing partition, not event time.

## api_activity

Every CloudTrail event except exact `ConsoleLogin`, including other sign-in events.

| Column | Hive type | Source / rule | OCSF attribute path | Notes |
| --- | --- | --- | --- | --- |
| `event_uid` | `string` | eventID; canonical record hash if absent | `metadata.uid` | Never null; missing IDs are accepted. |
| `event_time` | `timestamp` | eventTime | `time` | Required; Z or explicit UTC offset, converted to UTC. |
| `account_id` | `string` | recipientAccountId, else userIdentity.accountId | `cloud.account.uid` | Recipient account, distinct from the principal account. |
| `principal_account_id` | `string` | userIdentity.accountId | `actor.user.account.uid` | Principal account; may differ on cross-account calls. |
| `region` | `string` | awsRegion | `cloud.region` | — |
| `event_source` | `string` | eventSource | `api.service.name` | Required. |
| `event_name` | `string` | eventName | `api.operation` | Required; routing uses this exact name. |
| `event_type` | `string` | eventType | `unmapped.event_type` | CloudTrail event type, not OCSF type_uid. |
| `principal_type` | `string` | userIdentity.type | `unmapped.principal_type` | Original identity type; not an OCSF type enum. |
| `principal_key` | `string` | userIdentity; see identity rules below | `actor.user.uid` | Stable key; never null. |
| `principal_arn` | `string` | userIdentity.arn | `actor.user.uid_alt` | Original ARN; assumed-role session suffix is retained here. |
| `user_name` | `string` | userIdentity.userName; Root → root; AssumedRole → sessionContext.sessionIssuer.userName | `actor.user.name` | Assumed roles use the issuer role name. |
| `user_known` | `boolean` | derived from user_name | `unmapped.user_known` | False for missing or HIDDEN_DUE_TO_SECURITY_REASONS; true otherwise, including root. |
| `access_key_id` | `string` | userIdentity.accessKeyId | `actor.user.credential_uid` | — |
| `src_ip` | `string` | sourceIPAddress | `src_endpoint.ip` | Only values accepted by ipaddress.ip_address; IPv4 and IPv6. |
| `src_endpoint_name` | `string` | sourceIPAddress | `src_endpoint.name` | Only non-IP values, including service names; otherwise null. |
| `user_agent` | `string` | userAgent | `http_request.user_agent` | — |
| `error_code` | `string` | errorCode | `api.response.error` | Null when absent. |
| `error_message` | `string` | errorMessage | `api.response.message` | — |
| `request_parameters` | `string` | requestParameters | `unmapped.request_parameters` | Compact sorted-key JSON string; absent or JSON null → null. |
| `response_elements` | `string` | responseElements | `unmapped.response_elements` | Compact sorted-key JSON string; absent or JSON null → null. |
| `additional_event_data` | `string` | additionalEventData | `unmapped.additional_event_data` | Compact sorted-key JSON string; absent or JSON null → null. |
| `read_only` | `boolean` | readOnly | `unmapped.read_only` | Boolean; true/false strings accepted case-insensitively; absent or invalid → null. |
| `class_uid` | `int` | constant 6003 | `class_uid` | — |
| `category_uid` | `int` | constant 6 | `category_uid` | — |
| `activity_id` | `int` | eventName prefix; see activity table below | `activity_id` | — |
| `type_uid` | `int` | class_uid × 100 + activity_id | `type_uid` | — |
| `status_id` | `int` | errorCode → 2 Failure; otherwise 1 Success | `status_id` | — |
| `_source_file` | `string` | notification bucket/key/version-id | `metadata.log_name` | s3://bucket/key with ?versionId=<id> when supplied. |
| `_record_hash` | `string` | canonical raw record JSON | `unmapped._record_hash` | SHA256 hex of UTF-8 json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False). |
| `_run_id` | `string` | Lambda context.aws_request_id | `unmapped._run_id` | Request ID, shared by rows and receipt. |
| `_ingested_at` | `timestamp` | one injected now() reading per object | `unmapped._ingested_at` | UTC landing write time; also determines both arrival partitions. |
| `data_origin` | `string` | DATA_ORIGIN environment variable | `unmapped.data_origin` | live (default), capture, synthetic, or import; not inferred from key. |

## authentication

CloudTrail `ConsoleLogin` only.

| Column | Hive type | Source / rule | OCSF attribute path | Notes |
| --- | --- | --- | --- | --- |
| `event_uid` | `string` | eventID; canonical record hash if absent | `metadata.uid` | Never null; missing IDs are accepted. |
| `event_time` | `timestamp` | eventTime | `time` | Required; Z or explicit UTC offset, converted to UTC. |
| `account_id` | `string` | recipientAccountId, else userIdentity.accountId | `cloud.account.uid` | Recipient account, distinct from the principal account. |
| `principal_account_id` | `string` | userIdentity.accountId | `user.account.uid` | Principal account; may differ on cross-account calls. |
| `region` | `string` | awsRegion | `cloud.region` | — |
| `event_source` | `string` | eventSource | `api.service.name` | Required. |
| `event_name` | `string` | eventName | `api.operation` | Required; routing uses this exact name. |
| `event_type` | `string` | eventType | `unmapped.event_type` | CloudTrail event type, not OCSF type_uid. |
| `principal_type` | `string` | userIdentity.type | `unmapped.principal_type` | Original identity type; not an OCSF type enum. |
| `principal_key` | `string` | userIdentity; see identity rules below | `user.uid` | Stable key; never null. |
| `principal_arn` | `string` | userIdentity.arn | `user.uid_alt` | Original ARN; assumed-role session suffix is retained here. |
| `user_name` | `string` | userIdentity.userName; Root → root; AssumedRole → sessionContext.sessionIssuer.userName | `user.name` | Assumed roles use the issuer role name. |
| `user_known` | `boolean` | derived from user_name | `unmapped.user_known` | False for missing or HIDDEN_DUE_TO_SECURITY_REASONS; true otherwise, including root. |
| `access_key_id` | `string` | userIdentity.accessKeyId | `user.credential_uid` | — |
| `src_ip` | `string` | sourceIPAddress | `src_endpoint.ip` | Only values accepted by ipaddress.ip_address; IPv4 and IPv6. |
| `src_endpoint_name` | `string` | sourceIPAddress | `src_endpoint.name` | Only non-IP values, including service names; otherwise null. |
| `user_agent` | `string` | userAgent | `http_request.user_agent` | — |
| `error_code` | `string` | errorCode | `api.response.error` | Null when absent. |
| `error_message` | `string` | errorMessage | `api.response.message` | — |
| `request_parameters` | `string` | requestParameters | `unmapped.request_parameters` | Compact sorted-key JSON string; absent or JSON null → null. |
| `response_elements` | `string` | responseElements | `unmapped.response_elements` | Compact sorted-key JSON string; absent or JSON null → null. |
| `additional_event_data` | `string` | additionalEventData | `unmapped.additional_event_data` | Compact sorted-key JSON string; absent or JSON null → null. |
| `read_only` | `boolean` | readOnly | `unmapped.read_only` | Boolean; true/false strings accepted case-insensitively; absent or invalid → null. |
| `outcome` | `string` | responseElements.ConsoleLogin | `status` | Success or Failure; anything else → null. |
| `mfa_used` | `boolean` | additionalEventData.MFAUsed | `is_mfa` | Yes → true; No → false; otherwise null. |
| `login_to` | `string` | additionalEventData.LoginTo | `unmapped.login_to` | Login destination URL. |
| `class_uid` | `int` | constant 3002 | `class_uid` | — |
| `category_uid` | `int` | constant 3 | `category_uid` | — |
| `activity_id` | `int` | constant 1 Logon | `activity_id` | — |
| `type_uid` | `int` | class_uid × 100 + activity_id | `type_uid` | — |
| `status_id` | `int` | errorCode or Failure outcome → 2 Failure; otherwise Success → 1 Success; otherwise 0 Unknown | `status_id` | — |
| `_source_file` | `string` | notification bucket/key/version-id | `metadata.log_name` | s3://bucket/key with ?versionId=<id> when supplied. |
| `_record_hash` | `string` | canonical raw record JSON | `unmapped._record_hash` | SHA256 hex of UTF-8 json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False). |
| `_run_id` | `string` | Lambda context.aws_request_id | `unmapped._run_id` | Request ID, shared by rows and receipt. |
| `_ingested_at` | `timestamp` | one injected now() reading per object | `unmapped._ingested_at` | UTC landing write time; also determines both arrival partitions. |
| `data_origin` | `string` | DATA_ORIGIN environment variable | `unmapped.data_origin` | live (default), capture, synthetic, or import; not inferred from key. |

## detection_finding

One accepted GuardDuty finding version per source JSONL line.

| Column | Hive type | Source / rule | OCSF attribute path | Notes |
| --- | --- | --- | --- | --- |
| `finding_id` | `string` | id | `finding_info.uid` | Required; preserved across finding updates. |
| `updated_at` | `timestamp` | updatedAt | `finding_info.modified_time` | Required; converted to UTC. |
| `created_at` | `timestamp` | createdAt | `finding_info.created_time` | Invalid or absent → null. |
| `account_id` | `string` | accountId | `cloud.account.uid` | — |
| `region` | `string` | region | `cloud.region` | — |
| `type` | `string` | type | `unmapped.type` | GuardDuty finding type, not OCSF type_uid. |
| `severity` | `double` | severity | `unmapped.severity` | Original finite numeric GuardDuty score; not OCSF severity_id. |
| `title` | `string` | title | `finding_info.title` | — |
| `resource_type` | `string` | resource.resourceType | `resources[].type` | Original GuardDuty resource type; flattened single resource. |
| `access_key_id` | `string` | resource.accessKeyDetails.accessKeyId | `actor.user.credential_uid` | Optional; non-AccessKey findings are retained. |
| `principal_id` | `string` | resource.accessKeyDetails.principalId | `actor.user.uid` | Optional; no identity fallback. |
| `user_name` | `string` | resource.accessKeyDetails.userName | `actor.user.name` | — |
| `activity_first_seen` | `timestamp` | service.eventFirstSeen | `finding_info.first_seen_time` | Invalid or absent → null. |
| `activity_last_seen` | `timestamp` | service.eventLastSeen | `finding_info.last_seen_time` | Invalid or absent → null. |
| `count` | `bigint` | service.count | `count` | 64-bit integer; invalid or absent → null. |
| `archived` | `boolean` | service.archived | `unmapped.archived` | Boolean; true/false strings accepted; invalid or absent → null. |
| `event_uid` | `string` | id | `metadata.uid` | Same as finding_id. |
| `event_time` | `timestamp` | updatedAt | `time` | Same as updated_at. |
| `class_uid` | `int` | constant 2004 | `class_uid` | — |
| `category_uid` | `int` | constant 2 | `category_uid` | — |
| `activity_id` | `int` | createdAt == updatedAt (UTC instants) → 1 Create; otherwise 2 Update | `activity_id` | — |
| `type_uid` | `int` | class_uid × 100 + activity_id | `type_uid` | — |
| `status_id` | `int` | null | `status_id` | — |
| `_source_file` | `string` | notification bucket/key/version-id | `metadata.log_name` | s3://bucket/key with ?versionId=<id> when supplied. |
| `_record_hash` | `string` | canonical raw record JSON | `unmapped._record_hash` | SHA256 hex of UTF-8 json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False). |
| `_run_id` | `string` | Lambda context.aws_request_id | `unmapped._run_id` | Request ID, shared by rows and receipt. |
| `_ingested_at` | `timestamp` | one injected now() reading per object | `unmapped._ingested_at` | UTC landing write time; also determines both arrival partitions. |
| `data_origin` | `string` | DATA_ORIGIN environment variable | `unmapped.data_origin` | live (default), capture, synthetic, or import; not inferred from key. |

## Identity and API activity rules

`principal_key` never returns null. Incomplete identities use ARN, then
principalId, then `unknown:<type>` (or `unknown:none`) unless a rule below
specifies a synthetic key. Missing components of those synthetic keys use
`unknown`.

| Identity type | principal_key |
| --- | --- |
| AssumedRole | sessionContext.sessionIssuer.arn; otherwise remove the last session component from `arn:<partition>:sts::<account>:assumed-role/<role>/<session>` and rewrite to `arn:<partition>:iam::<account>:role/<role>`; otherwise generic fallback |
| IAMUser | arn; generic fallback if absent |
| Root | `root:<principal account>` |
| FederatedUser | session issuer ARN, otherwise own ARN, then generic fallback |
| AWSService | `service:<invokedBy>` |
| AWSAccount | `account:<accountId>:<principalId>` |
| Other or missing | ARN, else principalId, else `unknown:<type or none>` |

SSO `AWSReservedSSO_*` roles follow AssumedRole rules with the full issuer ARN.
For AssumedRole, a missing issuer userName means an unknown user even if the
assumed-role session ARN is present.

| API eventName prefix (case sensitive) | activity_id |
| --- | --- |
| Create, Run, Start | 1 Create |
| Get, List, Describe, Head, Lookup | 2 Read |
| Update, Put, Modify, Attach, Set, Enable, Stop | 3 Update |
| Delete, Detach, Remove, Disable | 4 Delete |
| Anything else | 99 Other |

## receipts

One compact JSON object, written **last** at
`landing/_receipts/arrival_date=YYYY-MM-DD/arrival_hour=HH/<object_hash>.json`.
Receipt fields are operational metadata, with no OCSF attribute paths. The two
count maps retain the mandated JSON shape; there are no nested event structs.

| Column | Hive type | Source / rule | OCSF path / notes |
| --- | --- | --- | --- |
| `object_hash` | string | SHA256 hex of UTF-8 `(key + etag)` | —; names all outputs |
| `source_file` | string | Same as row _source_file | —; includes version when supplied |
| `source_bucket` | string | Notification detail.bucket.name | — |
| `source_key` | string | Notification detail.object.key | — |
| `source_version_id` | string | Notification detail.object.version-id | —; null if absent |
| `etag` | string | Notification detail.object.etag | —; used verbatim |
| `source_kind` | string | Key dispatch | —; cloudtrail or guardduty |
| `source_record_count` | bigint | CloudTrail Records length or GuardDuty physical line count | — |
| `rows_per_table` | map<string,bigint> | Written row counts | —; all three event tables, including zeros |
| `rejected_count` | bigint | Number of rejected records/lines | — |
| `rejects_by_reason` | map<string,bigint> | Reject counts by reason | —; only reasons that occur |
| `_ingested_at` | timestamp | Same object landing clock as rows | —; ISO-8601 UTC JSON string |
| `_run_id` | string | Lambda request ID | — |
| `data_origin` | string | DATA_ORIGIN | —; same as rows |
| `normaliser_version` | string | NORMALISER_VERSION | —; Terraform archive output_base64sha256 |

Reconciliation: `source_record_count = sum(rows_per_table) + rejected_count`;
`rejected_count = sum(rejects_by_reason)`. Empty CloudTrail lists produce a
zero-count receipt and no event files. An all-rejected but parseable object
produces rejects and a receipt.

## rejects

Gzip JSON Lines at
`landing/_rejects/arrival_date=YYYY-MM-DD/arrival_hour=HH/<object_hash>.jsonl.gz`.
Each line has the exact shape `{"reason": ..., "index": ..., "record": ...}`.
These are operational records with no OCSF mapping.

| Column | Hive type | Source / rule | OCSF path / notes |
| --- | --- | --- | --- |
| `reason` | string | Fixed reason below | — |
| `index` | bigint | Zero-based record position | —; physical line position for GuardDuty |
| `record` | string | Raw JSON value or unparseable line text | —; JSON SerDe exposes objects/arrays as JSON text, scalars as text, null as null; original typed JSON is preserved in S3 |

| Source | Reject reasons, in validation order |
| --- | --- |
| CloudTrail | not_an_object; missing_event_time; unparseable_event_time; missing_event_name; missing_event_source; record_too_deep |
| GuardDuty | unparseable_line; not_an_object; missing_finding_id; missing_updated_at; unparseable_updated_at |

A required timestamp must carry an explicit zone. Missing/null/empty required
values are missing; invalid nonempty timestamps are unparseable. Optional
GuardDuty timestamps that cannot be parsed become null. Blank GuardDuty lines
count as unparseable_line when another line parses; a terminal newline does
not add a record. A parseable scalar is not_an_object. Missing eventID uses the
canonical hash and is never a reject.

GuardDuty lines split only on LF, with one trailing CR removed per line; only
the single empty element from a terminal LF is ignored. Unicode line separators
inside JSON strings stay in the same record. A GuardDuty line that exceeds the
JSON parser's recursion limit is `unparseable_line`. Records that exceed the
recursion limit during mapping or canonical hashing are rejected as
`record_too_deep` for CloudTrail or `unparseable_line` for GuardDuty. Parsed raw
JSON is preserved in these rejects using serialization without recursion.

## Object processing and catalog

Dispatch accepts `cloudtrail/AWSLogs/*/CloudTrail/*.json.gz` and
`guardduty/AWSLogs/*/GuardDuty/*.jsonl.gz`; CloudTrail-Digest and all other keys
are logged as skipped without reading S3. The gzip CloudTrail body must be a
JSON object with a Records list. GuardDuty bodies are gzip JSON Lines; this
layout is provisional until checked against real export samples in week 3.

S3 read errors, bad gzip/encoding/CloudTrail JSON or envelopes, and GuardDuty
objects with no parseable line write nothing and fail their SQS message. Other
messages continue. Failed writes also fail the message; a partial write has no
new receipt and is completed on retry. Logs contain keys and fixed reasons,
never source records or exception messages.

Each nonempty event table is written in source order as Snappy Parquet at
`landing/<table>/arrival_date=YYYY-MM-DD/arrival_hour=HH/<object_hash>.parquet`.
Rejects follow event files; the receipt is last. Keys are deterministic within
an arrival hour. Retries in another hour use that hour's partition, as required
by the per-object clock; downstream natural-key merges handle those duplicates.
Row content differs between retries only in _ingested_at and _run_id when the
code/configuration is unchanged. S3 versioned reads use the notification's
VersionId. No output uses the retired `landing/_skeleton/` prefix; the host
removes old objects after deployment.

All five tables use external storage and partition projection, with
arrival_date type date, format yyyy-MM-dd, range `2026-12-01,NOW`, daily interval;
arrival_hour type integer, range `0,23`, digits 2. Both partition columns are
Hive strings. Each storage.location.template expands to its own landing prefix
and `arrival_date=${arrival_date}/arrival_hour=${arrival_hour}/`. Parquet uses
ParquetHiveSerDe; JSON uses OpenX JsonSerDe with UTC timestamp formats, TextInputFormat
and HiveIgnoreKeyTextOutputFormat. Rejects use gzip; receipts are uncompressed.
No crawler, partition registration, Glue calls from Lambda, or IAM expansion is
needed for this catalog.

Both `security-live` (live org trail, `data_origin = "live"`) and
`security-replay` (no trail, `data_origin = "capture"`) use `sec_lake` and expose
`landing_database_name`. The module's `data_origin` variable defaults to `live` and
accepts `live`, `capture`, `synthetic` or `import`. No synthetic or capture data is
sent to live. Both native export paths feed the normaliser via EventBridge and SQS.

## Offline proofs

`tests/test_normaliser.py` runs every golden directory through process_batch
using in-memory S3, checks exact decoded schemas, Snappy compression, rows,
rejects, receipts, privacy, write order and reconciliation. Cases cover identity
fallbacks, SSO, service/IPv6 addresses, ConsoleLogin outcomes and MFA, every API
activity prefix, all reject reasons and empty/mixed objects. It also processes
both committed Stratus captures and checks denied tampering, deterministic
same-hour retries, versioned reads, arrival boundaries and partial failures.
`tests/test_normaliser_infra.py` derives Hive columns from the Arrow schemas,
checks JSON contracts, projection, environment wiring and frozen permissions.
Live Glue/Athena JSON SerDe reads remain a host deployment check; offline tests
do not execute Athena.

## Staged tables

`<prefix>_<env>_staged` contains `api_activity`, `authentication` and
`detection_finding`. Each table preserves the landing column order and types
(without `arrival_date` / `arrival_hour`) and appends `_staged_at timestamp`, the
invocation's UTC cycle start truncated to a second. The shared definition is
`ingestion/normaliser/schemas.json`; offline tests compare the staged fields with
the normaliser's Arrow `SCHEMAS`. All timestamp insert values use `timestamp(6)`.

Terraform owns the Iceberg v2 tables under
`s3://<platform bucket>/warehouse/<staged db>/<table>`, partitioned by
`day(event_time)`. The merge Lambda owns their data and uses the platform writer
workgroup. Both `security-live` and `security-replay` enable these resources;
the five-minute schedule is enabled only in `security-live`.
Reserved concurrency is one each on `merge`, `project`, and `maintain`, serializing
invocations per environment. Before deploying `security-live` or `security-replay`,
the host must check `aws lambda get-account-settings` and ensure the account's
Lambda concurrency quota leaves at least 10 unreserved after those reservations
(at least 16 when both stacks share the security account). #17's cycle guard
remains the real writer fence.

| Table | Natural key |
| --- | --- |
| `api_activity` | `event_uid` |
| `authentication` | `event_uid` |
| `detection_finding` | `(finding_id, updated_at)` |

The normal window includes arrival-hour partitions from
`floor_hour(merged_through - 2h)` through the current hour. With no marker it
starts at `merge_initial_start` (default `2026-12-13T00:00:00Z`). Date and hour
predicates use strings and retain partition projection pruning. Bounded runs
(`make merge ENV=<security-live|security-replay> START=<ISO-8601> END=<ISO-8601>`) include the hours
containing both endpoints, add no overlap and never read or advance the marker.
Both endpoints must include a timezone, and every requested hour must have
settled: a bounded run whose last hour ends after the read cutoff (below) is
rejected before any query, with the time it can be retried, rather than merging
part of an hour it would never revisit. Normal runs use `make merge ENV=<security-live|security-replay>`.
Source reads and receipts use the same `_ingested_at <= cycle start - READ_SETTLE_SECONDS`
cutoff. Terraform sets this lag to `normaliser_timeout_seconds + 60`, allowing
in-flight writes to settle. The cutoff can precede the window start; an empty
read still succeeds. `_staged_at` and the marker retain the cycle start, and the
two-hour overlap picks up excluded rows on subsequent cycles.

The source is deduplicated with `row_number()` over the natural key ordered by
`_ingested_at, _source_file`; matching target rows are preserved. A source min/max
`event_time` query supplies literal target pruning bounds. The MERGE source also
uses these bounds, retaining null event times for the blocking null check while
excluding out-of-bounds rows that appear after the pre-query. Empty sources skip
MERGE, but still undergo receipt checks. Rows without receipts are merged too.

All three merges finish before the blocking quality checks:

- Required keys and `event_time` must be non-null on rows inserted this cycle or
  in the event days touched by the source. GuardDuty also requires `finding_id`
  and `updated_at`.
- Natural keys must be unique in every touched event day (grouped across those
  days, so duplicates on different touched days are also caught).
- Every receipt in the window must match landing row counts per table, using the
  arrival partition, filename's `object_hash`, `_source_file`, `_run_id` and
  `_ingested_at` to compare the same normaliser attempt. The receipt check reads
  landing generations beyond the cutoff and defers an old receipt if a newer
  generation with a different `_run_id` has replaced its landing data.
  Missing map entries fail; zero
  expected rows are checked even for empty tables. Every distinct source natural
  key must exist in the target.

Null-key and uniqueness checks use literal event-day bounds from the pre-query
as outer AND predicates, alongside the exact touched-day filter. Null event
times inserted this cycle are checked in a separate `UNION ALL` branch limited
to the null partition.

A failure raises a sanitized operational error, attempts a failed `run_log` row
and an ops SNS summary containing only check/table/counts/window, and leaves the
marker untouched. Athena errors never copy SQL or record values into alerts.
The Lambda reserves time for failure reporting and requests cancellation of
interrupted queries. If Athena or SNS itself is unavailable, audit/alert delivery
cannot be guaranteed; safe log messages identify those secondary failures.

Success writes `run_log` (`job='cycle'`, `step='merge'`) before conditionally moving
`STATE/STATE.merged_through` forward. A stale conditional update is a successful
no-op. Other marker-update failures write a failed row with `step='merge_marker'`
under the same run ID; the successful `step='merge'` row remains unambiguous.
`rows_in` counts all window source rows; `rows_out` uses Athena's DML update
count, falling back to counts of `_staged_at` equal to this cycle. Bytes and duration
cover completed work up to the audit write, excluding the audit query itself.
The cycle's Guard fences orphaned Athena queries as described below (#17).

Repeated rendering with the same window, source bounds and cycle timestamp is
byte-identical. Separate invocations necessarily change the `_staged_at` literal;
live idempotence (the second run inserts zero rows) remains a host acceptance test.

## Cycle state and audit rows (#17)

The standard Step Functions cycle uses the existing DynamoDB `STATE/STATE` item.
All timestamps below are UTC ISO-8601 strings ending in `Z`. Progress markers
are conditional and forward-only; an older or equal value is a logged no-op.
The admission claim instead uses compare-and-swap and owner-only removal.

| Attribute | Meaning |
| --- | --- |
| `last_started_at` | Slot admitted by Guard after execution and writer checks. Busy exits leave it untouched. |
| `last_started_by` | Execution ARN recorded atomically with `last_started_at`; identifies a retry of the same admission. |
| `previous_succeeded` | Prior-cycle success decision recorded with the admission, preserved on retries. |
| `guard_result` | Admitted Guard result, including the original full-evaluation timestamp and fenced count, returned unchanged for the same ARN and slot. |
| `last_success_at` | Slot that reached MarkSuccess after Notify. |
| `last_success_staged_at` | Successful merge's `window_end`, exactly its `_staged_at` for the normal window used by the cycle. This is the merge invocation timestamp, not the scheduled slot. |
| `last_full_eval_at` | Slot that completed the detection branch, including its current Pass placeholders. A skipped branch leaves this unchanged. |
| `active_execution` | Execution ARN holding the atomic admission claim. MarkSuccess removes it only if it still owns the claim. |
| `active_since` | Slot of the execution holding the claim; set and removed with `active_execution`. |

Guard first lists running executions, excluding itself, as a cheap busy filter.
It then consistently reads STATE and claims `active_execution` and `active_since`
only if the observed owner is unchanged (or the attribute is still absent).
An existing different owner is checked with `DescribeExecution`: RUNNING means
busy; a finished execution's claim can be replaced. `ExecutionDoesNotExist` also
allows takeover through the same compare-and-swap on the observed owner. This
recovers claims whose execution history expired during a long idle period or
whose state machine was deleted and recreated under the same name.
A lost compare-and-swap also means busy. This admits only one of two Guards
racing on the same observation.
Failed or busy executions can leave a claim for a later Guard to reclaim.
Unlike the DynamoDB read and conditional write, AWS documents
[`DescribeExecution` as eventually consistent](https://docs.aws.amazon.com/step-functions/latest/apireference/API_DescribeExecution.html),
not strongly consistent. A stale RUNNING response delays takeover; all errors
other than `ExecutionDoesNotExist` fail closed. This contract does not cover
concurrent redrives of finished executions.

After claiming admission, Guard scans writer queries newest first, stopping at
submissions older than `FENCE_LOOKBACK_SECONDS` (default and Terraform: 7200).
The two-hour lookback exceeds Athena's default 30-minute DML execution timeout:
a query cannot continue running beyond that timeout. This assumes the default
timeout and queue delays within the lookback; any raised DML timeout quota must
remain below the lookback. Increase the lookback if those bounds change.
At 15–20 queries per five-minute cycle, roughly 360–480 query IDs
fall within two hours, requiring about 16–22 List/BatchGet calls including the
cutoff page, instead of scanning a whole day. Guard's Athena client uses adaptive
SDK retries with ten total attempts to tolerate control-plane throttling.
A `QUEUED` or `RUNNING`
query older than the merge timeout plus 60 seconds (currently 360 seconds) is
stopped and polled until `SUCCEEDED`, `FAILED` or `CANCELLED`, within the Lambda's
remaining time. A query aged at most that threshold is never cancelled; Guard
exits busy. Unverified cancellation fails the task rather than admitting Merge.
Busy exits reach `Busy` (Succeed). Guard consistently reads the markers before
advancing `last_started_at`; the previous cycle succeeded if no start exists or
`last_success_at >= last_started_at`.
Guard records that decision, its result and `last_started_by` atomically with
the forward-only start marker. Re-entry by the same ARN and slot returns the
stored result without repeating the execution or query checks. Busy and fence
audits use the execution-specific receipts described below to prevent duplicates.

Detection is skipped only when merge inserted zero rows, the previous cycle
succeeded, and the last full evaluation is between zero and strictly less than
one hour before the slot. The detection branch runs Detect and Reconcile (#18);
both branches then run AssignAlerts (#19) and Project (#20) and evaluate
Maintain: minute `00` runs Maintain even when detection was skipped. Both then
run Notify and MarkSuccess. Maintain is still a placeholder.
Merge and Project, each limited to one invocation at a time, retry
`Lambda.TooManyRequestsException` with a 10-second initial interval, 1.5 backoff
and eight attempts (about 493 seconds total backoff), enough to outlast one
300-second invocation still running. Other retry errors and function-error
handling are unchanged.

No `run_log` columns are added. The existing `step` column records whether cycle
detection ran or was skipped; successful cycle rows keep `error` null:

- `step='guard'`: one `skipped` row on a busy exit with `reason` and `fenced`, or
  one `succeeded` row with `fenced` after cancelling old queries. Ordinary proceed
  writes no row. Guard window endpoints are the slot; row and byte counts are zero.
  Guard operational summaries continue to use JSON in `error`.
- `step='cycle'` when detection ran, or `step='cycle_detection_skipped'` when it
  was skipped: one `succeeded` row with the merge's actual window and row/byte counts, and
  duration from execution start to MarkSuccess (excluding its audit INSERT).

Cycle-duration consumers select `step IN ('cycle','cycle_detection_skipped')`.
The execution ARN is the run ID for these rows. Audits are attempted at most once
per execution and step. In the existing state table, `PK=STATE` and
`SK=AUDIT#<execution ARN>#<step>` hold `audit_reserved`, `guard_result` (null for
cycle rows), and `completed_at`. These receipts are retained; they use the existing
STATE-only IAM boundary. Separate sort keys keep concurrent busy exits from
overwriting each other's receipts.

Ordering is deliberate: success markers advance, a conditional update reserves
the audit, the INSERT completes, and a second update records `completed_at`.
A completed receipt suppresses another INSERT. An INSERT failure, or failure to
record its completion, logs the execution and step and raises. A retry finding
only a reservation also logs and fails; it never silently claims audit success
or risks a duplicate row. A crash between reservation and INSERT can therefore
leave a missing row requiring inspection of `run_log` before recovery. Guard's
busy and fence audits follow the same reservation protocol; ordinary admission
does not create an audit receipt.

After markers and audit completion, MarkSuccess publishes `CycleSucceeded=1`
(unit Count, no dimensions) in `SecurityEventLake/<prefix>-<env>`, then releases
its admission claim. Metric publication errors propagate. A retry may republish
the metric, always using the receipt's original completion timestamp so retries
cannot move the heartbeat forward. The metric indicates success presence, not
an exact execution count. Only MarkSuccess emits it; Busy does not.
The schedule-gated no-success alarm watches its Sum over 1200 seconds, threshold
less than one, with missing data breaching and the ops SNS action. This is the
host-approved F1/A5 deviation from `AWS/States ExecutionsSucceeded`, which counted
Busy exits and could hide a stalled cycle. `cloudwatch:PutMetricData` is restricted
to this namespace using the
[`cloudwatch:namespace` condition](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudwatch.html).

Merge's own audit and marker behavior is unchanged.
Scheduled names are `slot-YYYYMMDDTHHMMZ`;
manual names are `manual-YYYYMMDDTHHMMSSZ`. Duplicate names cannot start another
execution within Step Functions' name-retention window. `ExecutionAlreadyExists`
returns `{"started":false,"reason":"duplicate","name":"<name>"}`. Identical
input for a still running execution is accepted idempotently by Step Functions,
which returns the existing execution; because its `startDate` predates the call
by more than a second, the starter reports that as the same duplicate result.

## Detection occurrences (#18)

`pipeline/detect.py` runs as the cycle's Detect and Reconcile tasks (Lambda
`<prefix>-<env>-detect`). Rules come from `detections/rules/*.yaml`; Terraform
decodes them, inlines each rule's SQL and packages the list as
`detections/rules.json`, so the Lambda needs no YAML parser. Terraform's YAML
decoder and PyYAML disagree on some scalars (`y`, `1_000`, `1e3`, dates), so CI
also requires Terraform's decoding of every rule to equal what it validated, and
the Lambda rejects rules whose key fields have the wrong type.

**Horizon.** `anchor_end` is the cycle slot and `anchor_start = anchor_end - H`
(`detection_horizon_hours`, default 24). Each rule reads context
`[anchor_start - lookback, anchor_end + lookahead]`, with literal day bounds
`[date(context_start), date(context_end) + 1 day)` for partition pruning. The
same slot always renders the same SQL.

**Detect** starts one Athena query per rule in the writer workgroup, waits for
all of them and returns only their query IDs, so results never pass through the
Step Functions payload. It also returns `evaluation_digest`, a sha256 of the
loaded rule set (ids, versions, SQL, parameters), the horizon hours and the
staged database. Reconcile recomputes it from its own configuration and fails if
they differ, so a deploy between the two tasks never interprets one evaluation
with another's rules or horizon; the next cycle re-evaluates. A failed query stops the others and fails the cycle.
Rules with `requires_baseline: true` run only when `STATE.obs_built_through`
(a `YYYY-MM-DD` date, written from #33) is at least the slot date minus one
day; otherwise they are skipped and one ops message lists the skipped rule ids.

**Result contract.** Each rule's SQL returns exactly these columns, in order:

| Column | Type | Notes |
| --- | --- | --- |
| `occurrence_key` | varchar | The rule's deterministic anchor (plan 7.4); not null |
| `anchor_time` | timestamp(6) | Must fall inside `[anchor_start, anchor_end]`; fixed for a given `occurrence_key` |
| *each `dedup_fields` entry* | varchar | In the rule's `dedup_fields` order; `account_id` must not be null or empty; fixed for a given `occurrence_key` |
| `severity` | varchar | `low`, `medium`, `high` or `critical` |
| `condition_event_time` | timestamp(6) | Event time of the evidence that completed the condition |
| `condition_staged_at` | timestamp(6) | `_staged_at` of that evidence |
| `evidence_event_uids` | varchar | JSON string array: `json_format(CAST(slice(arr, 1, 50) AS JSON))` |
| `event_count` | integer | |
| `geo_version` | varchar | Nullable |
| `baseline_confidence` | varchar | Optional trailing column accepted only for `requires_baseline: true` rules: `low` or `high`. Stored in DynamoDB occurrence items (not added to Iceberg `curated.detections` to preserve live table schema). |

Timestamps are read as UTC (an Athena ` UTC` suffix is accepted). A column
mismatch, a duplicate `occurrence_key`, an anchor outside the horizon or a bad
value fails Reconcile before any write. `anchor_time` must be a function of
`occurrence_key`: it is part of the item's sort key, so a stored occurrence
whose anchor comes back different is a contract violation that fails Reconcile
before any write, never an in-place update. The dedup values are fixed the same
way: they decide which alert an occurrence belongs to (#19), so a stored
occurrence whose dedup values come back different also fails Reconcile before
any write. Each occurrence also has an anchor
record, `PK=OCC#<rule_id>#ID`, `SK=<occurrence_id>`, holding its `anchor_time`,
so the check holds even after the stored anchor has left the horizon. The record
is written in the item's create transaction (absent, or already holding the
same anchor).

**Identifiers.** Hash inputs are compact JSON arrays, so no field value can be
confused with a separator:

- `occurrence_id = sha256(json(["<rule_id>", <version>, "<occurrence_key>"]))`
- `dedup_key = sha256(json(["<rule_id>", [<dedup field values in order>]]))`;
  the rule version is excluded, so a version bump continues the same alert (#19).

**Items.** Occurrences live in the state table:

| Attribute | Notes |
| --- | --- |
| `PK` | `OCC#<rule_id>` |
| `SK` | `<anchor_time>#<occurrence_id>`; fixed-width `YYYY-MM-DDTHH:MM:SS.ffffffZ` so keys sort by time |
| `status` | `active` or `retracted` |
| `rule_id`, `rule_version`, `occurrence_id`, `occurrence_key` | |
| `dedup_key`, `dedup_values` | `dedup_values` maps each dedup field to its value |
| `severity`, `anchor_time`, `condition_event_time`, `condition_staged_at` | |
| `evidence_event_uids` | At most 50 |
| `event_count`, `geo_version` | |
| `created_at`, `updated_at` | `updated_at` changes on every content change and only ever moves forward (see Projection) |
| `last_produced_slot` | Slot of the last create or change |
| `alert_id` | Written by AssignAlerts (#19); Reconcile never removes it |
| `assign_pending` | `"1"` after every Reconcile write; AssignAlerts removes it, or parks it as `parked#<rule_id>` while the rule is not deployed (#19) |
| `project_pending` | `"1"` with every change to `updated_at`; Project removes it (#20) |

**Reconcile** writes only while `STATE.active_execution` is its own execution.
It checks once before reading results, and every write is a DynamoDB transaction
whose first item is a `ConditionCheck` on that claim. An execution that loses the
claim (a failed execution redriven after a later Guard took over, or an aborted
execution whose Lambda is still running) fails as superseded at its next write
and writes nothing more. A create is one transaction holding the claim check,
the anchor record and the item.
Then, per rule, it reads every stored item whose anchor is in the horizon,
checks every produced row against them, and only then:

- creates a produced occurrence that does not exist (conditional on absence);
- updates one whose content changed (status, severity, evidence, counts,
  condition times or `geo_version`), conditional on the `updated_at` it read;
- writes nothing for one that is identical, so re-running a cycle changes nothing;
- marks `retracted` every `active` item in the horizon that was not produced.

A retracted occurrence that is produced again becomes active. A rule version
bump changes `occurrence_id`, so the old version's occurrences in the horizon are
retracted and new ones created. Occurrences of a rule deleted from the repo, and
anchors older than the horizon, are left untouched. A conditional-write conflict
fails the step; the next cycle repeats it.

### Rules shipped

All eight [rule definitions](../detections/rules/) use version 1.

| Rule | Occurrence | Severity | Dedup |
| --- | --- | --- | --- |
| `brute_force_burst` v1 | One per 5-minute `ConsoleLogin` failure threshold crossing (`min_failures = 10`) per IP (all users) or known user (`user_known = true`): `occurrence_key` = `<group_type>:<event_uid>`, `anchor_time` = crossing failure's `event_time`, sorted evidence `[uids]` (+ follow-up success UID), `event_count` >= 10, `geo_version` NULL | `critical`: follow-up `Success` within 30 m; `medium`: otherwise | `account_id`, `group_type`, `group_value`; suppression 1 h |
| `discovery_burst` v1 | One per 10-minute threshold crossing per `(account_id, principal_key)`: `distinct_ops` (`>= 30` distinct `List*`/`Describe*`/`Get*` `event_source:event_name` pairs) or `denied` (`>= 20` `AccessDenied`-family errors): `occurrence_key` = `<burst_type>:<event_uid>`, `anchor_time` = crossing event's `event_time`, sorted evidence `[uids]` (capped at 50: crossing UID first, then for `distinct_ops` one latest UID per distinct operation before duplicate repeats, filled newest-first), `event_count` = window event count, `geo_version` NULL | `medium` | `account_id`, `principal_key`, `burst_type`; suppression 1 h |
| `guardduty_correlation` v1 | Latest-version (`row_number() OVER (PARTITION BY finding_id ORDER BY updated_at DESC, _staged_at DESC) = 1` before any filter) `AccessKey` findings correlated with same-account, same-access-key sensitive `api_activity` calls (including denied attempts) in `[activity_first_seen - 1h, activity_last_seen + 1h]`: `occurrence_key` = `<finding_id>:<event_uid>`, `anchor_time` = call `event_time`, `condition_event_time` = `greatest(call.event_time, finding.updated_at)`, evidence `[finding_id, event_uid]`, `event_count` 2, `geo_version` NULL | `critical`: finding `severity >= 7.0`; `high`: otherwise | `account_id`, `access_key_id`, `finding_id`; suppression 1 h |
| `impossible_travel` v1 | One per consecutive `ConsoleLogin` success pair per `(account_id, principal_key)` within `24h` where distance `>= 500 km` and speed `> 900 km/h` (or `gap_ms = 0`): `occurrence_key` = `<prev_event_uid>:<event_uid>`, `anchor_time` = second login `event_time`, evidence `[prev_event_uid, event_uid]`, `event_count` 2, `geo_version` populated | `high` | `account_id`, `principal_key`; suppression 1 h |
| `key_used_from_new_place` v1 | First novel long-term IAM access key (`access_key_id LIKE 'AKIA%'`, excluding short-lived `ASIA*` STS session keys) `(account_id, access_key_id, location_kind, location_value)` in `[anchor_start, anchor_end]` checking `country` and `asn` independently against exact `[event_time - 30d, event_time)` (`obs_key_location_daily` matching-`geo_version` interior days + `v_api_activity` boundary days and candidate-key-scoped mismatched/missing interior fallback; `requires_baseline: true`): `occurrence_key` = `<new_country|new_asn>:<event_uid>`, `anchor_time` = `event_time`, evidence `[event_uid]`, `event_count` 1, `geo_version` populated, `baseline_confidence` = `high` (history `>= 30d`) or `low` (`< 30d`) | `medium`: mature baseline; `low`: `< 30d` key history | `account_id`, `access_key_id`, `dimension`; suppression 1 h |
| `logging_tampering` v1 | One per matching CloudTrail event: `occurrence_key` = the event's `event_uid`, `anchor_time` = its `event_time`, evidence `[event_uid]`, `event_count` 1, `geo_version` NULL | `critical`: successful `StopLogging`, `DeleteTrail`, `DeleteDetector`; `high`: otherwise | `account_id`, `principal_key`; suppression 1 h |
| `root_account_use` v1 | One per non-allow-listed root CloudTrail event (`principal_key LIKE 'root:%'` across `api_activity` and `authentication`): `occurrence_key` = `event_uid`, `anchor_time` = `event_time`, evidence `[event_uid]`, `event_count` 1, `geo_version` NULL | `high` | `account_id`, `principal_key`; suppression 1 h |
| `unusual_api_call` v1 | First novel `(account_id, principal_key, event_source, event_name)` in `[anchor_start, anchor_end]` absent from exact `[event_time - 30d, event_time)` (`obs_principal_operation_daily` interior days + staged `api_activity` boundary days; `requires_baseline: true`): `occurrence_key` = `event_uid`, `anchor_time` = `event_time`, evidence `[event_uid]`, `event_count` 1, `geo_version` NULL, `baseline_confidence` = `high` (history `>= 30d`) or `low` (`< 30d`) | `high`: sensitive op (`CreateAccessKey`, `AttachUserPolicy`, `PutBucketPolicy`, `GetSecretValue`); `medium`: mature baseline; `low`: `< 30d` history | `account_id`, `principal_key`, `event_source`, `event_name`; suppression 1 h |

The matched operations, critical subset, and `allow_list.operations` exclusions
(`event_source:event_name`) are configured per rule; see
[detections/README.md](../detections/README.md#rules).

## Alerts and notifications (#19)

`pipeline/alerts.py` runs as the cycle's AssignAlerts and Notify tasks (Lambda
`<prefix>-<env>-alerts`). The decisions are pure functions (`choose`,
`assign_batch`, `recompute`); the step code only reads and writes the state
table. Every write is a transaction fenced on the cycle claim, as in Reconcile,
and conditional on the `updated_at` it read.

**Alert items** (`PK=ALERT#<alert_id>`, `SK=ALERT`):

| Attribute | Notes |
| --- | --- |
| `alert_id` | `sha256(json([dedup_key, occurrence_id]))` of the occurrence that opened it |
| `rule_id`, `dedup_key`, `dedup_values` | From that occurrence |
| `status` | `open`, `acknowledged`, `closed`, `false_positive` or `withdrawn` |
| `first_seen`, `last_seen` | Min and max `anchor_time` of its active occurrences |
| `event_count` | Distinct evidence event ids over its active occurrences (each occurrence keeps at most 50) |
| `max_severity` | Highest severity of its active occurrences (`low` < `medium` < `high` < `critical`) |
| `notified_severity`, `notified_at` | Last severity sent and when SNS accepted it |
| `notify_pending`, `notify_since` | Present only while a notification is due |
| `close_reason` | Set by `make alert-close` |
| `created_at`, `updated_at` | `updated_at` changes on every change except flag bookkeeping, and only ever moves forward (see Projection) |
| `project_pending` | `"1"` with every change to `updated_at`; Project removes it (#20) |

**Membership and registry items**, written in the same transactions as the
alert changes they describe and always read with `ConsistentRead`:

| Item | Key | Meaning |
| --- | --- | --- |
| Member | `PK=ALERT#<alert_id>`, `SK=MEMBER#<occurrence PK>#<occurrence SK>` | One per assigned occurrence (`occurrence_pk`, `occurrence_sk`); recomputation reads the alert's members from here |
| Open-alert registry | `PK=DEDUP#<dedup_key>`, `SK=OPEN#<alert_id>` | Present exactly while the alert is `open` or `acknowledged`; the alerts an occurrence may join |

**Work queues.** Two sparse, KEYS_ONLY GSIs: `assign_pending` (`assign_pending`,
`SK`) and `notify_pending` (`notify_pending`, `notify_since`). Index reads are
eventually consistent, so the indexes only find work: every item found is read
again with `ConsistentRead`, and membership and candidates never come from an
index. Index lag can delay an item by one cycle; it cannot lose one, because its
flag stays set.

**AssignAlerts** runs every cycle, including cycles that skip detection, so
leftover work (index lag, a deferred batch) waits at most one cycle. It takes
flagged occurrences, earliest
anchor first across the ordinary queue and the parked queues of deployed rules,
at most 1,000 per cycle (`deferred: true` when more remain), so a busy queue
cannot starve a redeployed rule's older work. An
occurrence of a rule that is not deployed is parked (`assign_pending =
parked#<rule_id>`) so it cannot hold up the queue, and rejoins it when that rule
is deployed again (`parked` count).

1. Each active occurrence without an `alert_id`, in (`anchor_time`,
   `occurrence_id`) order, joins the open or acknowledged alert with its
   `dedup_key` whose window `[first_seen - suppression, last_seen + suppression]`
   contains its anchor (nearest `last_seen`, then smallest `alert_id`), or opens a
   new alert. One transaction writes the occurrence's `alert_id`, its member item
   and the alert (a new alert with its registry entry, or the existing alert's
   bounds, conditional on the alert as read even when the bounds do not move, so
   an alert closed meanwhile refuses the assignment). `suppression` comes from
   the deployed rule.
2. Every alert of a flagged occurrence is recomputed from all its occurrences and
   written only if something changed. An alert left with no active occurrences
   becomes `withdrawn` and leaves the registry; a withdrawn alert whose occurrence
   is active again returns to `open` and the registry. `closed` and `false_positive` alerts keep their status and are never
   notified. `notify_pending` is set while the alert is open or acknowledged and
   `max_severity` ranks above `notified_severity` (none ranks below `low`).
3. Each flag is removed, conditional on the occurrence's `updated_at`, which does
   not change.

A crash at any point leaves flags behind, so the next cycle completes the work
and reaches the same alerts. Within one cycle the result does not depend on the
order occurrences arrived in. Across cycles assignment is sticky: an occurrence
that would have bridged two alerts, but arrived after both were opened, joins one
of them, and alerts are never merged afterwards.

**Notify** runs every cycle, skipped or not. Each alert in `notify_pending` is
first recomputed from its members, read consistently, and written if anything
changed, so a retraction AssignAlerts has not reached yet is never sent. An alert
that is then withdrawn, closed or no longer due has its flag cleared without
sending. Immediately before publishing, Notify checks the cycle claim and the
alert's `updated_at` again; a takeover stops the cycle, and an alert changed in
between waits for the next cycle. Otherwise it is published to SNS topic
`<prefix>-<env>-alerts` (encrypted with the lake key; email subscribers from
`alert_emails`, default the ops list) with subject `[<SEVERITY>] <rule_id> alert`,
a JSON body (`alert_id`, `rule_id`, `severity`, `status`, `dedup_values`,
`first_seen`, `last_seen`, `event_count`, up to 10 `evidence_event_uids`) and
message attribute `alert_id`. It is then marked sent, conditional on
`max_severity` being unchanged; an escalation in between leaves it pending for
the next cycle. SNS publishing cannot join a DynamoDB condition, so a change in
the moment between that last check and the publish can still send once more.
Delivery is at least once: a crash after publishing re-sends, and duplicates
carry the same `alert_id`. Notify publishes
`NotifyPendingOldestSeconds` (0 when nothing waits); alarm
`<prefix>-<env>-notify-pending-stale` fires above 600 seconds.

**Status changes.** `make alert-close ENV=<security-live|security-replay> ID=<alert_id> REASON=fp`
(any other lower-case word closes as `closed`) and `make alert-ack ... ID=…` are
conditional: both read the alert and write only if its `updated_at` is unchanged;
close needs `open` or `acknowledged` and removes the registry entry in the same
transaction; ack needs `open`. A cycle that read the alert before the change
fails its conditional write and repeats on the next cycle.

## Projection: Iceberg detections and alerts (#20)

`pipeline/project.py` runs as the cycle's Project task (Lambda
`<prefix>-<env>-project`, one invocation at a time), after AssignAlerts and
before Notify, on every cycle, skipped or not. It keeps two Iceberg tables in
the Glue database `<prefix>_<env>_curated` equal to the state table, for Athena
and Grafana. They are projections: DynamoDB stays the only source of truth, and a
crash can delay a projection but never change the state.

| Table | One row per | Key | Partition | Columns |
| --- | --- | --- | --- | --- |
| `detections` | occurrence | `occurrence_id` | `day(anchor_time)` | the occurrence attributes above |
| `alerts` | alert | `alert_id` | `month(created_at)` | the alert attributes above, without the work-queue flags and `notify_since` |

Columns are listed in `pipeline/projection.json`, which both the code and
Terraform read. Timestamps are UTC (Athena keeps Iceberg timestamps to the
millisecond), `dedup_values` is a JSON string, `evidence_event_uids` is an array
of strings, and an attribute an item does not have yet is NULL. `revision` is
the item's `updated_at` text, exact to the microsecond: it orders versions.

**What is projected.** Every write that moves an occurrence's or alert's
`updated_at` also sets `project_pending = "1"`: Reconcile's creates, updates and
retractions; AssignAlerts' assignments, new alerts, bounds and recomputations;
Notify's mark-sent (so `notified_at` reaches the table); and `make alert-close` /
`make alert-ack`. A third sparse, KEYS_ONLY GSI, `project_pending`
(`project_pending`, `updated_at`), lists them oldest change first. Flag
bookkeeping (clearing a work-queue flag, parking) leaves `updated_at` and
`project_pending` alone.

**`updated_at` only moves forward.** Each writer stamps `max(now, previous +
1 µs)`, so two changes in one step, or a host whose clock lags the cycle's, still
give a strictly later value. Every writer of an existing item is also
conditional on the `updated_at` it read (Notify's mark-sent included), so a
later stamp is never overwritten by an earlier one. The projection relies on
this to let only newer content win.

**Each run.**

1. Takes at most 1,000 queued keys (`deferred: true` when more remain) and reads
   each item again with `ConsistentRead`; an item no longer flagged (index lag)
   is skipped.
2. Per table, writes the rows as NDJSON to
   `s3://<platform>/projection/<table>/batch=<batch_id>/rows.json` (lake key; the
   prefix expires after 7 days), checks the cycle claim, and runs one `MERGE`
   from the external table `<table>_batch` (JSON, injected `batch` partition):
   insert a new id; replace a row only when the staged `revision` is later. The
   guard never compares timestamps, which Athena rounds to the millisecond.
   Item values never enter SQL text, only the hex `batch_id`.
3. Removes each flag, conditional on the `updated_at` it read. An item changed
   since then keeps its flag (`requeued`) and is projected again next cycle.
4. Sets `STATE.projected_through` to the cycle time only when nothing was
   deferred or requeued and a final index read finds the queue empty. That read
   is eventually consistent, so a change committed a moment earlier may not show
   yet; it is projected next cycle all the same. The marker is for monitoring;
   work is chosen by the queue, not by time.

A run that did work, or failed, writes a `run_log` row with step `project`; a
failure also sends a summary (stage, check, counts; no values) to the ops topic
and fails the cycle with every flag still set. A run that lost the cycle claim
stops without writing anything more: the claim is checked again before the
success audit and before any failure is reported, because a new owner's Guard
has already inspected the writer workgroup. A failure whose ownership cannot be
checked is not reported either; the failed cycle still raises its alarm. An
empty queue runs no query.

**Idempotence.** Re-running Project, including after a crash between the `MERGE`
and the flag removals, changes nothing: every staged row's `revision` equals
the row already in the table, so nothing is updated, and the flags are then
removed. An older batch can never overwrite a newer row, even one changed less
than a millisecond later.

**Rebuilding.** `make project-requeue ENV=<security-live|security-replay> [KIND=alerts|detections]`
sets `project_pending` on every occurrence and/or alert (a keys-only scan;
`updated_at` is left alone), so the next cycles insert any row missing from the
table. To rebuild a table from scratch, recreate it empty, then requeue.

## IAM inventory snapshots and `dim_principal` (#26)

Daily cross-account IAM snapshots land as gzipped UTF-8 NDJSON at
`s3://<raw-bucket>/iam/inventory/ingest_date=YYYY-MM-DD/<run_id>.json.gz`
(SSE-KMS) and are queried through external table `<prefix>_<env>_landing.iam_inventory`
with date partition projection (`ingest_date` string, range `2026-12-01,NOW`).
Shared column definitions live in `ingestion/iam_snapshot/schema.json`.

| Column | Hive type | Source / rule | Notes |
| --- | --- | --- | --- |
| `record_type` | `string` | `account_snapshot` or `principal` | Sentinel row carries `principal_count`; principal rows carry identity and posture. |
| `snapshot_at` | `timestamp` | Single UTC instant for the Lambda run | Format `YYYY-MM-DDTHH:MM:SSZ`. |
| `snapshot_run_id` | `string` | Sanitized Lambda request or run ID | Used with `snapshot_at` to break same-timestamp ties. |
| `account_id` | `string` | Target 12-digit AWS account ID | Covers `security`, `management`, and `sandbox`. |
| `data_origin` | `string` | `DATA_ORIGIN` env var | `live`, `capture`, `synthetic`, or `import`. |
| `principal_count` | `int` | Emitted principal count for the account | Non-null on `account_snapshot`; null on `principal`. |
| `principal_key` | `string` | User/role ARN or `root:<account_id>` | Matches normaliser `principal_key`; null on `account_snapshot`. |
| `principal_arn` | `string` | Full IAM ARN (`<partition-qualified IAM root ARN>` for Root) | Null on `account_snapshot`. |
| `principal_id` | `string` | `UserId`, `RoleId`, or `account_id` (Root) | Null on `account_snapshot`. |
| `principal_type` | `string` | `IAMUser`, `IAMRole`, or `Root` | Null on `account_snapshot`. |
| `principal_name` | `string` | `UserName`, `RoleName`, or `root` | Null on `account_snapshot`. |
| `path` | `string` | IAM path (`/` etc.) | Null for Root and `account_snapshot`. |
| `created_at` | `timestamp` | UTC IAM `CreateDate` | Null for Root and `account_snapshot`. |
| `has_console` | `boolean` | Login profile exists (`IAMUser`), `false` (`IAMRole`), null (`Root`) | Root console status is omitted by `GetAccountSummary`; null on `account_snapshot`. |
| `mfa_enabled` | `boolean` | Active MFA device (`IAMUser`), `AccountMFAEnabled` (`Root`), null (`IAMRole`) | Null on `account_snapshot`. |
| `access_key_ids` | `array<string>` | Sorted access key IDs (`IAMUser`), `[]` (`IAMRole`/`Root`) | Null on `account_snapshot`. |
| `active_access_key_count` | `int` | Count of `Active` keys (`IAMUser`), `AccountAccessKeysPresent` (`Root`), `0` (`IAMRole`) | Null on `account_snapshot`. |
| `policies` | `array<string>` | Sorted direct, `inline:<name>`, and `group:<group>:<policy>` entries | Null on `account_snapshot`. |
| `permissions_boundary_arn` | `string` | Attached permissions boundary ARN | Null when absent. |
| `groups` | `array<string>` | Sorted IAM group names (`IAMUser`), `[]` (`IAMRole`/`Root`) | Null on `account_snapshot`. |

### `curated.dim_principal` (dbt SCD2 dimension)

`transform/models/dim_principal.sql` builds `<prefix>_<env>_curated.dim_principal`
from all archived snapshots in `landing.iam_inventory` (routing `landing` by
dbt target `live`/`replay`/`ci` via `transform/models/sources.yml`, and keeping
exact database names via `transform/macros/generate_schema_name.sql`). All
timestamp outputs (`created_at`, `valid_from`, `valid_to`, `_built_at`) are
explicitly cast to `timestamp(6)`, matching every Iceberg table in the lake.
`make dim-principal` validates invariants on a staging Iceberg build first and
publishes atomically via Glue `UpdateTable` (reclaiming only the superseded
`dim_principal_data/` S3 prefix afterwards). Both `dim_principal.sql` (`alias`)
and `make dim-principal` route any bounded `START=` or `END=` build to
`dim_principal__window_<start|begin>_<end|latest>` so partial windows never
overwrite canonical history. Note that `make dim-principal` runs in the writer
workgroup (`sec-<env>-writer`); any overlap with a 5-minute cycle lets `Guard`
skip the cycle (`busy_query`) or cancel queries running past 360 s. Backfills
reproduce identical SCD2 intervals and state flags:

- **Pre-first-snapshot intervals:** Principals observed at the account's first
  snapshot whose `created_at` is null or earlier than `first_snapshot_at` get an
  initial `[1970-01-01T00:00:00Z, first_snapshot_at)` row with
  `principal_state_known = false`, `is_deleted = false`, `is_current = false`,
  identity columns from the first snapshot, and null posture columns.
- **Deletions & recreations:** Missing principals on a subsequent `account_snapshot`
  transition to `is_deleted = true` with carried-forward static identity fields
  and null posture columns. Recreation with the same `principal_key` (including
  between consecutive snapshots via `principal_id`/`created_at` changes) opens a
  new interval.
- **Interval keys:** `[valid_from, valid_to)` with `is_current = (valid_to IS NULL)`
  and deterministic `principal_version_id = <account_id>|<principal_key>|<valid_from>|<known|unknown>`.
- **SCD2 invariants:** `transform/tests/assert_dim_principal_scd2_invariants.sql`
  enforces zero overlaps, zero gaps, single current row per `(account_id, principal_key)`,
  and valid posture/flag combinations. Run locally with DuckDB in CI or on Athena
  with `make dim-principal ENV=<security-live|security-replay>`.

## GeoLite2 refresh, `geo_ranges`, and enrichment views (#27)

Weekly MaxMind GeoLite2 City & ASN CSV downloads (`ingestion/geoip_refresh/`)
read `{"account_id": ..., "license_key": ...}` from Secrets Manager
(`<prefix>-<env>-maxmind-geolite2`, KMS-encrypted), archive the raw `.zip` files
to `s3://<raw-bucket>/geoip/archives/<edition>/ingest_date=YYYY-MM-DD/`, and
stream IPv4 CSV tables into gzipped UTF-8 NDJSON (`compresslevel=1`, with
`city_blocks_ipv4` sharded across up to 8 parallel `-partXX.jsonl.gz` objects for
Athena scan parallelism) exposed in `<prefix>_<env>_landing`
with `ingest_date` partition projection (`date` `yyyy-MM-dd` `2026-12-01,NOW`):

- Lambda sizing note: `docs/plan.md` initially sketched 512 MB; based on local
  350k-row streaming benchmark scaling (~9.3 s at ~0.93 s per 350k rows for
  integer CIDR parsing + gzip level 1, scaling linearly to ~3.5M GeoLite2 City
  IPv4 rows plus CSV decoding and S3 upload), `sec-<env>-geoip-refresh` uses
  `1769` MB (`1` full vCPU on arm64) and a `600` s timeout for comfortable
  weekly headroom.

- `geoip_city_blocks_ipv4` (`ingestion/geoip_refresh/city_blocks_schema.json`)
- `geoip_city_locations_en` (`ingestion/geoip_refresh/city_locations_schema.json`)
- `geoip_asn_blocks_ipv4` (`ingestion/geoip_refresh/asn_blocks_schema.json`)

Every landing row records `geo_version` (`city=<ver>;asn=<ver>`), `ingested_at`,
`refresh_run_id`, and `data_origin`, plus unsigned 32-bit IPv4 bounds
(`ip_start_int`, `ip_end_int`) and `/16` bucket bounds (`start_bucket_16`,
`end_bucket_16`).

### `curated.geo_ranges`

`transform/models/geo_ranges.sql` builds `<prefix>_<env>_curated.geo_ranges`
(Iceberg Parquet/ZSTD partitioned by `range_kind` in `{'city', 'asn'}` and
clustered via `ORDER BY range_kind, ip_bucket_16, ip_start_int` for row-group
pruning) preferring the latest complete `(ingest_date, refresh_run_id)` snapshot
inside the trailing 35-day `ingest_date` window and falling back to the latest
complete snapshot overall (unless `INGEST_DATE` is explicitly pinned) so a
stalled weekly refresh never replaces `geo_ranges` with an empty table.
`make geo-enrichment` validates all invariants on a staging Iceberg build and
verifies both `city` and `asn` partitions are non-empty before atomic Glue
promotion, tracking `sec_lake:previous_location` on the promoted table metadata
so the immediately prior snapshot stays intact for concurrent cycle queries and
only the superseded two-generation-old prefix is deleted. Daily scheduled dbt
orchestration (`sec-<env>-daily-dbt` running at 05:00 UTC via `sec-<env>-dbt`
workgroup, mirrored by `orchestration/airflow/dags/daily_dbt.py`) rebuilds
`dim_principal`, `geo_ranges`, and the enrichment views, recording completion in
`ops.run_log` (`job = 'daily_dbt'`). Each CIDR block is replicated across every `/16` bucket
(`ip_bucket_16` from `start_bucket_16` through `end_bucket_16`) it spans so rule
queries can perform `/16` equality-pruned range joins:

| Column | Type | Notes |
| --- | --- | --- |
| `range_kind` | `string` | Partition key: `city` or `asn`. |
| `ip_bucket_16` | `int` | First-two-octet `/16` bucket index (`0..65535`). |
| `ip_start_int` | `bigint` | Inclusive IPv4 start address as 32-bit unsigned integer. |
| `ip_end_int` | `bigint` | Inclusive IPv4 end address as 32-bit unsigned integer. |
| `network` | `string` | Canonical IPv4 CIDR string. |
| `geo_country` | `string` | ISO country code (`city` rows; fallback registered/represented country). |
| `geo_city` | `string` | English city name (`city` rows). |
| `geo_lat` | `double` | Approximate latitude (`city` rows). |
| `geo_lon` | `double` | Approximate longitude (`city` rows). |
| `asn` | `bigint` | Autonomous System Number (`asn` rows). |
| `asn_org` | `string` | Autonomous System organization name (`asn` rows). |
| `geo_version` | `string` | Composite MaxMind release version (`city=<ver>;asn=<ver>`). |
| `_source_ingest_date` | `string` | Source `ingest_date` partition. |
| `_run_id` | `string` | Build run identifier. |
| `_built_at` | `timestamp` | UTC build timestamp (`timestamp(6)`). |

`transform/tests/assert_geo_ranges_invariants.sql` verifies valid integer bounds,
`/16` bucket range (`0..65535`), non-empty `geo_version`, and zero overlapping
ranges within any `(range_kind, ip_bucket_16)`.

### `curated.v_authentication` and `curated.v_api_activity`

Athena views over live `<prefix>_<env>_staged.authentication` and
`<prefix>_<env>_staged.api_activity` left-joined separately to `city` and `asn`
partitions of `curated.geo_ranges` on `ip_bucket_16` equality and
`ip_int BETWEEN ip_start_int AND ip_end_int`. Because these are SQL views over
live `staged.*` tables, every newly arrived IPv4 event is enriched in the cycle
it appears without rebuilding `geo_ranges`. Per decision D6, IPv6, null, or
non-IP `src_ip` values are skipped cleanly with null `geo_country`, `geo_city`,
`geo_lat`, `geo_lon`, `asn`, `asn_org`, and `geo_version`.

## Synthetic login generator (`security-replay` only, #28)

`tools/synthetic_logins/` generates CloudTrail v1.09 `ConsoleLogin` objects
(`eventSource = signin.amazonaws.com`, `eventName = ConsoleLogin`, account
`<synthetic-account>`, disjoint RFC 5737 / RFC 3849 documentation IPs, covering both
`IAMUser` and `AssumedRole` identities plus `HIDDEN_DUE_TO_SECURITY_REASONS`)
for impossible-travel and brute-force burst scenarios from `docs/plan.md` 7.4
and 8.2. Optional `SEED_GEO=1` seeds non-overlapping RFC 5737 geography (`New York`
`198.51.100.0/24`, `Toronto` `203.0.113.0/24`, midpoint `Ithaca`
`192.0.2.128/25`, `Newark` `192.0.2.0/25`) into `sec-replay-raw-*` (`geoip/*`)
so impossible-travel firing (`>= 500 km`, `> 900 km/h`), speed-limit quietness
(`>= 500 km`, `<= 900 km/h` over 60 min), and midpoint retraction (`< 500 km`)
work deterministically in `security-replay` (restorable to any archived live
GeoLite2 snapshot—even on the same date—via `make geo-enrichment ENV=security-replay INGEST_DATE=YYYY-MM-DD REFRESH_RUN_ID=<run-id>`).
Uploads write `synthetic-<scenario>-<run_id>.json.gz` (or `.stage{1,2}.json.gz`
for numbered stages) under `CloudTrail/us-east-1/` strictly to `security-replay`,
never `security-live`, require both `BASE_TIME` and `RUN_ID` for numbered stages
(`STAGE=1|2`), namespace seeded GeoIP `refresh_run_id` values as
`synthgeo-<sha256[:24]>` with `seed.`-prefixed objects (isolated by
`data_origin` in `geo_ranges`), support
explicit `--ip-slot 0..19` disjoint IP-pool allocation across concurrent runs
(plus config- and timestamp-bound deterministic `eventID`s), and normalise
cleanly into `landing.authentication` -> `staged.authentication` with zero
rejects (carrying `data_origin = "capture"` from the shared replay normaliser
configuration, while seeded GeoIP rows carry `data_origin = "synthetic"`).

## Daily dbt Job Audit Semantics (`ops.run_log`, `job = 'daily_dbt'`, #32)

The Step Functions state machine (`sec-<env>-daily-dbt`) and local/Airflow runner
write one row per execution to `ops.run_log` with `job = 'daily_dbt'` and
`step = 'daily_dbt'`:

- `rows_in`: always `0` (dbt reads curated inputs across multiple tables/views).
- `rows_out`: total row count across promoted curated dimension tables
  (`dim_principal` + `geo_ranges`) and daily observation tables
  (`obs_principal_operation_daily` + `obs_key_location_daily`).
- `bytes_scanned`: sum of `adapter_response.data_scanned_in_bytes` across dbt nodes.
- `status` / `error`: `'succeeded'` with `NULL` error on success, or `'failed'` with a
  sanitized error class name when `BuildDimensions`, `BuildEnrichmentViews`, or
  `BuildObservations` fails.

## Daily observation tables, touched-day rebuild, and baseline gating (#33)

Daily dbt step `BuildObservations` (`transform/handler.py`, mirrored by `build_observations`
in `orchestration/airflow/dags/daily_dbt.py`) maintains two incremental Iceberg v2
Parquet/ZSTD tables in `<prefix>_<env>_curated`, partitioned by `obs_date` (`DATE`) and
updated via whole-partition replacement (`pre_hook` `DELETE FROM {{ this }}` scoped to
touched dates or bounded `start`/`end`, followed by `incremental_strategy='append'`) so
stale rows removed by a GeoLite refresh or re-normalisation never double-count:

### `curated.obs_principal_operation_daily`

Built from `staged.api_activity` (excluding null/empty `event_time`, `account_id`,
`principal_key`, `event_source`, `event_name`). Unique key:
`(obs_date, account_id, principal_key, event_source, event_name)`.

| Column | Type | Notes |
| --- | --- | --- |
| `obs_date` | `date` | UTC calendar date of `event_time` (partition key). |
| `account_id` | `string` | 12-digit AWS account ID. |
| `principal_key` | `string` | Stable identity key matching normaliser convention. |
| `event_source` | `string` | AWS service source (e.g., `sts.amazonaws.com`). |
| `event_name` | `string` | CloudTrail API operation name. |
| `event_count` | `bigint` | Total matching calls on `obs_date` (`>= 1`). |
| `success_count` | `bigint` | Calls where `error_code IS NULL` (`0..event_count`). |
| `first_event_time` | `timestamp` | Minimum `event_time` (`timestamp(6)`) on `obs_date`. |
| `last_event_time` | `timestamp` | Maximum `event_time` (`timestamp(6)`) on `obs_date`. |
| `max_staged_at` | `timestamp` | Maximum `_staged_at` (`timestamp(6)`) among contributing rows. |
| `_run_id` | `string` | dbt invocation ID. |
| `_built_at` | `timestamp` | UTC build timestamp (`timestamp(6)`). |
| `_source_start_date` | `date` | Earliest `obs_date` included in this build. |
| `_source_end_date` | `date` | Latest `obs_date` included in this build. |

### `curated.obs_key_location_daily`

Built from `curated.v_api_activity` (enforcing `geo_ranges -> v_api_activity -> obs_key_location_daily`
and reusing `/16` bucket range joins + D6 IPv6 skip). Excludes null/empty `event_time`,
`account_id`, and `access_key_id`, and emits independent `country` and `asn` rows so both
dimensions are tracked independently with non-null keys. Unique key:
`(obs_date, account_id, access_key_id, location_kind, location_value)`.

| Column | Type | Notes |
| --- | --- | --- |
| `obs_date` | `date` | UTC calendar date of `event_time` (partition key). |
| `account_id` | `string` | 12-digit AWS account ID. |
| `access_key_id` | `string` | IAM access key identifier. |
| `location_kind` | `string` | `country` or `asn`. |
| `location_value` | `string` | ISO country code (`country`) or stringified ASN (`asn`). |
| `event_count` | `bigint` | Total enriched calls matching this grain on `obs_date` (`>= 1`). |
| `first_event_time` | `timestamp` | Minimum `event_time` (`timestamp(6)`) on `obs_date`. |
| `last_event_time` | `timestamp` | Maximum `event_time` (`timestamp(6)`) on `obs_date`. |
| `max_staged_at` | `timestamp` | Maximum `_staged_at` (`timestamp(6)`) among contributing rows. |
| `geo_version` | `string` | Non-empty GeoLite2 release version (`MAX(geo_version)`). |
| `_run_id` | `string` | dbt invocation ID. |
| `_built_at` | `timestamp` | UTC build timestamp (`timestamp(6)`). |
| `_source_start_date` | `date` | Earliest `obs_date` included in this build. |
| `_source_end_date` | `date` | Latest `obs_date` included in this build. |

### Touched-day rebuild & DynamoDB baseline markers (`STATE/STATE`)

- On a normal daily run (no explicit `start`/`end` vars), `transform/handler.py` reads
  `STATE/STATE.merged_through` (freezing `obs_staged_cutoff`) and `obs_staged_through`.
- When both `obs_*` tables already exist in Glue and `obs_staged_through` is set, it queries
  distinct `CAST(event_time AS DATE)` values from `staged.api_activity` with `_staged_at` in
  `[obs_staged_through, merged_through]` and passes them as `obs_touched_dates` (an empty list
  triggers a `1 = 0` no-op merge while still executing dbt tests).
- On initial build (missing table or missing `obs_staged_through`), or when the prior run left
  `obs_build_status` as `'building'` or `'failed'`, dbt performs an idempotent full rebuild
  (`DELETE FROM {{ this }}` via `delete_obs_partitions` followed by full-history append up to
  `obs_staged_cutoff`) so no duplicate rows can ever accumulate and any deleted backfill range
  is repaired before the gate reopens.
- Only after both models **and** all dbt tests succeed (and only on normal un-bounded runs
  when `merged_through` is present), `obs_built_through` advances forward-only to
  `min(run_date - 1 day, merged_through.date() - 1 day)` and `obs_staged_through` advances
  forward-only to `merged_through`. Before running `dbt build` (including bounded backfills),
  `obs_build_status` is set to `'building'`; failures leave it `'failed'` (closing the gate
  even if `obs_built_through` was previously fresh). Bounded backfills restore any prior
  non-ready status (`'building'` or `'failed'`) on success and never reopen a closed gate;
  only a passing unbounded run sets `obs_build_status` back to `'ready'`.
- `sec-<env>-daily-dbt` holds least-privilege `dynamodb:GetItem` (`StateMarkerRead`) and
  attribute-scoped `dynamodb:UpdateItem` (`StateMarkerWrite`) limited strictly to
  `LeadingKeys == ["STATE"]` and attributes `PK`, `SK`, `obs_built_through`,
  `obs_staged_through`, and `obs_build_status` (`ReturnValues == "NONE"`). `sec-<env>-detect`
  holds read-only Glue/S3 access to `obs_principal_operation_daily` and
  `obs_key_location_daily`.
- `pipeline/detect.py:baseline_ready()` fails closed on missing or malformed `obs_built_through`
  or when `obs_build_status` is not `'ready'` (or absent), and skips `requires_baseline: true`
  rules with a `baseline_gated` ops SNS notification when `obs_built_through < slot_date - 1 day`.

## Owner-scoped Iceberg maintenance

The [maintenance table lists](../pipeline/maintain.py) keep Athena `OPTIMIZE`
and `VACUUM` with the job that maintains each table. The hourly
`cycle_maintain` step covers staged `api_activity`, `authentication`,
`detection_finding`, curated `detections` and `alerts`, and ops `run_log`.
Daily `dbt_maintain` covers `dim_principal`, `geo_ranges`,
`obs_principal_operation_daily` and `obs_key_location_daily`.
A time budget can defer work to a later run. Inspect `step`, `started_at`,
`status` and `duration_ms` in `run_log` for the audit trail.

## Sandbox normal activity

The [sandbox Lambda](../ingestion/sandbox_activity/handler.py) makes routine
read-only API calls every 15 minutes by default. The organization trail
delivers them as ordinary live `api_activity` rows. Readiness checks for
recent activity from the sandbox execution role.

## Operational CLIs

| Make target | Inputs and output |
| --- | --- |
| `readiness` | With `ENV=security-live`, checks rule execution, observations, daily dbt, schedules, sandbox events, alarms and DLQ. Save JSON with `OUT` for the measurement start. |
| `evaluate-live` | Supply `ENV` and `START` or `READINESS_FILE`, optionally `END`. Reports latency samples, alerts, baseline confidence and costs. `MARKDOWN=1` selects readable output. |
| `grafana-config` | Reads Terraform outputs for `ENV` and writes reader settings to the ignored Grafana `.env`. Override the profile with `PROFILE` and path with `OUT`. |
