# Athena MERGE and RANGE spike

This is a reproducible, host-run experiment for issue #12. Building and testing it
requires no AWS access. The host must ask the user before running either AWS
command below. The harness does not prompt interactively. This round does not
produce `docs/spikes.md`; keep the results JSON for the later write-up.

Use the security-account profile, AWS CLI v2, and the checkout's Python environment
with pyarrow 24.x. The runner uses only the standard library and invokes the
fixture generator in a separate process using the same Python interpreter. It
inherits `AWS_PROFILE` and credentials without reading or recording them.

From this checkout, after host approval:

```sh
export AWS_PROFILE='<security-account-profile>'
uv run --no-sync python tools/spikes/athena_merge/run.py run \
  --bucket '<platform-bucket>' --out /tmp/athena-merge-results.json
```

The region is fixed to `us-east-1`; the default workgroup is `sec-live-writer`.
`--workgroup` can override it, but the host must supply an engine-v3 workgroup
with enforced output configuration and the agreed 5 GiB scan cap. The runner
never changes infrastructure or overrides the result location. Result reuse is
explicitly disabled so the scan comparison measures fresh queries.

The database and S3 prefix are reserved for this experiment. Do not run concurrent
instances. Before any DDL or upload, a read-only preflight checks the spike
prefix with `s3api list-objects-v2 --max-items 1` and checks for `sec_live_spike`
with `athena list-databases` (CLI pagination enabled). Either existing objects
or an existing database aborts with `prefix not empty; run cleanup`; lookup
errors also abort. Clean up a previous run before starting again. This is not
a concurrency lock; the harness does not adopt existing tables or recover in place.

## Resources and execution

Athena DDL creates `sec_live_spike`, external table `landing`, and Iceberg table
`target`. All fixture and Iceberg objects live under these paths:

```text
s3://<platform-bucket>/spike/athena-merge/landing/activity/
  arrival_date=YYYY-MM-DD/arrival_hour=HH/<sha256>.parquet
s3://<platform-bucket>/spike/athena-merge/warehouse/activity/
```

Uploads rely on the bucket's default SSE-KMS configuration; there are no SSE CLI
flags. Permissions must cover the preflight catalog listing and S3 ListBucket,
Athena queries/results, Glue DDL, this S3 prefix, the enforced query-result
location, and the lake KMS key. No policies are changed.

1. Generate deterministic Parquet plus `expected.json` in a temporary directory.
   Upload seven initial files spanning `2026-01-01/22–23` and
   `2026-01-02/00–01`, plus excluded hours `2026-01-01/00` and `2026-01-02/23`.
   These contain duplicates within a file, across files in one hour, and across
   midnight. Each excluded hour contains 512 extra keys to make the scan difference
   measurable and test date/hour correlation. Temporary files are removed on
   exit; the report retains the full expectations.
2. Merge the half-open arrival window `[2026-01-01 22, 2026-01-02 02)`. The inner
   `row_number()` chooses the lexically first `_source_file` per `event_uid`;
   duplicate payloads within each file are identical. Check all columns and the
   count of 10 target rows, then replay byte-identical MERGE SQL and repeat both
   checks. The initial `_staged_at` is fixed at `2026-01-02 02:00:00`.
3. Scan `sum(length(event_uid))` over that window and over all initial hours.
   Reading a data column avoids a metadata-only count. Both scalar results are
   checked independently. Record both byte counts and the window's
   `EXPLAIN (TYPE IO, FORMAT JSON)`. Pruning passes only if the window scans fewer
   bytes **and** the landing table's structured column domains allow the two
   fixture dates and exactly hours `00,01,22,23`. EXPLAIN IO describes separate
   column domains, so it cannot prove their correlation. The independent scan
   sum and MERGE snapshot checks additionally test exclusion of the incorrect
   date/hour pairings. Unknown EXPLAIN formats fail the check and
   retain the raw rows for review; text merely mentioning a predicate is not proof.
4. Upload the withheld eighth file into new arrival hour `2026-01-02/02`, containing
   repeated old keys and duplicate copies of new key `k`. Merge `[02,03)` and
   compare the full 11-row snapshot: all previous values stay unchanged and only
   `k` receives the late `_staged_at` of `2026-01-02 03:00:00`.
5. On the final target, compare every five-minute count grouped by `src_ip` with
   explicit inclusive Python timestamp arithmetic. All fixture outcomes are
   failures. Ties share the same RANGE count; events exactly five minutes apart
   are included, and gaps longer than five minutes reset the frame. Threshold 3
   crossings order previous rows by `(event_time ASC, event_uid ASC)` within each
   IP, with a default previous count of zero. Expected crossings are `c` and `f`.
6. Try native `count(DISTINCT operation)` over a ten-minute RANGE grouped by
   `principal_key`. A successful query must match every Python distinct count.
   Only an explicit unsupported-DISTINCT-window error is an expected failure;
   permissions, timeouts, resource limits, and other errors fail the run. Always
   run the `cardinality(array_distinct(array_agg(...)))` workaround afterwards and
   compare every count, including a ten-minute boundary and repeated operations.

The initial merge, replay, window scan and EXPLAIN all use the same cross-date
predicate, recorded verbatim in the results under `window_predicates.initial`:

```sql
(arrival_date = '2026-01-01' AND arrival_hour >= '22') OR
(arrival_date = '2026-01-02' AND arrival_hour < '02')
```

Python selects expected source rows using explicit half-open datetime bounds.
The late merge retains a single-date `arrival_hour >= '02' AND arrival_hour < '03'`
case to test new inserts and preservation of existing rows. The predicate renderer
supports these fixed same-date or adjacent-date windows, not a general scheduler.
The report also records the EXPLAIN evidence limit in `partition_constraint_scope`.

## Type mapping and projection

Parquet `event_time` is `timestamp[us]` without a timezone, representing UTC.
Landing DDL uses Hive `timestamp`. Iceberg CREATE TABLE also uses the Hive DDL
spelling `timestamp` (Iceberg's microsecond timestamp representation), while the
MERGE explicitly casts `event_time` and `_staged_at` to DML `timestamp(6)`.
Snapshots format both timestamps with six fractional digits for exact comparison.
The fixture timestamps are whole seconds: these results will **not** establish
preservation of submillisecond precision. The host's execution validates the
chosen mapping; a type error is an unexpected failure, with no automatic SQL
fallback or alternative schema.

Partition columns are strings, projected as date `yyyy-MM-dd` over
`2026-01-01,2026-01-02` and integer hour `0,23` with `digits=2`. Predicates compare
zero-padded hours without casts. There is no partition registration or repair.

Two necessary exceptions to literal work-order wording are explicit:

- “No `${` left after substitution” cannot apply to Athena's own projection
  variables. SQL templates escape those as `$${arrival_date}` and
  `$${arrival_hour}`. Rendering resolves every harness placeholder and preserves
  exactly those two literal Athena variables in the landing DDL. Tests enforce
  that exception; other unresolved variables fail.
- “All data under the spike prefix” cannot include query-result objects with
  the already-enforced workgroup location. Fixtures and Iceberg data are scoped
  to the spike prefix; Athena writes its own query results to that enforced
  location. Cleanup never deletes `athena-results/` or the top-level `warehouse/`.

## Results and failure handling

`--out` contains per-step names, SQL filenames, query IDs, terminal or last-known
states, errors, scanned bytes, engine and total execution times in milliseconds,
small result rows, expected values, and pass/fail. It also records whether native
DISTINCT was accepted, tie ordering, projection choices, type mapping, and all
fixture expectations. Nonquery steps have null query metrics. The pruning check
combines the preceding scan and EXPLAIN steps.

Reports are atomically checkpointed after query submission, polling, and each
step, and redact S3 URIs, the supplied bucket name, ARN account components,
and explicit account fields. Numeric runs in query UUIDs and source hashes are
preserved, including when they contain twelve consecutive digits. Raw AWS
configuration, profile, SQL text with resolved locations, and credentials are not stored. Query costs use
$5 per decimal TB, round scans up to MB, and apply the 10 MB minimum per submitted
query. This intentionally conservative estimate also applies the minimum to DDL
and failed statements; it is not an invoice and excludes S3, Glue, and KMS costs.

Exit zero means every required check passed (including any narrowly recognized
expected DISTINCT failure). Unexpected query or comparison failures yield nonzero.
Setup, upload, and MERGE failures stop dependent work; independent comparisons
continue after check failures. `--timeout-seconds` defaults to 600 per query.
A polling timeout or interruption does **not** cancel an Athena query. Its ID is
saved: wait for terminal status before cleanup, otherwise a still-running query
could recreate data while it is being deleted.

## Cleanup, including partial runs

After host approval, use the same bucket/profile/workgroup as the run:

```sh
uv run --no-sync python tools/spikes/athena_merge/run.py cleanup \
  --bucket '<platform-bucket>' --out /tmp/athena-merge-cleanup-results.json
```

`--out` is required for both `run` and `cleanup`; neither command defaults to
writing a report in the checkout. No fixtures or prior report are required.
Cleanup attempts all three `DROP ... IF EXISTS` statements
(target, landing, then database), tolerates a missing database, then recursively
deletes **only** `spike/athena-merge/` including abandoned Iceberg objects.
The trailing slash keeps the deletion scoped to that prefix. It is repeatable
after a partial run or a partially completed cleanup. If any metadata drop fails
unexpectedly, deletion is blocked to preserve Iceberg metadata for a retry; the
report identifies the failure and cleanup exits nonzero. Resolve the reported
cause and repeat cleanup. Query results in the enforced result prefix remain.

## Offline proof

```sh
uv run --no-sync pytest -q tests/test_athena_merge_spike.py
make check
```

Tests compare deterministic Parquet bytes, hand-calculated boundary/tie cases,
SQL rendering, the AWS CLI argument vectors, pagination, redaction, full mocked
run order, expected versus unexpected failures, and cleanup. They never execute
AWS. The full repository proof may require Terraform registry access. These
checks validate the harness; only the later host run establishes Athena behavior.
