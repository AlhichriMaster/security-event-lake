# Detection rules

One rule is two files:

- `rules/<id>.yaml`: metadata, validated in CI against [`rule.schema.json`](rule.schema.json).
  Quote ambiguous scalars (`"y"`, `"1e3"`, `"1_000"`, dates): Terraform and
  PyYAML read them differently, and CI fails when they disagree.
  The `id` must equal the file stem and be unique.
- `sql/<id>.sql`: one Athena query returning one row per occurrence, with the
  columns of the [result contract](../docs/data-dictionary.md#detection-occurrences-18).

```yaml
# Example rule layout (hypothetical):
id: example_rule
version: 1                  # bump when the logic changes
severity: high              # low | medium | high | critical; SQL may raise per row
attack: [T1078.004]
sql: sql/example_rule.sql
lookback: 5m                # context before the earliest anchor (s, m, h or d)
lookahead: 0m               # context after the latest anchor
suppression: 1h             # alert grouping window (#19)
dedup_fields: [account_id, principal_key]   # must include account_id
requires_baseline: false
params: {min_calls: 1}      # optional
allow_list: {event_name: [GetCallerIdentity]}  # optional
```

## SQL placeholders

Rules are rendered with Python `string.Template`; an unknown placeholder fails
CI. Write `$$` for a literal `$` (for example `"$$path"`).

| Placeholder | Rendered as |
| --- | --- |
| `$anchor_start`, `$anchor_end` | Horizon bounds, `CAST(TIMESTAMP '…' AS timestamp(6))` |
| `$context_start`, `$context_end` | Horizon widened by `lookback` / `lookahead` |
| `$day_start`, `$day_end` | Midnight bounds for partition pruning (`>= $day_start AND < $day_end`) |
| `$api_activity`, `$authentication`, `$detection_finding` | Quoted staged table names |
| `$v_authentication`, `$v_api_activity` | Quoted curated geo-enriched views |
| `$obs_principal_operation_daily`, `$obs_key_location_daily` | Quoted curated daily observation tables |
| `$rule_id`, `$rule_version` | String literals |
| `$param_<name>` | Typed literal: number, `'string'`, `TRUE`/`FALSE` or `ARRAY[...]` |
| `$allow_<field>` | `ARRAY['…']` of strings, or an empty `array(varchar)` |

Filter anchors to `BETWEEN $anchor_start AND $anchor_end`; a row outside the
horizon fails the cycle. A row's `anchor_time` must be determined by its
`occurrence_key`: a stored occurrence whose anchor changes fails the cycle too. Test-only rules live under `tests/fixtures/detections/`.

## Rules

| Rule | Severity | Fires on |
| --- | --- | --- |
| [`brute_force_burst`](rules/brute_force_burst.yaml) | `medium`; escalates to `critical` if a follow-up `Success` occurs within 30 minutes | One occurrence per threshold crossing (`min_failures = 10` in 5 minutes) grouped independently by `ip` (including hidden users) and by known `user` (`user_known = true`), with `occurrence_key = <group_type>:<crossing_event_uid>`; alerts group by account, `group_type`, and `group_value` for 1 hour |
| [`discovery_burst`](rules/discovery_burst.yaml) | `medium` | One occurrence per threshold crossing within a 10-minute preceding range window per `(account_id, principal_key)`: `distinct_ops` (`>= 30` distinct `List*`/`Describe*`/`Get*` `event_source:event_name` pairs) or `denied` (`>= 20` `AccessDenied`-family errors), with `occurrence_key = <burst_type>:<crossing_event_uid>`; alerts group by account, principal, and `burst_type` for 1 hour |
| [`guardduty_correlation`](rules/guardduty_correlation.yaml) | `critical` (`severity >= 7.0`); `high` otherwise | Selects only the latest `updated_at` row per `finding_id` before filtering, then correlates `AccessKey` findings with same-account, same-access-key sensitive `api_activity` calls (including denied attempts) within `[activity_first_seen - 1h, activity_last_seen + 1h]`; `occurrence_key = <finding_id>:<event_uid>`; alerts group by account, access key, and `finding_id` for 1 hour |
| [`impossible_travel`](rules/impossible_travel.yaml) | `high` | Consecutive successful logins per `(account_id, principal_key)` within `24h` where geo coordinates are present, both logins do not share an allow-listed ASN, Haversine distance `>= 500 km`, and speed `> 900 km/h` (or zero-second gap -> infinite speed), with `occurrence_key = <prev_event_uid>:<event_uid>`; retracts when a late intermediate login splits the pair; alerts group by account and principal for 1 hour |
| [`key_used_from_new_place`](rules/key_used_from_new_place.yaml) | `medium` (mature baseline) or `low` (`< 30d` key history) | First call for long-term IAM access keys (`AKIA*`, excluding short-lived `ASIA*` STS session credentials) per `(account_id, access_key_id, location_kind, location_value)` inside `[anchor_start, anchor_end]` with country and ASN checked independently over exact `[event_time - 30d, event_time)` using `obs_key_location_daily` for matching-`geo_version` interior full days and `v_api_activity` for boundary days or mismatched/missing interior days (scoped to `candidate_keys`; novel combinations of known country and known ASN stay quiet); gated on `requires_baseline: true`; emits optional `baseline_confidence` (`high`/`low`) and `geo_version`; `occurrence_key = <new_country|new_asn>:<event_uid>`; alerts group by account, access key, and dimension for 1 hour |
| [`logging_tampering`](rules/logging_tampering.yaml) | `critical` for a successful `StopLogging`, `DeleteTrail` or GuardDuty `DeleteDetector`; `high` for a successful `UpdateTrail` or `PutEventSelectors` and for any denied or failed attempt | One occurrence per matching CloudTrail event (`occurrence_key` = `event_uid`); alerts group by account and principal for 1 hour |
| [`root_account_use`](rules/root_account_use.yaml) | `high` | One occurrence per CloudTrail event in `api_activity` or `authentication` (including successful and failed `ConsoleLogin`) whose `principal_key` starts with `root:`, excluding allow-listed `allow_list.operations` (`sts.amazonaws.com:GetCallerIdentity`); alerts group by account and principal for 1 hour |
| [`unusual_api_call`](rules/unusual_api_call.yaml) | `high` (sensitive op), `medium` (mature baseline), or `low` (`< 30d` principal history) | First novel `(account_id, principal_key, event_source, event_name)` inside `[anchor_start, anchor_end]` absent from exact `[event_time - 30d, event_time)` using `obs_principal_operation_daily` for interior full days and staged `api_activity` for boundary days; gated on `requires_baseline: true`; emits optional `baseline_confidence` (`high`/`low`); alerts group by account, principal, service, and operation for 1 hour |

`logging_tampering` matches `event_source:event_name` pairs from `params.events`,
so a `StopLogging` under another service does not match. Left out for now:
`PutInsightSelectors` (Insights, not logging), CloudTrail Lake event data stores
(not used here) and GuardDuty `UpdateDetector` disabling or member
disassociation (needs request-parameter parsing).

## Fixtures

Every rule has the eight cases of the [fixture inventory](../docs/fixture-inventory.md)
under `fixtures/<rule_id>/<case>.json`:

```json
{
  "description": "what the case shows and where its records come from",
  "cycles": [
    {
      "slot": "2026-12-11T00:00:00Z",
      "staged_at": "2026-12-10T23:59:30Z",
      "records": ["raw CloudTrail records"],
      "records_from": "or a repo path to a JSON array of records",
      "findings": ["optional raw GuardDuty finding objects"],
      "event_names": ["optional filter for records_from"],
      "obs_built_through": "optional YYYY-MM-DD override for baseline fixtures"
    }
  ],
  "expect": [
    [{"occurrence_key": "…", "anchor_time": "…", "severity": "high",
      "event_count": 1, "dedup": {"account_id": "…", "principal_key": "…"},
      "baseline_confidence": "optional high|low for requires_baseline rules"}]
  ]
}
```

Each cycle gives exactly one of `records` and `records_from`, and `expect` has one
list per cycle: the complete set the rule must produce at that slot, with
`dedup` mapping each of the rule's `dedup_fields`, in order, to its value. A
fixture may also include an optional `"geo"` list of CIDR geo/ASN entries to seed
`geo_ranges` for rules querying `$v_authentication` or `$v_api_activity`. Records are
mapped by the real normaliser (`cloudtrail_row`) and staged as the merge stages
them (the first delivery of an event wins). Result rows are read by
`detect.occurrence()`, as Reconcile reads them, so the result contract is
checked too. Unknown keys fail. A case that cannot apply is
`{"description": "why", "not_applicable": true}`; `logging_tampering/retraction`
is one, because later events never change whether a tampering call happened.
Synthetic records use account `111111111111`, documentation IPs (`192.0.2.x`)
and no real names.

## Harnesses

Both run the same cases through [`tools/rule_fixtures.py`](../tools/rule_fixtures.py):

- **Fast:** `make check` runs [`tests/test_rules.py`](../tests/test_rules.py) on
  DuckDB, with the Athena SQL transpiled by pinned `sqlglot`.
- **Truth:** `make rules-athena` (and the `rules-athena` workflow on pull requests,
  nightly and on demand) runs the untranslated SQL on Athena in the `sec-live-ci`
  workgroup. It creates a throwaway Glue database `ci_<time>_<random>` with Iceberg
  staged tables, inserts each cycle's new rows, runs the rule, and always drops
  the tables, the database and their files. It prints only case names and counts.
  If a query cannot be confirmed finished, nothing is removed (it could race a
  writer) and the run prints the database name; once Athena shows the query
  done, `RULES_ATHENA_CLEANUP=<database> make rules-athena` removes it.
  It needs security-account credentials: the `sec-ci-rules-security` role in CI.
