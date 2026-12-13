# Detection rules

One rule is two files:

- `rules/<id>.yaml`: metadata, validated in CI against [`rule.schema.json`](rule.schema.json).
  Quote ambiguous scalars (`"y"`, `"1e3"`, `"1_000"`, dates): Terraform and
  PyYAML read them differently, and CI fails when they disagree.
  The `id` must equal the file stem and be unique.
- `sql/<id>.sql`: one Athena query returning one row per occurrence, with the
  columns of the [result contract](../docs/data-dictionary.md#detection-occurrences-18).

```yaml
id: root_account_use
version: 1                  # bump when the logic changes
severity: high              # low | medium | high | critical; SQL may raise per row
attack: [T1078.004]
sql: sql/root_account_use.sql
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
| `$rule_id`, `$rule_version` | String literals |
| `$param_<name>` | Typed literal: number, `'string'`, `TRUE`/`FALSE` or `ARRAY[...]` |
| `$allow_<field>` | `ARRAY['…']` of strings, or an empty `array(varchar)` |

Filter anchors to `BETWEEN $anchor_start AND $anchor_end`; a row outside the
horizon fails the cycle. A row's `anchor_time` must be determined by its
`occurrence_key`: a stored occurrence whose anchor changes fails the cycle too. Test-only rules live under `tests/fixtures/detections/`.
