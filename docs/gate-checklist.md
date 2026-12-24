# Week 5 gate checklist

Assessment on 2026-12-24 against [plan section 12](plan.md#12-gate-checklist).
Seven items have recorded evidence. Two acceptance checks were intentionally skipped.
Repository visibility is owner-reported. CI and AWS results refer to earlier runs.

| # | Gate | Evidence and disposition |
| --- | --- | --- |
| 1 | PUBLIC repository, green CI | Recorded as PUBLIC in the work order. [PR 85](https://github.com/AlhichriMaster/security-event-lake/pull/85) passed [Python and Terraform](https://github.com/AlhichriMaster/security-event-lake/actions/runs/51268951369), [Athena rules](https://github.com/AlhichriMaster/security-event-lake/actions/runs/51268951249) and [dbt build](https://github.com/AlhichriMaster/security-event-lake/actions/runs/51268951286). |
| 2 | Bootstrap and clean-clone `security-replay` rebuild (#45) | **Skipped by owner decision (partial measured data provided)**. [Bootstrap](bootstrap.md) is documented. Existing replay recovery passed, but no clean destroy and re-apply was tested for this gate. |
| 3 | Eight rules on both engines | [DuckDB tests](../tests/test_rules.py) and [Athena harness](../tools/rules_athena.py) use the [same fixtures](../detections/README.md). Operator-recorded Athena fixture runs report eight rules and zero failures. [Live readiness](measurements/week4-live-readiness.json) recorded 8/8 executing. |
| 4 | Properties, crashes and recovery | [Alert properties](../tests/test_alerts.py) and [crash tests](../tests/test_crash_recovery.py) pass in the **1,582-test** local `make check` suite. Operator-recorded [replay recovery](../tools/recovery/) runs passed 4/4 (baseline, abort-detect, abort-project and orphan-fence). |
| 5 | Seven-day live measurement (#43) | **Skipped by owner decision (partial measured data provided)**. [Week 2](measurements/week2-security-live-24h.json) covers 24 h. [Week 4 smoke tests](../README.md#measured-results) cover 29.89 h and 0.72 h post-T0 (one alert). Seven-day percentiles, daily rule rates, false-positive review and full-week cost remain unavailable. |
| 6 | Documentation | [README](../README.md) includes the Amazon Security Lake comparison and seven limits. [Diagram](architecture.svg), [demo](demo.gif), [five ADRs](adr/README.md), [dictionary](data-dictionary.md) and [source terms](data-sources.md) are present. |
| 7 | Reusable platform | [Shared module](../infra/modules/platform/) supplies storage, encryption, workgroups and audit infrastructure to [live](../infra/envs/security-live/main.tf) and [replay](../infra/envs/security-replay/main.tf). |
| 8 | GuardDuty and budget | GuardDuty enabled with [regional export](../infra/modules/sec_lake/guardduty.tf). Management configured the [$20 monthly budget](../infra/envs/management/variables.tf) with [notifications](../infra/envs/management/budget.tf). This is an alert threshold, not a spending cap. |
| 9 | Resume bullet | Based on the [maintenance comparison](measurements/week4-maintenance-before-after.json) and operator-recorded `make evaluate-live` output below. |

## Resume Bullet

Built an eight-rule AWS security event lake with Iceberg and DynamoDB, reduced API activity files from 2,939 to 11 across two snapshots (99.6%), and measured 506.8 seconds from event to SNS acceptance for one discovery alert (n=1 in a 0.72-hour post-readiness smoke test).
