# Fixture inventory

This is the source-to-case inventory required by [plan 8.2](plan.md#82-fixtures),
not a claim that the future detection fixtures are already implemented. The host
ran the offline analyser on the pinned Splunk files and the sanitised Stratus
captures. All observed counts, durations and window facts below come only from
the supplied private `report.json`; Splunk hashes come from its companion
`manifest.sha256`. Neither evidence file is copied into this repository.

```sh
python tools/fixtures/inventory.py \
  --data '<splunk-attack-data-root>' \
  --manifest '<private-evidence-dir>/manifest.sha256' \
  --commit 34687547f01df0c3fe36710f23ee8bda1698acc1 \
  --out '<private-evidence-dir>/report.json'
```

Splunk Attack Data is repository `splunk/attack_data`, Apache-2.0, pinned to
`34687547f01df0c3fe36710f23ee8bda1698acc1` and **referenced, not committed**.
Paths beginning `datasets/` are relative to that repository root. Source IDs
link to the first full source row; repeated source tables retain the same
path, commit and manifest sha256. Stratus paths are relative to this checkout and marked “in repo”.

“Meets threshold” means the report's numeric predicate is satisfied with
[plan 7.4](plan.md#74-rules) / [Spike 1](spikes.md) window semantics:
`RANGE` includes the lower boundary and all peers at the current timestamp.
Principals follow plan 6.2: stable role identity for assumed roles, stable IAM
user identity, and account-scoped root identity; sessions are not separate
principals. Brute force also has its separate IP and known-account/user groupings.
For event predicates, “yes” means matching events exist, subject to the stated
service or allow-list checks. It is not proof that every fixture case is covered.

Facts are per file. Labels are meaningful only within their own file; this
inventory uses counts instead of identifiers and never joins labels across files.
There is no GeoIP evidence. `window_boundary`, `late_arrival` and `retraction`
need controlled event times and staging cycles, so applicable cases are synthetic.
A real threshold window is evidence for that window, not proof that replaying the
whole file is quiet or produces only one occurrence. “Synthetic only” below means
all required cases need synthetic coverage, even when candidate real files exist;
“partly covered” means some cases have real evidence.

Observed numbers come from the report; synthetic times, cardinalities and
scenario totals are authored scenario specifications.

## Summary

| Rule | Real sources that meet threshold | Candidate sources / quiet near misses | Synthetic scenarios | Verdict |
| --- | --- | --- | ---: | --- |
| Impossible travel | None | [S54](#s54), [S57](#s57) | 11 | synthetic only |
| Brute-force burst | [S17](#s17), [S18](#s18), [S55](#s55) | [S15](#s15) | 8 | partly covered |
| Unusual API call | None | [S3](#s3), [S12](#s12), [S13](#s13), [S14](#s14), [S15](#s15), [S19](#s19), [S35](#s35), [S57](#s57) | 8 | synthetic only |
| Logging tampering | [S43](#s43), [S44](#s44), [S46](#s46), [S47](#s47), [S58](#s58), [S59](#s59) | None | 4 | partly covered |
| Root account use | [S1](#s1), [S20](#s20), [S21](#s21), [S38](#s38), [S54](#s54), [S55](#s55), [S56](#s56) (allow-list applies) | None | 6 | partly covered |
| Discovery burst | [S30](#s30), [S36](#s36), [S51](#s51), [S53](#s53) | [S39](#s39), [S50](#s50), [S58](#s58) | 8 | partly covered |
| Key used from new place | None | [S3](#s3), [S53](#s53), [S57](#s57) | 9 | synthetic only |
| GuardDuty correlation | None | [S3](#s3), [S26](#s26), [S47](#s47), [S58](#s58) | 10 | synthetic only |

## Impossible travel

**Sources**

| File | Commit / sha256 | Records | Report facts | Meets threshold |
| --- | --- | ---: | --- | --- |
| <a id="s54"></a>S54: `datasets/attack_techniques/T1586.003/aws_console_login_multiple_ips/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d34e9b8c2623885b2599176297e7983ef474e022fa44808d7bd38f9f3bea631f` | 8 | 6 successful logins for a principal across 2 IPs; different-IP consecutive pair gap 18 seconds; file span 0.028125 days | No: GeoIP unverified |
| <a id="s57"></a>S57: `datasets/suspicious_behaviour/abnormally_high_cloud_instances_launched/cloudtrail_behavioural_detections.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `8b50b35094902fd94bd7c86b6c48d7e226ee5a63a98436b5da8b9ee716f63d43` | 8100 | 62 successful logins for a principal across 3 IPs; file span 43.000674187 days | No: GeoIP unverified |

Both sources are **plausible; verify with GeoIP in week 3**. IP changes do not prove distance, speed or ASN exclusions; all cases therefore use synthetic geography. [Plan 7.4](plan.md#74-rules) requires consecutive logins within 24 hours, distance ≥ 500 km and speed > 900 km/h; the analyser checks the same 24-hour pairing limit but cannot verify distance or speed. Unless stated otherwise, pairs use the same principal, successful logins and non-allow-listed ASNs. At a full-day gap, feasible terrestrial distances cannot exceed the speed cutoff, so the boundary is observable only through the pairs view in the DuckDB layer.

**Week-3 rule contract:** `detections/sql/impossible_travel.sql` exposes the `consecutive_pairs` CTE after applying the 24-hour (`max_gap_hours`) pairing limit and before applying the geo-presence, ASN allow-list, distance, and speed predicates; `test_pairs_include_exact_24h_exclude_24h_plus_1s` in `tests/test_rules.py` queries that CTE against `impossible_travel_window_boundary`, asserting one eligible pair for `user-24h-exact` and none for `user-24h-plus-1s`.

**Cases**

| Case | Coverage and event-time / staging recipe |
| --- | --- |
| `fires` | Synthetic `impossible_travel_fires`: logins at t and t + 30 minutes, 600 km apart, produce one pair. |
| `quiet` | Synthetic `impossible_travel_quiet`: logins at t and t + 1 hour, 600 km apart (600 km/h <= 900), stay quiet; separate 30-minute controls omit geo or log failed `ConsoleLogin` attempts (shared allow-listed ASNs and allow-listed principals are verified in `tests/test_rules.py`). |
| `threshold_minus_1` | Synthetic `impossible_travel_threshold_minus_1`: logins at t and t + 30 minutes, 499 km apart, stay quiet despite sufficient speed. |
| `threshold_exact` | Synthetic `impossible_travel_threshold_exact`: logins at t and t + 30 minutes, 500 km (+ε) apart, produce exactly one occurrence (`>= min_distance_km` exact equality is verified in `tests/test_rules.py`). |
| `threshold_plus_1` | Synthetic `impossible_travel_threshold_plus_1`: logins at t and t + 30 minutes, 501 km apart, produce exactly one occurrence. |
| `speed_threshold_exact` | Synthetic `impossible_travel_speed_threshold_exact`: logins at t and t + 1 hour, 900 km (-ε, ~900 km/h <= 900) apart, produce zero occurrences (`> max_speed_kmh` strict inequality is verified at exact speed equality in `tests/test_rules.py`). |
| `speed_threshold_plus_1` | Synthetic `impossible_travel_speed_threshold_plus_1`: logins at t and t + 1 hour, 901 km apart, produce exactly one occurrence. |
| `window_boundary` | Synthetic `impossible_travel_window_boundary`: independent fixtures place a pair 10000 km apart at t and t + 24 hours, or t and t + 24 hours + 1 second; each produces zero occurrences. The DuckDB pairs-view check `pairs_include_exact_24h_exclude_24h_plus_1s` asserts one eligible pair in the first fixture and none in the second, distinguishing inclusive from exclusive pairing. |
| `late_arrival` | Synthetic `impossible_travel_late_arrival`: stage the t login first and the completing t + 30 minute login, 600 km away, in the next cycle. |
| `retraction` | Synthetic `impossible_travel_retraction`: stage logins at t and t + 30 minutes, 600 km apart; next cycle insert t + 15 minute login halfway between them, retracting the old pair because each new distance is under 500 km. |
| `equal_timestamps` | Synthetic `impossible_travel_equal_timestamps`: distinct login events at t, 500 km apart, give infinite speed and one deterministically ordered pair. |
| `late_intermediate_login` | Synthetic `impossible_travel_retraction`: use the late midpoint login above to replace the consecutive pair. |

## Brute-force burst

**Sources**

| File | Commit / sha256 | Records | Report facts | Meets threshold |
| --- | --- | ---: | --- | --- |
| <a id="s17"></a>S17: `datasets/attack_techniques/T1110.003/aws_mulitple_failed_console_login/aws_cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `2933759d957ae69868dcd693567a3ffe1d335cdf20f06fee5173249d9f171fbd` | 31 | 5-minute maxima: IP 31, known user 1; hidden logins 0, hidden failures 0; success within 30 minutes of crossing: no; IP windows at 9 / 10 / 11 failures: 1 / 1 / 1; crossings: 1; file span 0.000925926 days | Yes: IP only |
| <a id="s18"></a>S18: `datasets/attack_techniques/T1110.003/aws_multiple_login_fail_per_user/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `c0a030b82103f8065913a3dd0285d0534ef421b807e06febbe73537f4f11b2e7` | 28 | 5-minute maxima: IP 27, known user 1; hidden logins 27, hidden failures 27; success within 30 minutes of crossing: no; IP windows at 9 / 10 / 11 failures: 0 / 0 / 1; crossing count 11 (timestamp peers); file span 0.004884259 days | Yes: IP only |
| <a id="s55"></a>S55: `datasets/attack_techniques/T1621/aws_failed_mfa/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `1e3ac75660a40010046fa2bf68865832a35da00869617344a1f0733c03f54408` | 14 | 5-minute maxima: IP 12, known user 0; hidden logins 0, hidden failures 0; success within 30 minutes of crossing: no; IP windows at 9 / 10 / 11 failures: 1 / 1 / 1; crossings: 1; file span 3.104780093 days | Yes: IP only |
| <a id="s15"></a>S15: `datasets/attack_techniques/T1110.001/aws_login_failure/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d9d0ebbaf9a6aebd504b03f665eb1f35dfee4e34c0c6a5cf1c5318b7a12c1e9b` | 7 | 5-minute maxima: IP 4, known user 1; hidden logins 4, hidden failures 4; success within 30 minutes of crossing: no; file span 156.836631944 days | No: quiet near miss |

[Plan 7.1](plan.md#71-rule-file) sets `min_failures: 10`, `window_minutes: 5` and `success_followup_minutes: 30`; the analyser uses the same values with [plan 7.4](plan.md#74-rules) grouping and window semantics. Hidden users count toward IP windows and are excluded from known-user windows. No cited source proves a known-user threshold or a later success. Real threshold windows below prove counts, not an isolated fixture or staging order; future replay must select the relevant prefix and assert occurrence identity.

**Cases**

| Case | Coverage and event-time / staging recipe |
| --- | --- |
| `fires` | Synthetic `brute_force_burst_fires`: modelled on the event shapes of [S17](#s17), [S18](#s18) and [S55](#s55) (since those Splunk captures are uncommitted); exercises IP and known-user crossings plus follow-up success escalation across cycles. |
| `quiet` | Synthetic `brute_force_burst_quiet`: modelled on [S15](#s15) and related near-miss controls (below threshold in both groupings; allow-list filtering is verified in `tests/test_rules.py`). |
| `threshold_minus_1` | Synthetic `brute_force_burst_threshold_minus_1`: independent 9-failure IP (including hidden users) and 9-failure known-user bursts stay quiet. |
| `threshold_exact` | Synthetic `brute_force_burst_threshold_exact`: exactly 10 failures within 5 minutes emit one crossing each for IP and known-user groupings. |
| `threshold_plus_1` | Synthetic `brute_force_burst_threshold_plus_1`: an 11-failure IP and known-user burst produces only one crossing per grouping. |
| `known_user_thresholds` | Covered by `brute_force_burst_threshold_minus_1`, `brute_force_burst_threshold_exact` and `brute_force_burst_threshold_plus_1` (distributed known-user failures across multiple IPs). |
| `window_boundary` | Synthetic `brute_force_burst_window_boundary`: places the earliest failure at `t - 5 minutes` versus `t - 5 minutes - 1 second` and tests the inclusive horizon bounds `[anchor_start, anchor_end]`. |
| `late_arrival` | Synthetic `brute_force_burst_late_arrival`: stage 9 failures at `t..t+8s`, then stage the 10th crossing failure in the next cycle. |
| `retraction` | Synthetic `brute_force_burst_retraction`: stage 10 failures at `t+1s..t+10s`, then insert an earlier failure at `t` in the next cycle to move the crossing to `t+9s` and retract the old anchor. |
| `hidden_users` | Covered by `brute_force_burst_threshold_exact` (hidden users contribute to IP windows only) and `brute_force_burst_quiet`. |
| `shared_ip` | Covered by `brute_force_burst_fires` (10 distinct users failing against `192.0.2.20` cross the IP grouping only). |
| `success_arriving_in_a_later_cycle` | Covered by `brute_force_burst_fires` cycle 2 and `tests/test_rules.py`: a follow-up success elevates `medium` to `critical` with a single escalation notification. |

## Unusual API call

**Sources**

| File | Commit / sha256 | Records | Report facts | Meets threshold |
| --- | --- | ---: | --- | --- |
| <a id="s3"></a>S3: `datasets/attack_techniques/T1078/aws_createaccesskey/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `88c3aadd3cd9afc4db25fecd488b7eced3b1e0160f1f20592c043b327e853a8e` | 75 | file-level has_30_day_baseline=true; per-principal distinct service/operation counts range 1–2; sensitive operations CreateAccessKey: 67; file span 247.800601852 days | No: per-principal novelty unproven |
| <a id="s12"></a>S12: `datasets/attack_techniques/T1098/aws_iam_delete_policy/aws_iam_delete_policy.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `862f9c73569bcdd38006b242bcdcd82b1424cabaaee01c4f931732e5f4c04b33` | 116 | file-level has_30_day_baseline=true; per-principal distinct service/operation counts range 1–1; sensitive operations none; file span 239.897106481 days | No: per-principal novelty unproven |
| <a id="s13"></a>S13: `datasets/attack_techniques/T1098/aws_iam_failure_group_deletion/aws_iam_failure_group_deletion.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `3dae36751402bc19f86cecfac3f622ac41ef6d4c4ede6f334e3b7fbcde35a991` | 50 | file-level has_30_day_baseline=true; per-principal distinct service/operation counts range 1–1; sensitive operations none; file span 41.094178241 days | No: per-principal novelty unproven |
| <a id="s14"></a>S14: `datasets/attack_techniques/T1098/aws_iam_successful_group_deletion/aws_iam_successful_group_deletion.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `6f526a69b82e0d53ef733e79f44e6422bd599af51d2f31896b853ded069c3396` | 93 | file-level has_30_day_baseline=true; per-principal distinct service/operation counts range 1–1; sensitive operations none; file span 244.930694444 days | No: per-principal novelty unproven |
| [S15](#s15): `datasets/attack_techniques/T1110.001/aws_login_failure/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d9d0ebbaf9a6aebd504b03f665eb1f35dfee4e34c0c6a5cf1c5318b7a12c1e9b` | 7 | file-level has_30_day_baseline=true; per-principal distinct service/operation counts range unavailable (no principal groups); sensitive operations none; file span 156.836631944 days | No: per-principal novelty unproven |
| <a id="s19"></a>S19: `datasets/attack_techniques/T1119/aws_exfil_datasync/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `3e61b4eba628eaf58e86401d834e2fa277a01e5fa65e30c34f8c60138332707c` | 5 | file-level has_30_day_baseline=true; per-principal distinct service/operation counts range 2–2; sensitive operations none; file span 41.073391204 days | No: per-principal novelty unproven |
| <a id="s35"></a>S35: `datasets/attack_techniques/T1537/aws_snapshot_exfil/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `ac343623bd299b4cbd29b1d718e91b51f00da71fee4fe3de26dca83205676cca` | 9 | file-level has_30_day_baseline=true; per-principal distinct service/operation counts range 1–2; sensitive operations none; file span 636.064571759 days | No: per-principal novelty unproven |
| [S57](#s57): `datasets/suspicious_behaviour/abnormally_high_cloud_instances_launched/cloudtrail_behavioural_detections.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `8b50b35094902fd94bd7c86b6c48d7e226ee5a63a98436b5da8b9ee716f63d43` | 8100 | file-level has_30_day_baseline=true; per-principal distinct service/operation counts range 1–3; sensitive operations none; file span 43.000674187 days | No: per-principal novelty unproven |

[Plan 7.4](plan.md#74-rules) sets a 30-day prior-use window and a 30-day history requirement for a mature baseline; the analyser uses the same duration for its file-span flag. These are all files whose report spans at least 30 days. They are file-span candidates only; the login-failure source has no principal groups and cannot supply a per-principal API baseline. **No source establishes at least 30 days of history per principal**: `has_30_day_baseline` is a file-span flag, and the report has no per-principal first/last timestamps or prior-use windows. A mature baseline needs that per-principal history; shorter histories still allow low-confidence detections with reduced severity, except for sensitive operations. All cases remain synthetic. Threshold cases vary history age, because this rule has no burst-count cutoff. For these recipes, a candidate call is at t; history uses other operations unless stated otherwise.

**Cases**

| Case | Coverage and event-time / staging recipe |
| --- | --- |
| `fires` | Synthetic `unusual_api_fires`: history starts at t - 31 days and a new service/operation is called at t; one occurrence. |
| `quiet` | Synthetic `unusual_api_quiet`: the same principal/service/operation appears at t - 1 day before the candidate at t; no occurrence. |
| `threshold_minus_1` | Synthetic `unusual_api_threshold_minus_1`: history starts at t - 29 days; the novel call at t fires with low confidence and reduced severity; a sensitive-call variant keeps its severity. |
| `threshold_exact` | Synthetic `unusual_api_threshold_exact`: history starts at t - 30 days; the novel call at t fires with a mature baseline. |
| `threshold_plus_1` | Synthetic `unusual_api_threshold_plus_1`: history starts at t - 31 days; only the novel call at t fires, with no duplicate occurrence. |
| `window_boundary` | Synthetic `unusual_api_window_boundary`: independent variants put prior identical use at t - 30 days and at t - 30 days - 1 second; the candidate at t is quiet only in the first, with full-day and partial-day baseline rows present. |
| `late_arrival` | Synthetic `unusual_api_late_arrival`: stage mature history first, then a novel call with event time t in a later cycle; rebuild touched days and wait for baseline freshness before evaluating. |
| `retraction` | Synthetic `unusual_api_retraction`: after the novel call at t fires, next cycle stage identical prior use at t - 1 day and rebuild its baseline day; retract the t occurrence. |

## Logging tampering

**Sources**

| File | Commit / sha256 | Records | Report facts | Meets threshold |
| --- | --- | ---: | --- | --- |
| <a id="s43"></a>S43: `datasets/attack_techniques/T1562.008/aws_delete_security_services/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `140e44c51c9cdded1641053b4f5f5649860c159e65a79ccd98c68527a60034e3` | 8 | DeleteDetector: success 0, BadRequestException 2; file span 6.086875 days | Yes: matching attempt |
| <a id="s44"></a>S44: `datasets/attack_techniques/T1562.008/delete_cloudwatch_log_group/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `86d38a605edec476f7d8a0a10daa7699e63815862d82000efc80a9b73683b30f` | 4 | DeleteTrail: success 2; StopLogging: success 1; file span 18.480543981 days | Yes: matching attempt |
| <a id="s46"></a>S46: `datasets/attack_techniques/T1562.008/stop_delete_cloudtrail/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d5e6f187918ca7f668249c33e86a2dba91f37777bdb6195600512caa428d012b` | 3 | DeleteTrail: success 2; StopLogging: success 1; file span 12.900717593 days | Yes: matching attempt |
| <a id="s47"></a>S47: `datasets/attack_techniques/T1562.008/update_cloudtrail/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d64b4d7d12e633c94909b81ac22a603311c50923cc77a46c1b76e4e7d0dae19b` | 7 | DeleteTrail: success 1; UpdateTrail: success 1; file span 0.001030093 days | Yes: matching attempt |
| <a id="s58"></a>S58: `tests/fixtures/cloudtrail/stratus/cloudtrail-stop/records.json` | in repo | 66 | DeleteTrail: success 1; StopLogging: success 1; file span 0.000416667 days | Yes: matching attempt |
| <a id="s59"></a>S59: `tests/fixtures/cloudtrail/stratus/org-trail-stop-denied/records.json` | in repo | 3 | StopLogging: success 0, AccessDenied 1; file span 0.000509259 days | Yes: matching attempt |

Match **eventSource + eventName**, retaining `errorCode` for both successful and denied attempts. The report groups tampering by event name; its unusual-API operation lists provide service context, not per-event service/error joins. The Stratus `org-trail-stop-denied` capture is the denied-attempt evidence from [Spike 2](spikes.md#spike-2-stratus-tampering-and-scp-denied-attempts-in-cloudtrail-issue-13); it does not prove an SCP caused the denial. `BadRequestException` attempts also remain visible. [Plan 7.4](plan.md#74-rules) defines an event predicate with no numeric burst threshold; the analyser counts matching operation names, and threshold cases exercise qualifying events and duplicate delivery.

**Cases**

| Case | Coverage and event-time / staging recipe |
| --- | --- |
| `fires` | [S43](#s43), [S44](#s44), [S46](#s46), [S47](#s47), [S58](#s58) and [S59](#s59) supply successful or failed matching attempts. |
| `quiet` | Synthetic `logging_tampering_quiet`: at t emit a non-tampering GetTrailStatus call and, in a separate variant, StopLogging under an unrelated eventSource; neither matches. |
| `threshold_minus_1` | Synthetic `logging_tampering_quiet`: the same t controls contain zero qualifying attempts. |
| `threshold_exact` | [S59](#s59) reports exactly one denied StopLogging attempt: one qualifying occurrence. |
| `threshold_plus_1` | Synthetic `logging_tampering_threshold_plus_1`: deliver a matching StopLogging event at event time t, then redeliver the same event (same eventID) in the next cycle; expect exactly one occurrence across both deliveries. |
| `window_boundary` | Synthetic `logging_tampering_window_boundary`: in separate replay runs place a matching attempt exactly at anchor_start, just before anchor_start and at anchor_end; only anchors inside the inclusive evaluation horizon are emitted. |
| `late_arrival` | Synthetic `logging_tampering_late_arrival`: stage a matching denied attempt with event time t only in the next cycle while t remains inside the horizon. |
| `retraction` | n/a: rule does not retract from later appended events; matching event identity, service, operation and outcome remain unchanged. |

## Root account use

**Sources**

| File | Commit / sha256 | Records | Report facts | Meets threshold |
| --- | --- | ---: | --- | --- |
| <a id="s1"></a>S1: `datasets/attack_techniques/T1078.004/aws_login_sfa/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `395d8a667d12577fe83116c5fd0d850ea1b27dd21b1e303d08529869a5872b9a` | 2 | root events 2: ConsoleLogin 2; file span 0.0 days | Yes: root predicate; allow-list applies |
| <a id="s20"></a>S20: `datasets/attack_techniques/T1185/aws_concurrent_sessions_from_different_ips/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `cf948583b0a978481ca3033c2d095ff4793b16c697a6de100dec18271067fad3` | 2 | root events 2: DescribeEventAggregates 2; file span 2.3148e-05 days | Yes: root predicate; allow-list applies |
| <a id="s21"></a>S21: `datasets/attack_techniques/T1201/aws_password_policy/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `cbd662c0a3a1f45d19c6bcc2d94dfde621111507bec87328aab8e6fdae3e10d6` | 7 | root events 5: DeleteAccountPasswordPolicy 1, GetAccountPasswordPolicy 2, UpdateAccountPasswordPolicy 2; file span 0.05275463 days | Yes: root predicate; allow-list applies |
| <a id="s38"></a>S38: `datasets/attack_techniques/T1556.006/aws_new_mfa_method_registered_for_user/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `3947a363443b869c10b890febe58c27a75bd1208b729a35b02e05eb328d97617` | 2 | root events 2: CreateVirtualMFADevice 2; file span 0.001469907 days | Yes: root predicate; allow-list applies |
| [S54](#s54): `datasets/attack_techniques/T1586.003/aws_console_login_multiple_ips/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d34e9b8c2623885b2599176297e7983ef474e022fa44808d7bd38f9f3bea631f` | 8 | root events 8: ConsoleLogin 8; file span 0.028125 days | Yes: root predicate; allow-list applies |
| [S55](#s55): `datasets/attack_techniques/T1621/aws_failed_mfa/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `1e3ac75660a40010046fa2bf68865832a35da00869617344a1f0733c03f54408` | 14 | root events 14: ConsoleLogin 14; file span 3.104780093 days | Yes: root predicate; allow-list applies |
| <a id="s56"></a>S56: `datasets/attack_techniques/T1621/aws_mfa_disabled/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `e2c27d7f359285c133610b966062534315ca9dddd9aa383172ace47a5da3f34a` | 2 | root events 2: DeactivateMFADevice 1, DeleteVirtualMFADevice 1; file span 1.1574e-05 days | Yes: root predicate; allow-list applies |

Use these real root events, including failed ConsoleLogin attempts. The report proves root identity and event names, but does not evaluate the operation allow-list. `fires` uses a test configuration in which the cited operations are not allow-listed. [Plan 7.4](plan.md#74-rules) defines a root-identity predicate with an operation allow-list, with no numeric burst threshold; the analyser counts root events, while synthetic threshold cases exercise the predicate and duplicate delivery.

**Cases**

| Case | Coverage and event-time / staging recipe |
| --- | --- |
| `fires` | Synthetic `root_account_use_fires`: modelled on the event shapes of S1, S20, S21, S38, S54, and S55 (including failed root `ConsoleLogin`), since those Splunk captures are un-committed. |
| `quiet` | Synthetic `root_account_use_quiet`: at t emit an IAM-user call and a separate allow-listed root call; neither qualifies. |
| `threshold_minus_1` | Synthetic `root_account_use_quiet`: the same t controls contain zero qualifying root events. |
| `threshold_exact` | Synthetic `root_account_use_threshold_exact`: emit one non-allow-listed root API call at t; expect one occurrence. |
| `threshold_plus_1` | Synthetic `root_account_use_threshold_plus_1`: deliver one non-allow-listed root call at event time t, then redeliver that call (same eventID) in the next cycle; expect exactly one occurrence across both deliveries. |
| `window_boundary` | Synthetic `root_account_use_window_boundary`: in separate runs place a non-allow-listed root call at anchor_start, just before anchor_start and at anchor_end; assert inclusive horizon membership. |
| `late_arrival` | Synthetic `root_account_use_late_arrival`: stage a non-allow-listed root event with event time t in the next cycle while t remains inside the horizon. |
| `retraction` | n/a: rule does not retract from later appended events with fixed root identity and a fixed operation allow-list. |

## Discovery burst

**Sources**

| File | Commit / sha256 | Records | Report facts | Meets threshold |
| --- | --- | ---: | --- | --- |
| <a id="s30"></a>S30: `datasets/attack_techniques/T1526/aws_security_scanner/aws_security_scanner.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `4c7ba5d7ac8186f61acf60b6a94e5bc6c3b5a3313bc627a35998110e7103021e` | 1071 | 10-minute per-principal maxima: distinct discovery operations 54, AccessDenied-family events 979; file span 0.001990741 days | Yes |
| <a id="s36"></a>S36: `datasets/attack_techniques/T1552/aws_getpassworddata/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `433d484e50f0e48ca86aea8bd6b38b7bfa971705799bc8be05932638122eac99` | 60 | 10-minute per-principal maxima: distinct discovery operations 1, AccessDenied-family events 60; file span 0.00369213 days | Yes |
| <a id="s51"></a>S51: `datasets/attack_techniques/T1580/aws_iam_accessdenied_discovery_events/aws_iam_accessdenied_discovery_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `4f52389f17745abf5fa1cf30c055d4f9d34022fcfb8e5c2544c70177da228433` | 1150 | 10-minute per-principal maxima: distinct discovery operations 77, AccessDenied-family events 1113; file span 0.08505787 days | Yes |
| <a id="s53"></a>S53: `datasets/attack_techniques/T1580/aws_iam_excessive_list_command_usage/aws_iam_excessive_list_command_usage.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d0e597bf34919e87ff53d757766a71431847d8788ca80ffe78d8ac23bb498f35` | 4196 | 10-minute per-principal maxima: distinct discovery operations 43, AccessDenied-family events 494; file span 7.010416667 days | Yes |
| <a id="s39"></a>S39: `datasets/attack_techniques/T1562.007/aws_create_acl/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d31cf164315d63a20b92558852d11d2b00a43a31cd091b745c16e7f0c1cc306d` | 13274 | 10-minute per-principal maxima: distinct discovery operations 21, AccessDenied-family events 0; file span 0.161087963 days | No: quiet near miss |
| <a id="s50"></a>S50: `datasets/attack_techniques/T1580/aws_bedrock_list_foundation_model_failures/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `9e9d2a8e6eb06cc322f9065556a374ee77fa43b659141de7c2e99473c60b40e3` | 12 | 10-minute per-principal maxima: distinct discovery operations 1, AccessDenied-family events 12; file span 0.000439815 days | No: quiet near miss |
| [S58](#s58): `tests/fixtures/cloudtrail/stratus/cloudtrail-stop/records.json` | in repo | 66 | 10-minute per-principal maxima: distinct discovery operations 20, AccessDenied-family events 0; file span 0.000416667 days | No: quiet near miss |

[Plan 7.4](plan.md#74-rules) sets thresholds of 30 distinct service/operation pairs with List/Describe/Get prefixes, or 20 denied events per principal within 10 minutes; the analyser uses those same thresholds and duration. Maxima for the two branches need not belong to the same principal/window. Denial counting includes AccessDenied, AccessDeniedException, UnauthorizedOperation and Client.UnauthorizedOperation. The report supports the specific real window counts below; synthetic variants isolate both branches and ensure one crossing for threshold_plus_1.

**Cases**

| Case | Coverage and event-time / staging recipe |
| --- | --- |
| `fires` | Synthetic `discovery_burst_fires`: modelled on [S30](#s30), [S36](#s36), [S51](#s51) and [S53](#s53) (uncommitted); exercises 30 distinct discovery operations and 20 denied calls across all four error codes. |
| `quiet` | Synthetic `discovery_burst_quiet`: modelled on [S39](#s39), [S50](#s50) and [S58](#s58) (29 distinct discovery ops, 19 denied calls, and 35 repeated calls to a single op). Real near-miss [S58](#s58) is verified directly in `tests/test_rules.py`. |
| `threshold_minus_1` | Synthetic `discovery_burst_threshold_minus_1`: independent principal streams at t + i seconds contain 29 distinct successful discovery operations or 19 denied non-discovery calls; both quiet. Real denied-window evidence: [S51](#s51) and [S53](#s53) each report a 19-count window for a principal. |
| `threshold_exact` | Synthetic `discovery_burst_threshold_exact`: independent streams at t + i seconds contain 30 distinct successful discovery operations or 20 denied non-discovery calls; one crossing each. Real evidence: [S30](#s30) has one 30-operation window; [S51](#s51) has one 20-denial window for a principal. |
| `threshold_plus_1` | Synthetic `discovery_burst_threshold_plus_1`: independent streams at t + i seconds contain 31 distinct successful discovery operations or 21 denied non-discovery calls; one crossing each. [S30](#s30) reports one 31-operation window and one distinct-operation crossing; no cited source proves a 21-denial window. |
| `window_boundary` | Synthetic `discovery_burst_window_boundary`: in independent fixtures for each branch, put its first qualifying event at t, threshold-minus-two fillers at distinct times t + 1 through t + (threshold - 2) seconds, and only the completing event at t + 10 minutes. Use distinct successful discovery operations for the 30-operation branch and denied non-discovery calls for the 20-denial branch. Expect exactly one occurrence per fixture; moving the first event to t - 1 second produces zero. |
| `late_arrival` | Synthetic `discovery_burst_late_arrival`: for each branch stage threshold-minus-one qualifying events at t + i seconds; stage the completing event at t + 1 minute in the next cycle. |
| `retraction` | Synthetic `discovery_burst_retraction`: for each branch first stage its threshold events at t + 1 through t + threshold seconds; next cycle add a qualifying event at t (a new operation for the distinct branch), shifting the crossing earlier and retracting the old anchor. |

## Key used from new place

**Sources**

| File | Commit / sha256 | Records | Report facts | Meets threshold |
| --- | --- | ---: | --- | --- |
| [S3](#s3): `datasets/attack_techniques/T1078/aws_createaccesskey/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `88c3aadd3cd9afc4db25fecd488b7eced3b1e0160f1f20592c043b327e853a8e` | 75 | non-temporary keys; multi-IP key facts (IP count, span days): (2, 92.046840278); file span 247.800601852 days | No: GeoIP novelty unverified |
| [S53](#s53): `datasets/attack_techniques/T1580/aws_iam_excessive_list_command_usage/aws_iam_excessive_list_command_usage.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d0e597bf34919e87ff53d757766a71431847d8788ca80ffe78d8ac23bb498f35` | 4196 | non-temporary keys; multi-IP key facts (IP count, span days): (2, 7.010416667), (3, 6.95494213); file span 7.010416667 days | No: GeoIP novelty unverified |
| [S57](#s57): `datasets/suspicious_behaviour/abnormally_high_cloud_instances_launched/cloudtrail_behavioural_detections.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `8b50b35094902fd94bd7c86b6c48d7e226ee5a63a98436b5da8b9ee716f63d43` | 8100 | non-temporary keys; multi-IP key facts (IP count, span days): (3, 29.932965853); file span 43.000674187 days | No: GeoIP novelty unverified |

These sources are **plausible; verify with GeoIP in week 3**. IP multiplicity and key-level duration do not prove country or ASN novelty. [Plan 7.4](plan.md#74-rules) compares country and ASN independently over exactly [t - 30 days, t) and marks keys under 30 days old low-confidence; a novel combination of independently known values stays quiet. The analyser reports key duration and IP counts, without evaluating either geographic predicate. Threshold cases vary key-history age. Unless stated otherwise, the key has mature history and the candidate call occurs at t.

**Cases**

| Case | Coverage and event-time / staging recipe |
| --- | --- |
| `fires` | Synthetic `key_new_place_fires`: history at t - 31 days and t - 1 day has the old location; call at t has a new country, with a separate new-ASN-only variant; one occurrence for the changed dimension. |
| `quiet` | Synthetic `key_new_place_quiet`: the key uses the same country and ASN at t - 1 day and t; no occurrence. |
| `threshold_minus_1` | Synthetic `key_new_place_threshold_minus_1`: first key use is t - 29 days, prior use at t - 1 day confirms the old country/ASN, and a call at t changes country only; one low-confidence occurrence. |
| `threshold_exact` | Synthetic `key_new_place_threshold_exact`: first key use is t - 30 days, prior use at t - 1 day confirms the old country/ASN, and a call at t changes country only; one mature-history occurrence. |
| `threshold_plus_1` | Synthetic `key_new_place_threshold_plus_1`: first key use is t - 31 days, prior use at t - 1 day confirms the old country/ASN, and a call at t changes country only; one occurrence, not another for the unchanged ASN. |
| `window_boundary` | Synthetic `key_new_place_window_boundary`: independent country-only and ASN-only variants put prior use at t - 30 days versus t - 30 days - 1 second; the t call is quiet only when the prior value is inside the inclusive lower boundary. |
| `late_arrival` | Synthetic `key_new_place_late_arrival`: stage key history first and the new-country call with event time t next cycle; rebuild touched days and evaluate only when baseline freshness catches up. |
| `retraction` | Synthetic `key_new_place_retraction`: after the new-country call at t fires, stage prior use of that country at t - 1 day in a later cycle; rebuild the baseline and retract the country occurrence. |
| `known_country_known_asn_new_combination` | Synthetic `key_new_place_known_combination`: history at t - 2 days contains country A / ASN X and at t - 1 day country B / ASN Y; country A / ASN Y at t stays quiet. |

## GuardDuty correlation

**Sources**

| File | Commit / sha256 | Records | Report facts | Meets threshold |
| --- | --- | ---: | --- | --- |
| [S3](#s3): `datasets/attack_techniques/T1078/aws_createaccesskey/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `88c3aadd3cd9afc4db25fecd488b7eced3b1e0160f1f20592c043b327e853a8e` | 75 | findings 0; sensitive calls carrying an access key 67; file span 247.800601852 days | No: call-side candidate only |
| <a id="s26"></a>S26: `datasets/attack_techniques/T1485/decommissioned_buckets/cloudtrail.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `ef07feb9a4350482e319a4bda9724fd36c452b0e7a19ef8c8dc7dfbf7e5fc38f` | 8 | findings 0; sensitive calls carrying an access key 2; file span 0.000277778 days | No: call-side candidate only |
| [S47](#s47): `datasets/attack_techniques/T1562.008/update_cloudtrail/aws_cloudtrail_events.json` | `34687547f01df0c3fe36710f23ee8bda1698acc1` / `d64b4d7d12e633c94909b81ac22a603311c50923cc77a46c1b76e4e7d0dae19b` | 7 | findings 0; sensitive calls carrying an access key 1; file span 0.001030093 days | No: call-side candidate only |
| [S58](#s58): `tests/fixtures/cloudtrail/stratus/cloudtrail-stop/records.json` | in repo | 66 | findings 0; sensitive calls carrying an access key 1; file span 0.000416667 days | No: call-side candidate only |

**GuardDuty sample findings (week 3, after D5) plus synthetic**. All analysed sources report zero finding objects; GuardDuty API calls are not findings. The candidate calls cannot establish a correlation. [Plan 7.4](plan.md#74-rules) requires resource_type AccessKey, exact account/key matches and a call within [activity_first_seen - 1 hour, activity_last_seen + 1 hour]; the analyser reports finding and call counts without evaluating the join. Synthetic findings follow those predicates; no identity fallback. Threshold cases vary eligible-pair cardinality, with the plus-one case exercising duplicate delivery of the same pair. The retraction case uses a later update of the same finding to narrow its activity interval and invalidate the earlier match.

**Week-4 rule requirement:** plan 6.2 keys staged findings on `(finding_id, updated_at)`, so every version remains staged; plan 7.4 does not select the latest version. The retraction fixture depends on the GuardDuty rule evaluating only the latest `updated_at` row per `finding_id`, for example by filtering `row_number() over (partition by finding_id order by updated_at desc)` to the first row over all staged versions, before any other filter on the findings table (the plan 7.4 `activity_last_seen >= anchor_start - 1h` scan bound, the `resource_type = AccessKey` and non-null `access_key_id` checks) and before the correlation predicates. Implement this selection with the week-4 GuardDuty rule; without it, the older finding still matches and the fixture cannot retract the occurrence.

**Cases**

| Case | Coverage and event-time / staging recipe |
| --- | --- |
| `fires` | Synthetic `guardduty_correlation_fires`: an AccessKey finding has activity interval [t, t + 10 minutes]; a same-account/key sensitive call at t + 5 minutes produces one pair. |
| `quiet` | Synthetic `guardduty_correlation_quiet`: a finding interval [t, t + 10 minutes] and a call at t + 5 minutes use different keys; separate variants mismatch account, omit the finding key or use a non-AccessKey resource; all quiet. |
| `threshold_minus_1` | Synthetic `guardduty_correlation_threshold_minus_1`: stage an AccessKey finding for [t, t + 10 minutes] and no sensitive call; zero eligible pairs. |
| `threshold_exact` | Synthetic `guardduty_correlation_threshold_exact`: stage that finding and one matching sensitive call at t + 5 minutes; one eligible pair. |
| `threshold_plus_1` | Synthetic `guardduty_correlation_threshold_plus_1`: deliver that finding and matching t + 5 minute call twice with unchanged finding_id/event_uid across cycles; retain one pair; distinct calls would instead produce distinct occurrences. |
| `window_boundary` | Synthetic `guardduty_correlation_window_boundary`: use independent matching calls at t - 1 hour and t + 10 minutes + 1 hour, then 1 second outside each edge; only inclusive endpoints correlate to the [t, t + 10 minutes] finding. |
| `late_arrival` | Synthetic `guardduty_correlation_late_arrival`: stage a finding for [t, t + 10 minutes], then its matching sensitive call at event time t + 5 minutes in a later cycle. |
| `retraction` | Synthetic `guardduty_correlation_retraction`: a finding with activity_first_seen = t and activity_last_seen = t + 2 hours matches a sensitive call at t + 2 hours. In the next cycle stage a finding update with the same finding_id and later updated_at, narrowing activity_last_seen to t + 30 minutes. Plan 6.2 retains both versions under `(finding_id, updated_at)`, and plan 7.4 does not select the latest. This fixture requires the week-4 GuardDuty rule to evaluate only the latest updated_at row per finding_id, using the row_number() selection described above, applied before every other findings filter. The call is then outside [first_seen - 1 hour, last_seen + 1 hour]; recomputation uses only the updated finding and retracts the occurrence, leaving zero active occurrences. |
| `finding_first` | Synthetic `guardduty_correlation_finding_first`: stage a finding for [t, t + 10 minutes] first, then its matching t + 5 minute call next cycle; one pair after completion. |
| `call_first` | Synthetic `guardduty_correlation_call_first`: stage the matching sensitive call at t + 5 minutes first, then the finding for [t, t + 10 minutes] next cycle; same final pair. |

## Synthetic scenarios

These stable snake_case names are planned fixture directory names for weeks 2–4;
the one-line event/time recipes are in the case tables above. All run **only in
the replay environment or CI**, per [ADR-5](plan.md#3-design-the-five-adrs) and
week 3's “synthetic logins (replay env only)”. They must never be injected into
the live environment. Relative time t is a fixed fixture epoch; numbered later
cycles describe staging order, not changes to event time. Keep retraction anchors
inside the recomputation horizon and baseline models fresh before assertions.

### Impossible travel

- `impossible_travel_fires`
- `impossible_travel_quiet`
- `impossible_travel_threshold_minus_1`
- `impossible_travel_threshold_exact`
- `impossible_travel_threshold_plus_1`
- `impossible_travel_speed_threshold_exact`
- `impossible_travel_speed_threshold_plus_1`
- `impossible_travel_window_boundary`
- `impossible_travel_late_arrival`
- `impossible_travel_retraction`
- `impossible_travel_equal_timestamps`

### Brute-force burst

- `brute_force_burst_fires`
- `brute_force_burst_quiet`
- `brute_force_burst_threshold_minus_1`
- `brute_force_burst_threshold_exact`
- `brute_force_burst_threshold_plus_1`
- `brute_force_burst_window_boundary`
- `brute_force_burst_late_arrival`
- `brute_force_burst_retraction`

### Unusual API call

- `unusual_api_fires`
- `unusual_api_quiet`
- `unusual_api_threshold_minus_1`
- `unusual_api_threshold_exact`
- `unusual_api_threshold_plus_1`
- `unusual_api_window_boundary`
- `unusual_api_late_arrival`
- `unusual_api_retraction`

### Logging tampering

- `logging_tampering_quiet`
- `logging_tampering_threshold_plus_1`
- `logging_tampering_window_boundary`
- `logging_tampering_late_arrival`

### Root account use

- `root_account_use_fires`
- `root_account_use_quiet`
- `root_account_use_threshold_exact`
- `root_account_use_threshold_plus_1`
- `root_account_use_window_boundary`
- `root_account_use_late_arrival`

### Discovery burst

- `discovery_burst_fires`
- `discovery_burst_quiet`
- `discovery_burst_threshold_minus_1`
- `discovery_burst_threshold_exact`
- `discovery_burst_threshold_plus_1`
- `discovery_burst_window_boundary`
- `discovery_burst_late_arrival`
- `discovery_burst_retraction`

### Key used from new place

- `key_new_place_fires`
- `key_new_place_quiet`
- `key_new_place_threshold_minus_1`
- `key_new_place_threshold_exact`
- `key_new_place_threshold_plus_1`
- `key_new_place_window_boundary`
- `key_new_place_late_arrival`
- `key_new_place_retraction`
- `key_new_place_known_combination`

### GuardDuty correlation

- `guardduty_correlation_fires`
- `guardduty_correlation_quiet`
- `guardduty_correlation_threshold_minus_1`
- `guardduty_correlation_threshold_exact`
- `guardduty_correlation_threshold_plus_1`
- `guardduty_correlation_window_boundary`
- `guardduty_correlation_late_arrival`
- `guardduty_correlation_retraction`
- `guardduty_correlation_finding_first`
- `guardduty_correlation_call_first`
