"""Evaluate alert latency, review outcomes, pipeline reliability and cost over a UTC window."""

import argparse
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from itertools import batched
from pathlib import Path

import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config

from pipeline import alerts, detect
from pipeline.merge_sql import literal, table, timestamp
from tools import dbt_daily, measure, readiness

BASELINES = ("unusual_api_call", "key_used_from_new_place")
SDK = Config(
    connect_timeout=5, read_timeout=30, retries={"mode": "standard", "total_max_attempts": 3}
)


def window_bounds(args, now):
    if (
        not math.isfinite(args.days)
        or args.days <= 0
        or args.max_source_events < 0
        or args.max_history_samples <= 0
    ):
        raise ValueError("Invalid evaluation limits")
    current = measure.utc(now())
    end = detect.parse_timestamp(args.end, "end") if args.end else current
    if end > current + timedelta(seconds=120):
        raise ValueError("end cannot be in the future")
    if args.start:
        start = detect.parse_timestamp(args.start, "start")
    elif args.readiness_file:
        ready = json.loads(args.readiness_file.read_text(encoding="utf-8"))
        start = detect.parse_timestamp(ready["measurement_started_at"], "measurement_started_at")
    else:
        start = end - timedelta(days=args.days)
    if start >= end:
        raise ValueError("Empty evaluation window")
    return start, end


def alerts_sql(db, start, end):
    window = f"a.created_at >= {timestamp(start)} AND a.created_at < {timestamp(end)}"
    return f"""WITH ranked AS (
    SELECT d.alert_id, d.severity, d.condition_event_time, d.condition_staged_at,
           d.evidence_event_uids,
           FIRST_VALUE(d.severity) OVER (
               PARTITION BY d.alert_id
               ORDER BY CASE WHEN d.status = 'retracted' THEN 1 ELSE 0 END ASC,
                        d.condition_event_time ASC, d.occurrence_id ASC
           ) AS first_severity,
           ROW_NUMBER() OVER (
               PARTITION BY d.alert_id
               ORDER BY CASE WHEN d.status = 'retracted' THEN 1 ELSE 0 END ASC,
                        CASE WHEN a.notified_severity IS NOT NULL
                                  AND d.severity = a.notified_severity THEN 0 ELSE 1 END ASC,
                        CASE WHEN a.notified_at IS NOT NULL
                                  AND d.condition_staged_at <= a.notified_at THEN 0 ELSE 1 END ASC,
                        d.condition_event_time ASC, d.occurrence_id ASC
           ) AS rn
    FROM {table(db, "detections")} d
    JOIN {table(db, "alerts")} a ON a.alert_id = d.alert_id
    WHERE {window}
)
SELECT a.alert_id, a.rule_id, a.status, a.close_reason, a.max_severity,
       a.created_at, a.notified_at, d.condition_event_time, d.condition_staged_at,
       json_format(CAST(d.evidence_event_uids AS JSON)),
       a.notified_severity, d.first_severity
FROM {table(db, "alerts")} a
LEFT JOIN ranked d ON a.alert_id = d.alert_id AND d.rn = 1
WHERE {window}
ORDER BY a.created_at, a.alert_id"""  # noqa: S608 -- quoted identifiers and typed bounds


def analyze_alerts(rows):
    reviews, staging, conditions = [], [], []
    evidence = set()
    negative_pipeline_delay_count = 0
    for (
        aid,
        rule,
        status,
        reason,
        severity,
        created,
        notified,
        event,
        staged,
        uids,
        notified_severity,
        first_severity,
    ) in rows:
        review = dict(
            alert_id=aid,
            rule_id=rule,
            status=status,
            close_reason=reason,
            max_severity=severity,
            first_severity=first_severity,
            notified_severity=notified_severity,
            escalated=first_severity in alerts.SEVERITY_RANK
            and alerts.rank(notified_severity) > alerts.rank(first_severity),
            created_at=created,
            notified_at=notified,
            end_to_end_s=None,
            pipeline_delay_s=None,
            on_time=None,
        )
        reviews.append(review)
        if status == "withdrawn":
            continue
        if uids:
            evidence.update(json.loads(uids) or [])
        if not event:
            continue
        condition = detect.parse_timestamp(event, "condition_event_time")
        conditions.append(condition)
        if notified and staged:
            sent = detect.parse_timestamp(notified, "notified_at")
            arrival = detect.parse_timestamp(staged, "condition_staged_at")
            pipeline_delay = (sent - arrival).total_seconds()
            if pipeline_delay < 0:
                negative_pipeline_delay_count += 1
                continue
            delay = (arrival - condition).total_seconds()
            staging.append(delay)
            review.update(
                on_time=delay < 900,
                pipeline_delay_s=pipeline_delay,
                end_to_end_s=(sent - condition).total_seconds(),
            )

    def summarize(group):
        return {
            "n": len(group),
            **{
                metric: measure.summarize_numbers([r[metric] for r in group])
                for metric in ("pipeline_delay_s", "end_to_end_s")
            },
        }

    measured = [r for r in reviews if r["on_time"] is not None]
    timely = summarize([r for r in measured if r["on_time"]])
    late_count = len(measured) - timely["n"]
    withdrawn = sum(r["status"] == "withdrawn" for r in reviews)
    unnotified = sum(r["status"] != "withdrawn" and not r["notified_at"] for r in reviews)
    notified_count = len(reviews) - withdrawn - unnotified
    late_rate = round(late_count / notified_count, 4) if notified_count > 0 else None
    latency = {
        "all_live": summarize(measured) | {"staging_delay_s": measure.summarize_numbers(staging)},
        "on_time": timely,
        "measured_count": len(measured),
        "negative_pipeline_delay_count": negative_pipeline_delay_count,
        "late_count": late_count,
        "late_rate": late_rate,
        "unnotified_count": unnotified,
        "withdrawn_count": withdrawn,
        "escalated_count": sum(r["escalated"] for r in reviews),
        "missing_condition_count": notified_count - len(measured) - negative_pipeline_delay_count,
        "meets_15min_target": timely["end_to_end_s"]["p95"] <= 900 if timely["n"] else None,
    }
    return reviews, latency, sorted(evidence), conditions


def source_sql(db, batch, start, end):
    ids = ", ".join(map(literal, batch))
    return "\nUNION ALL\n".join(
        f"""SELECT event_uid, event_time, "_source_file" FROM {table(db, name)}
WHERE event_time BETWEEN {timestamp(start)} AND {timestamp(end)}
  AND event_uid IN ({ids})"""  # noqa: S608
        for name in ("api_activity", "authentication", "detection_finding")
    )


def last_modified(s3, uri):
    path, _, version = uri.partition("?versionId=")
    bucket, _, key = path.removeprefix("s3://").partition("/")
    if not path.startswith("s3://") or not bucket or not key:
        raise ValueError("Invalid source")
    options = {"VersionId": version} if version else {}
    return measure.utc(s3.head_object(Bucket=bucket, Key=key, **options)["LastModified"])


def source_delay(query, db, s3, evidence, conditions, limit, skip):
    sample = evidence[:limit] if conditions and not skip else []
    objects, delays = {}, {}
    for batch in batched(sample, 50, strict=False):
        sql = source_sql(
            db, batch, min(conditions) - timedelta(days=1), max(conditions) + timedelta(hours=1)
        )
        for uid, event, uri in query(sql):
            if uri not in objects:
                try:
                    objects[uri] = last_modified(s3, uri)
                except Exception:
                    objects[uri] = None
            if objects[uri] and uid not in delays:
                delays[uid] = (
                    objects[uri] - detect.parse_timestamp(event, "event_time")
                ).total_seconds()
    return measure.summarize_numbers(list(delays.values())) | {
        "unique_objects": len(objects),
        "unresolved_objects": sum(v is None for v in objects.values()),
        "capped": len(evidence) > limit,
        "sampled_event_uids": len(sample),
        "matched_event_uids": len(delays),
        "unmatched_event_uids": len(sample) - len(delays),
        "skipped": skip,
    }


def rule_summary(reviews, days):
    enabled, source = readiness._enabled_rules()
    groups = defaultdict(list)
    for r in reviews:
        groups[r["rule_id"]].append(r)

    def stats(group):
        statuses = Counter(r["status"] for r in group)
        reasons = [r["close_reason"] for r in group if r["status"] == "closed"]
        total = len(group)
        active = total - statuses["withdrawn"]
        n = statuses["closed"] + statuses["false_positive"]
        fp = statuses["false_positive"] + reasons.count("fp")
        rate = round(fp / n, 4) if n else None
        return {
            "total_alerts": total,
            "active_alerts": active,
            "withdrawn_alerts": statuses["withdrawn"],
            "alerts_per_day": round(total / days, 3),
            "active_alerts_per_day": round(active / days, 3),
            "open_alerts": statuses["open"],
            "acked_alerts": statuses["acknowledged"],
            "closed_alerts": statuses["closed"],
            "false_positive_alerts": statuses["false_positive"],
            "reviewed_alerts": n,
            "false_positives": fp,
            "true_positives": sum(reason not in (None, "", "fp") for reason in reasons),
            "fp_rate": rate,
            "fp_display": f"{rate:.1%} (n={n})" if n else "N/A (n=0)",
        }

    return {
        "rules_source": source,
        "by_rule": {rule: stats(groups[rule]) for rule in sorted(enabled | groups.keys())},
        "total": stats(reviews),
    }


def baseline_summary(state, start, end):
    def stats(counts):
        n = counts.total()
        return {
            "total": n,
            "low_confidence": counts["low"],
            "high_confidence": counts["high"],
            "unknown": n - counts["low"] - counts["high"],
            "low_confidence_rate": round(counts["low"] / n, 4) if n else None,
        }

    lower, upper = detect.iso(start), detect.iso(end)
    overall, by_rule = Counter(), {}
    for rule in BASELINES:
        counts = Counter()
        condition = Key("PK").eq(f"OCC#{rule}") & Key("SK").between(lower, upper + "~")
        options = {}
        while True:
            page = state.query(KeyConditionExpression=condition, **options)
            counts.update(
                item.get("baseline_confidence")
                for item in page["Items"]
                if lower <= item["SK"] < upper and item.get("status") != "retracted"
            )
            if not page.get("LastEvaluatedKey"):
                break
            options["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        by_rule[rule] = stats(counts)
        overall.update(counts)
    return {"by_rule": by_rule, "total": stats(overall)}


def cost_explorer(ce, profile, start, end, *, account_id=None):
    if ce is None and not profile:
        return {"checked": False}
    try:
        if ce is None:
            ce = boto3.Session(profile_name=profile, region_name="us-east-1").client(
                "ce", config=SDK
            )
        start, end = measure.utc(start), measure.utc(end)
        first = start.date()
        stop = (end - timedelta(microseconds=1)).date() + timedelta(days=1)
        days = (stop - first).days
        period = {"Start": first.isoformat(), "End": stop.isoformat()}
        costs = defaultdict(Decimal)
        options = {}
        if account_id:
            options["Filter"] = {"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": [account_id]}}
        while True:
            page = ce.get_cost_and_usage(
                TimePeriod=period,
                Granularity="DAILY",
                Metrics=["UnblendedCost"],
                GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
                **options,
            )
            for day in page["ResultsByTime"]:
                for group in day["Groups"]:
                    costs[group["Keys"][0]] += Decimal(group["Metrics"]["UnblendedCost"]["Amount"])
            if not page.get("NextPageToken"):
                break
            options["NextPageToken"] = page["NextPageToken"]
        total = sum(costs.values())
        return {
            "checked": True,
            "ok": True,
            "scope": "security_account" if account_id else "unfiltered",
            "time_period": period,
            "start_date": period["Start"],
            "end_date_exclusive": period["End"],
            "days_queried": days,
            "by_service": {name: float(cost) for name, cost in costs.items()},
            "total_usd": float(total),
            "projected_monthly_usd": float(total * measure.DAYS_PER_MONTH / days),
        }
    except Exception as exc:
        return {"checked": True, "ok": False, "error": type(exc).__name__}


def _sanitize_report(value, buckets):
    if isinstance(value, dict):
        return {
            readiness._sanitize(key, buckets): (
                item
                if key == "alert_id"
                and isinstance(item, str)
                and re.fullmatch(r"[0-9a-f]{64}", item)
                else _sanitize_report(item, buckets)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_report(item, buckets) for item in value]
    return readiness._sanitize(value, buckets)


def collect(args, targets, start, end, *, athena, sfn, dynamodb, s3, ce=None):
    hours = (end - start).total_seconds() / 3600
    days = hours / 24
    platform = targets["platform"]
    db = f"sec_{args.env.removeprefix('security-')}_curated"

    def query(sql):
        return measure.query_athena_rows(athena, platform["reader_workgroup"], sql)

    reviews, latency, evidence, conditions = analyze_alerts(query(alerts_sql(db, start, end)))
    source = source_delay(
        query,
        targets["staged_database_name"],
        s3,
        evidence,
        conditions,
        args.max_source_events,
        args.skip_source_delay,
    )
    baseline = baseline_summary(dynamodb.Table(targets["state_table_name"]), start, end)
    runs = query(measure.run_log_sql(platform["run_log_table"], start, until=end))
    groups = {}
    for role in ("writer", "dbt", "reader"):
        wg = platform[f"{role}_workgroup"]
        stats = measure.measure_workgroup(athena, wg, start, hours, until=end)
        stats["actual_usd"] = (
            stats["billed_bytes_total"] / measure.TIB_BYTES * measure.ATHENA_PRICE_PER_TIB_USD
        )
        groups[role] = stats
    machines = {}
    for name in ("cycle", "dbt"):
        stats = measure.measure_step_functions(
            sfn,
            targets[f"{name}_state_machine_arn"],
            start,
            hours,
            until=end,
            max_history_samples=args.max_history_samples,
        )
        stats["state_machine_name"] = stats.pop("state_machine_arn").rsplit(":", 1)[-1]
        machines[name] = stats

    cycle_arn = targets["cycle_state_machine_arn"]
    account_id = cycle_arn.split(":")[4] if measure.STATE_MACHINE_RE.fullmatch(cycle_arn) else None
    report = {
        "env": args.env,
        "window": {
            "start": start.isoformat(),
            "end": end.isoformat(),
            "duration_hours": hours,
            "duration_days": days,
            "meets_seven_day_gate": hours >= 168,
        },
        "latency": latency,
        "source_delay": source,
        "alerts_review": reviews,
        "alerts_per_rule": rule_summary(reviews, days),
        "baseline": baseline,
        "run_log": measure.summarize_run_log(runs),
        "athena": {
            "workgroups": groups,
            "total_actual_usd": sum(g["actual_usd"] for g in groups.values()),
            "total_projected_monthly_usd": round(
                sum(g["projected_monthly_cost_usd"] for g in groups.values()), 4
            ),
        },
        "step_functions": machines,
        "cost_explorer": cost_explorer(
            ce, args.management_profile, start, end, account_id=account_id
        ),
    }
    buckets = [
        v
        for mapping in (targets, platform)
        for k, v in mapping.items()
        if k.endswith("_bucket") and isinstance(v, str) and v
    ]
    return _sanitize_report(report, buckets)


def format_markdown(report):
    lines = [f"## Live evaluation (`{report['env']}`)"]

    def row(*values):
        cells = [
            "N/A" if value is None else str(value).replace("|", r"\|").replace("\n", " ")
            for value in values
        ]
        lines.append("| " + " | ".join(cells) + " |")

    def heading(title, *headers):
        lines.extend(["", f"### {title}", ""])
        row(*headers)
        row(*["---"] * len(headers))

    def percent(rate):
        return f"{rate:.1%}" if rate is not None else None

    win = report["window"]
    heading("Window & Gate", "Start (UTC)", "End (exclusive)", "Hours", "Days", "Seven-day gate")
    row(
        win["start"],
        win["end"],
        round(win["duration_hours"], 6),
        round(win["duration_days"], 6),
        win["meets_seven_day_gate"],
    )
    lat = report["latency"]
    heading(
        "Detection Latency", "Population", "Delay", "n", "p50 (s)", "p95 (s)", "Max (s)", "Mean (s)"
    )

    def delay(label, name, stats):
        row(label, name, stats["count"], stats["p50"], stats["p95"], stats["max"], stats["mean"])

    delay("All live", "staging", lat["all_live"]["staging_delay_s"])
    for name, label in (("all_live", "All live"), ("on_time", "On-time (<15 min)")):
        delay(label, "pipeline", lat[name]["pipeline_delay_s"])
        delay(label, "end-to-end", lat[name]["end_to_end_s"])
    src = report["source_delay"]
    delay("Evidence events", "Source delay", src)
    heading(
        "Latency coverage",
        "Measured",
        "Negative pipeline delay",
        "Late",
        "Late rate",
        "Unnotified",
        "Withdrawn",
        "Missing condition",
        "On-time p95 ≤ 15 min",
    )
    row(
        lat["measured_count"],
        lat["negative_pipeline_delay_count"],
        lat["late_count"],
        percent(lat["late_rate"]),
        lat["unnotified_count"],
        lat["withdrawn_count"],
        lat["missing_condition_count"],
        lat["meets_15min_target"],
    )
    lines.extend(
        [
            "",
            "`notified_at` reflects the most recent notification, including escalation re-sends. "
            f"Escalated alerts: {lat['escalated_count']}.",
            "",
            "Source delay skipped."
            if src["skipped"]
            else f"Sampled {src['sampled_event_uids']} event IDs (capped: {src['capped']}). "
            f"{src['matched_event_uids']} matched, {src['unmatched_event_uids']} unmatched. "
            f"{src['unresolved_objects']} of {src['unique_objects']} objects unresolved.",
        ]
    )

    heading(
        "Alerts per Rule per Day & False-Positive Review",
        "Rule",
        "Alerts",
        "Withdrawn",
        "Active",
        "Alerts/day",
        "Active/day",
        "Open",
        "Acknowledged",
        "Closed",
        "FP status",
        "FP outcomes",
        "TP",
        "FP rate",
    )
    rules = report["alerts_per_rule"]
    for rule, stats in [*rules["by_rule"].items(), ("Total", rules["total"])]:
        row(
            rule,
            stats["total_alerts"],
            stats["withdrawn_alerts"],
            stats["active_alerts"],
            stats["alerts_per_day"],
            stats["active_alerts_per_day"],
            stats["open_alerts"],
            stats["acked_alerts"],
            stats["closed_alerts"],
            stats["false_positive_alerts"],
            stats["false_positives"],
            stats["true_positives"],
            stats["fp_display"],
        )
    heading(
        "Baseline Low-Confidence Share",
        "Rule",
        "Occurrences",
        "Low",
        "High",
        "Unknown",
        "Low share",
    )
    baseline = report["baseline"]
    for rule, stats in [*baseline["by_rule"].items(), ("Total", baseline["total"])]:
        row(
            rule,
            stats["total"],
            stats["low_confidence"],
            stats["high_confidence"],
            stats["unknown"],
            percent(stats["low_confidence_rate"]),
        )

    heading(
        "Pipeline Reliability",
        "Step",
        "Runs",
        "Succeeded",
        "Skipped",
        "Failed",
        "p50 (ms)",
        "p95 (ms)",
    )
    for step, stats in report["run_log"]["steps"].items():
        row(
            step,
            stats["runs"],
            stats["succeeded"],
            stats["skipped"],
            stats["failed"],
            stats["duration_ms"]["p50"],
            stats["duration_ms"]["p95"],
        )
    heading("Measured Cost — Athena", "Workgroup", "Queries", "Window USD", "Projected 30d USD")
    athena = report["athena"]
    for stats in athena["workgroups"].values():
        row(
            stats["workgroup"],
            stats["executions_total"],
            f"{stats['actual_usd']:.6f}",
            stats["projected_monthly_cost_usd"],
        )
    row("Total", "-", f"{athena['total_actual_usd']:.6f}", athena["total_projected_monthly_usd"])
    heading(
        "Step Functions",
        "Machine",
        "Runs",
        "Sampled",
        "Mean transitions",
        "Projected 30d USD (before free tier)",
    )
    for stats in report["step_functions"].values():
        row(
            stats["state_machine_name"],
            stats["executions_total"],
            stats["sampled_executions"],
            stats["transitions_all"]["mean"],
            stats["projected_monthly_cost_observed_no_free_tier_usd"],
        )
    ce = report["cost_explorer"]
    if ce.get("ok"):
        heading(f"Cost Explorer ({ce['days_queried']} UTC calendar days)", "Service", "USD")
        for service, cost in sorted(ce["by_service"].items()):
            row(service, f"{cost:.6f}")
        row("Total", f"{ce['total_usd']:.6f}")
        row("Projected 30d", f"{ce['projected_monthly_usd']:.6f}")
        lines.extend(
            [
                "",
                f"Scope: {ce['scope']}. Cost Explorer uses whole UTC calendar days "
                f"from {ce['start_date']} to {ce['end_date_exclusive']} (exclusive). "
                "Partial start or end days widen the range.",
            ]
        )
    elif ce["checked"]:
        lines.extend(["", f"Cost Explorer unavailable ({ce['error']})."])
    return "\n".join(lines)


def _aws_clients(profile, management_profile):
    session = boto3.Session(profile_name=profile or None, region_name="us-east-1")
    # Create the optional management session inside the isolated Cost Explorer check.
    return {
        "athena": session.client("athena", config=SDK),
        "sfn": session.client("stepfunctions", config=SDK),
        "s3": session.client("s3", config=SDK),
        "dynamodb": session.resource("dynamodb", config=SDK),
    }


def main(
    argv=None, *, run=subprocess.run, clients_factory=_aws_clients, now=lambda: datetime.now(UTC)
):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default=os.getenv("ENV"))
    parser.add_argument("--start", default=os.getenv("START"))
    parser.add_argument("--end", default=os.getenv("END"))
    parser.add_argument("--days", type=float, default=7.0)
    parser.add_argument("--readiness-file", type=Path, default=os.getenv("READINESS_FILE") or None)
    parser.add_argument("--profile", default=os.getenv("PROFILE") or os.getenv("AWS_PROFILE"))
    parser.add_argument("--management-profile", default=os.getenv("MANAGEMENT_PROFILE"))
    parser.add_argument("--max-source-events", type=int, default=200)
    parser.add_argument("--skip-source-delay", action="store_true")
    parser.add_argument("--max-history-samples", type=int, default=50)
    parser.add_argument("--out", type=Path, default=os.getenv("OUT") or None)
    parser.add_argument("--markdown", action="store_true", default=os.getenv("MARKDOWN") == "1")
    args = parser.parse_args(argv)
    try:
        start, end = window_bounds(args, now)
        targets = dbt_daily.terraform_outputs(args.env, run=run)
        clients = clients_factory(args.profile, args.management_profile)
        report = collect(args, targets, start, end, **clients)
        encoded = json.dumps(report, indent=2, sort_keys=True)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(encoded + "\n", encoding="utf-8")
        print(format_markdown(report) if args.markdown else encoded)
        return 0
    except Exception as exc:
        print(f"evaluation failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
