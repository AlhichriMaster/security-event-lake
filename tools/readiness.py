"""Check whether the security lake is ready to start a measurement window."""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import boto3
from botocore.config import Config

from pipeline import detect, merge
from pipeline.merge_sql import table
from tools import measure, rule_fixtures
from tools.dbt_daily import terraform_outputs


def _enabled_rules():
    # Terraform packages rules.json inside the Lambda archive only.
    if detect.RULES_PATH.exists():
        rules, source = detect.load_rules(detect.RULES_PATH), "packaged"
    else:
        rules, source = rule_fixtures.load_rules(), "repo_yaml"
    return {key for key, rule in rules.items() if rule.get("enabled", True)}, source


def _recent(sfn, arn, **filters):
    pages = sfn.get_paginator("list_executions").paginate(
        stateMachineArn=arn, PaginationConfig={"MaxItems": 25, "PageSize": 25}, **filters
    )
    terminal = [
        item
        for page in pages
        for item in page["executions"]
        if item["status"] in measure.TERMINAL_SFN_STATUSES
    ]
    return sorted(terminal, key=lambda item: item["stopDate"], reverse=True)


def rules_active(sfn, arn, now, max_age, enforce_freshness: bool = True):
    enabled, source = _enabled_rules()
    result = {
        "ok": False,
        "freshness_enforced": enforce_freshness,
        "rules_source": source,
        "enabled_rule_count": len(enabled),
        "execution_name": None,
        "stopped_at": None,
        "age_minutes": None,
        "executed_rules": [],
        "skipped_rules": [],
        "missing_rules": sorted(enabled),
    }
    for item in _recent(sfn, arn, statusFilter="SUCCEEDED"):
        detail = sfn.describe_execution(executionArn=item["executionArn"])
        output = json.loads(detail.get("output") or "{}")
        if not isinstance(output, dict) or output.get("skipped") is True:
            continue
        if output.get("decision_result", {}).get("value", {}).get("skip"):
            continue
        detection = (output.get("detect_result") or {}).get("value")
        if not isinstance(detection, dict):
            detection = output.get("detect")
        if not isinstance(detection, dict):
            continue
        stopped = measure.utc(item["stopDate"])
        age_seconds = (now - stopped).total_seconds()
        age_minutes = age_seconds / 60
        age_ok = age_seconds >= -120 and (not enforce_freshness or age_minutes <= max_age)
        executed = sorted(detection.get("queries", {}).keys())
        skipped = sorted(detection.get("skipped", []))
        missing = sorted(enabled.difference(executed))
        result.update(
            ok=bool(enabled) and age_ok and not skipped and not missing,
            execution_name=item["name"],
            stopped_at=stopped.isoformat(),
            age_minutes=round(age_minutes, 2),
            executed_rules=executed,
            skipped_rules=skipped,
            missing_rules=missing,
        )
        break
    return result


def obs_freshness(state, now):
    item = state.get_item(Key=merge.STATE_KEY, ConsistentRead=True).get("Item", {})
    status = item.get("obs_build_status")
    through = item.get("obs_built_through")
    minimum = now.date() - timedelta(days=1)
    try:
        built = date.fromisoformat(through)
    except (ValueError, TypeError):
        built = None
    return {
        "ok": status == "ready"
        and built is not None
        and built.isoformat() == through
        and built >= minimum,
        "obs_build_status": status,
        "obs_built_through": through,
        "required_min_date": minimum.isoformat(),
    }


def daily_dbt(sfn, arn, now, max_age, enforce_freshness: bool = True):
    executions = _recent(sfn, arn)
    if not executions:
        return {
            "ok": False,
            "status": None,
            "execution_name": None,
            "stopped_at": None,
            "freshness_enforced": enforce_freshness,
            "age_hours": None,
        }
    item = executions[0]
    stopped = measure.utc(item["stopDate"])
    age_seconds = (now - stopped).total_seconds()
    age_hours = age_seconds / 3600
    age_ok = age_seconds >= -120 and (not enforce_freshness or age_hours <= max_age)
    return {
        "ok": item["status"] == "SUCCEEDED" and age_ok,
        "execution_name": item["name"],
        "status": item["status"],
        "stopped_at": stopped.isoformat(),
        "freshness_enforced": enforce_freshness,
        "age_hours": round(age_hours, 2),
    }


def dlq_and_alarms(sqs, cloudwatch, prefix, url):
    if not url:
        url = sqs.get_queue_url(QueueName=f"{prefix}raw-objects-dlq")["QueueUrl"]
    visible = "ApproximateNumberOfMessages"
    hidden = "ApproximateNumberOfMessagesNotVisible"
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[visible, hidden])["Attributes"]
    counts = int(attrs[visible]), int(attrs[hidden])
    pages = cloudwatch.get_paginator("describe_alarms").paginate(
        AlarmNamePrefix=prefix, AlarmTypes=["MetricAlarm", "CompositeAlarm"]
    )
    states = {
        alarm["AlarmName"]: alarm["StateValue"]
        for page in pages
        for kind in ("MetricAlarms", "CompositeAlarms")
        for alarm in page.get(kind, [])
    }
    alarms = sorted(name for name, state in states.items() if state == "ALARM")
    return {
        "ok": counts == (0, 0) and not alarms,
        "dlq_visible": counts[0],
        "dlq_not_visible": counts[1],
        "alarm_count": len(states),
        "alarms_in_alarm": alarms,
        "alarm_states": states,
    }


def _schedule_states(events, prefix):
    pages = events.get_paginator("list_rules").paginate(NamePrefix=prefix)
    return {rule["Name"]: rule["State"] for page in pages for rule in page.get("Rules", [])}


def schedules(events, prefix, sandbox_events, require_sandbox):
    required_states = {}
    if prefix == "sec-live-":
        states = _schedule_states(events, prefix)
        for task in ("cycle", "daily-dbt", "iam-snapshot", "geoip-refresh"):
            name = f"{prefix}{task}-schedule"
            required_states[name] = states.get(name, "MISSING")
    elif sandbox_events is None and not require_sandbox:
        return {"ok": True, "skipped": True}

    sandbox = {"checked": False}
    sandbox_ok = not require_sandbox
    if sandbox_events is not None:
        name = "sec-sandbox-normal-activity-schedule"
        state = _schedule_states(sandbox_events, "sec-sandbox-").get(name, "MISSING")
        sandbox = {"checked": True, "name": name, "state": state}
        sandbox_ok = state == "ENABLED"
    return {
        "ok": sandbox_ok and all(state == "ENABLED" for state in required_states.values()),
        "schedule_states": required_states,
        "sandbox_schedule": sandbox,
    }


def sandbox_activity(athena, targets, required):
    if not required:
        return {"ok": True, "skipped": True}
    activity = table(targets["staged_database_name"], "api_activity")
    sql = (
        f"SELECT count(*), min(event_time), max(event_time) FROM {activity} "  # noqa: S608
        "WHERE event_time >= current_timestamp - interval '24' hour "
        "AND principal_arn LIKE '%sec-sandbox-normal-activity%'"
    )
    rows = measure.query_athena_rows(athena, targets["platform"]["reader_workgroup"], sql)
    count, first, last = rows[0]
    return {
        "ok": int(count) > 0,
        "row_count": int(count),
        "min_event_time": first,
        "max_event_time": last,
    }


def _sanitize(value, buckets):
    # Names are operator-controlled, including alarm names used as dictionary keys.
    if isinstance(value, dict):
        return {_sanitize(k, buckets): _sanitize(v, buckets) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize(v, buckets) for v in value]
    if isinstance(value, str) and (
        re.search(r"arn:|s3://|\d{12}", value, re.I) or any(b in value for b in buckets)
    ):
        return "[redacted]"
    return value


def collect_readiness(
    *,
    env,
    targets,
    now,
    sfn,
    dynamodb,
    sqs,
    cloudwatch,
    events,
    athena,
    sandbox_events=None,
    require_sandbox=False,
    max_cycle_age_minutes=60,
    max_dbt_age_hours=36,
):
    now = measure.utc(now)
    prefix = f"sec-{env.removeprefix('security-')}-"
    live = env == "security-live"
    checks = {}

    def check(name, function, *args):
        try:
            checks[name] = function(*args)
        except Exception as exc:  # noqa: BLE001 -- isolate checks, never print AWS error payloads
            checks[name] = {"ok": False, "error": type(exc).__name__}

    check(
        "rules_active",
        rules_active,
        sfn,
        targets["cycle_state_machine_arn"],
        now,
        max_cycle_age_minutes,
        live,
    )
    check("obs_freshness", obs_freshness, dynamodb.Table(targets["state_table_name"]), now)
    check(
        "daily_dbt", daily_dbt, sfn, targets["dbt_state_machine_arn"], now, max_dbt_age_hours, live
    )
    check("dlq_and_alarms", dlq_and_alarms, sqs, cloudwatch, prefix, targets.get("raw_dlq_url"))
    check("schedules", schedules, events, prefix, sandbox_events, require_sandbox)
    check(
        "sandbox_activity",
        sandbox_activity,
        athena,
        targets,
        live or require_sandbox,
    )
    ready = all(result["ok"] for result in checks.values())
    buckets = [
        value
        for outputs in (targets, targets.get("platform", {}))
        for key, value in outputs.items()
        if key.endswith("_bucket") and isinstance(value, str) and value
    ]
    return {
        "env": env,
        "captured_at": now.isoformat(),
        "measurement_started_at": now.isoformat() if ready else None,
        "ready": ready,
        "checks": _sanitize(checks, buckets),
    }


def _aws_clients(profile, sandbox_profile):
    config = Config(
        connect_timeout=5, read_timeout=30, retries={"mode": "standard", "total_max_attempts": 3}
    )
    session = boto3.Session(profile_name=profile or None)
    clients = {
        name: session.client(name, config=config)
        for name in ("sqs", "cloudwatch", "events", "athena")
    }
    clients["sfn"] = session.client("stepfunctions", config=config)
    clients["dynamodb"] = session.resource("dynamodb", config=config)
    if sandbox_profile:
        sandbox = boto3.Session(profile_name=sandbox_profile)
        clients["sandbox_events"] = sandbox.client("events", config=config)
    return clients


def format_markdown(report):
    status = "Ready" if report["ready"] else "Not ready"
    lines = [
        f"# {report['env']} measurement readiness",
        "",
        f"**{status}** at {report['captured_at']}",
        "",
        "| Check | Result |",
        "| --- | --- |",
    ]
    for name, result in report["checks"].items():
        outcome = "PASS" if result["ok"] else "FAIL"
        if result.get("skipped") is True:
            outcome = "SKIP"
        lines.append(f"| `{name}` | {outcome} |")
    for name, result in report["checks"].items():
        lines.extend(["", f"## {name}", ""])
        for key, value in result.items():
            if key != "ok":
                formatted = json.dumps(value, sort_keys=True).replace("`", r"\u0060")
                lines.append(f"- {key} = `{formatted}`")
    return "\n".join(lines)


def main(
    argv=None, *, run=subprocess.run, clients_factory=_aws_clients, now=lambda: datetime.now(UTC)
):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default=os.getenv("ENV"))
    parser.add_argument("--profile", default=os.getenv("PROFILE") or os.getenv("AWS_PROFILE"))
    parser.add_argument("--sandbox-profile", default=os.getenv("SANDBOX_PROFILE"))
    parser.add_argument("--require-sandbox", action="store_true")
    parser.add_argument("--max-cycle-age-minutes", type=int, default=60)
    parser.add_argument("--max-dbt-age-hours", type=int, default=36)
    parser.add_argument("--out", type=Path, default=os.getenv("OUT") or None)
    parser.add_argument("--markdown", action="store_true", default=os.getenv("MARKDOWN") == "1")
    args = parser.parse_args(argv)
    try:
        targets = terraform_outputs(args.env, run=run)
        clients = clients_factory(args.profile, args.sandbox_profile)
        report = collect_readiness(
            env=args.env,
            targets=targets,
            now=now(),
            **clients,
            require_sandbox=args.require_sandbox,
            max_cycle_age_minutes=args.max_cycle_age_minutes,
            max_dbt_age_hours=args.max_dbt_age_hours,
        )
        encoded = json.dumps(report, indent=2, sort_keys=True)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(encoded + "\n", encoding="utf-8")
        print(format_markdown(report) if args.markdown else encoded)
        return 0 if report["ready"] else 1
    except Exception as exc:  # noqa: BLE001 -- do not echo credentials or Terraform outputs
        print(f"readiness failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
