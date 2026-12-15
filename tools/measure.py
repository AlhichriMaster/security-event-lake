"""Host-only cost and duration measurement CLI (#24, docs/plan.md 9.3).

Measures Athena bytes scanned, Step Functions transitions, and cycle/step durations
from `run_log` and AWS control planes, and compares them against docs/plan.md 9.3.
Offline tests substitute the subprocess runner and boto3 clients.
"""

import argparse
import json
import math
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pipeline.merge_sql import table, timestamp

ROOT = Path(__file__).resolve().parents[1]
VALID_ENVS = frozenset({"security-live", "security-replay"})
WORKGROUP_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
RUN_LOG_TABLE_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
STATE_MACHINE_RE = re.compile(
    r"^arn:aws:states:[a-z0-9-]+:\d{12}:stateMachine:[A-Za-z0-9_-]{1,80}$"
)

ATHENA_MIN_BYTES = 10 * 1024 * 1024
ATHENA_PRICE_PER_TIB_USD = 5.0
TIB_BYTES = 1024**4
SFN_FREE_TRANSITIONS = 4000
SFN_PRICE_PER_1K_USD = 0.025
CYCLES_PER_DAY_STEADY = 288
DAYS_PER_MONTH = 30
TERMINAL_SFN_STATUSES = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})

PLAN_ESTIMATE_9_3 = {
    "athena_cycle_monthly_usd": [3.0, 9.0],
    "athena_statements_per_active_cycle": 14,
    "athena_statements_per_day": 2000,
    "sfn_monthly_usd": [1.0, 2.0],
    "sfn_transitions_active": 10,
    "sfn_transitions_skipped": 4,
    "fixed_and_predictable_monthly_usd": [8.0, 17.0],
}


def parse_hours(raw):
    try:
        hours = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("HOURS must be a positive number") from exc
    if not math.isfinite(hours) or hours <= 0:
        raise ValueError("HOURS must be a positive number")
    return hours


def parse_max_samples(raw):
    try:
        count = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("max_samples must be a positive integer") from exc
    if count <= 0:
        raise ValueError("max_samples must be a positive integer")
    return count


def utc(dt):
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, math.ceil(q * len(ordered)) - 1)
    return ordered[idx]


def summarize_numbers(values):
    if not values:
        return {"count": 0, "total": 0, "mean": None, "p50": None, "p95": None, "max": None}
    total = sum(values)
    return {
        "count": len(values),
        "total": total,
        "mean": round(total / len(values), 2),
        "p50": percentile(values, 0.50),
        "p95": percentile(values, 0.95),
        "max": max(values),
    }


def load_targets(env, run=subprocess.run):
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live or ENV=security-replay")
    raw = run(  # noqa: S603 -- fixed executable, validated environment, no shell
        ["terraform", f"-chdir={ROOT / 'infra/envs' / env}", "output", "-json"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    outputs = json.loads(raw or "{}")
    platform = outputs.get("platform", {}).get("value", {})
    run_log_table = platform.get("run_log_table", "")
    reader_workgroup = platform.get("reader_workgroup", "")
    writer_workgroup = platform.get("writer_workgroup", "")
    state_machine_arn = outputs.get("cycle_state_machine_arn", {}).get("value", "")
    if not state_machine_arn:
        ops_arn = outputs.get("ops_topic_arn", {}).get("value", "")
        starter = outputs.get("cycle_start_function_name", {}).get("value", "")
        parts = ops_arn.split(":") if isinstance(ops_arn, str) else []
        if len(parts) == 6 and isinstance(starter, str) and starter.endswith("-start"):
            name = starter.removesuffix("-start")
            state_machine_arn = f"arn:aws:states:{parts[3]}:{parts[4]}:stateMachine:{name}"

    if not isinstance(run_log_table, str) or not RUN_LOG_TABLE_RE.fullmatch(run_log_table):
        raise ValueError("Terraform did not return a valid platform.run_log_table")
    if not isinstance(reader_workgroup, str) or not WORKGROUP_RE.fullmatch(reader_workgroup):
        raise ValueError("Terraform did not return a valid platform.reader_workgroup")
    if not isinstance(writer_workgroup, str) or not WORKGROUP_RE.fullmatch(writer_workgroup):
        raise ValueError("Terraform did not return a valid platform.writer_workgroup")
    if not isinstance(state_machine_arn, str) or not STATE_MACHINE_RE.fullmatch(state_machine_arn):
        raise ValueError("Terraform did not return a valid cycle_state_machine_arn")

    return {
        "run_log_table": run_log_table,
        "reader_workgroup": reader_workgroup,
        "writer_workgroup": writer_workgroup,
        "state_machine_arn": state_machine_arn,
    }


def run_log_sql(run_log_table, since):
    db, name = run_log_table.split(".", 1)
    tbl = table(db, name)
    cutoff = timestamp(utc(since))
    return (
        "SELECT step, status, duration_ms, bytes_scanned, rows_in, rows_out "  # noqa: S608
        f"FROM {tbl} WHERE started_at >= {cutoff} ORDER BY started_at ASC"
    )


def query_athena_rows(athena, workgroup, statement, *, sleep=time.sleep, timeout_seconds=120):
    qid = athena.start_query_execution(
        QueryString=statement,
        WorkGroup=workgroup,
        ResultReuseConfiguration={"ResultReuseByAgeConfiguration": {"Enabled": False}},
    )["QueryExecutionId"]
    deadline = time.monotonic() + timeout_seconds
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        state = execution["Status"]["State"]
        if state == "SUCCEEDED":
            break
        if state in {"FAILED", "CANCELLED"}:
            raise RuntimeError(f"Athena query {qid} {state.lower()}")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Athena query {qid} timed out")
        sleep(0.5)

    rows = []
    first = True
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        for row in page.get("ResultSet", {}).get("Rows", []):
            if first:
                first = False
                continue
            rows.append([cell.get("VarCharValue") for cell in row.get("Data", [])])
    return rows


def _to_int(value):
    if value is None or value == "":
        return 0
    return int(value)


def summarize_run_log(rows):
    by_step = defaultdict(list)
    for row in rows:
        step, status, duration_ms, bytes_scanned, rows_in, rows_out = row
        by_step[step].append(
            {
                "status": status,
                "duration_ms": _to_int(duration_ms),
                "bytes_scanned": _to_int(bytes_scanned),
                "rows_in": _to_int(rows_in),
                "rows_out": _to_int(rows_out),
            }
        )

    steps = {}
    for step in sorted(by_step):
        entries = by_step[step]
        succeeded = sum(1 for item in entries if item["status"] == "succeeded")
        failed = len(entries) - succeeded
        steps[step] = {
            "runs": len(entries),
            "succeeded": succeeded,
            "failed": failed,
            "duration_ms": summarize_numbers([item["duration_ms"] for item in entries]),
            "bytes_scanned": summarize_numbers([item["bytes_scanned"] for item in entries]),
            "rows_in_total": sum(item["rows_in"] for item in entries),
            "rows_out_total": sum(item["rows_out"] for item in entries),
        }
    return {"total_rows": len(rows), "steps": steps}


def _billed_bytes(statement_type, state, scanned_bytes):
    if statement_type != "DML":
        return 0
    if state == "SUCCEEDED":
        return max(scanned_bytes, ATHENA_MIN_BYTES)
    if state == "CANCELLED" and scanned_bytes > 0:
        return max(scanned_bytes, ATHENA_MIN_BYTES)
    return 0


def measure_workgroup(athena, workgroup, since, hours):
    cutoff = utc(since)
    by_state = defaultdict(int)
    raw_bytes_total = 0
    billed_bytes_total = 0
    billed_queries = 0
    executions_total = 0
    done = False

    paginator = athena.get_paginator("list_query_executions")
    for page in paginator.paginate(WorkGroup=workgroup, PaginationConfig={"PageSize": 50}):
        ids = page.get("QueryExecutionIds", [])
        if not ids:
            continue
        executions = {
            row["QueryExecutionId"]: row
            for row in athena.batch_get_query_execution(QueryExecutionIds=ids).get(
                "QueryExecutions", []
            )
        }
        for qid in ids:
            row = executions[qid]
            submitted = utc(row["Status"]["SubmissionDateTime"])
            if submitted < cutoff:
                done = True
                break
            executions_total += 1
            state = row["Status"]["State"]
            by_state[state] += 1
            stmt_type = row.get("StatementType", "DML")
            scanned = int(row.get("Statistics", {}).get("DataScannedInBytes", 0))
            billed = _billed_bytes(stmt_type, state, scanned)
            raw_bytes_total += scanned
            billed_bytes_total += billed
            if billed > 0:
                billed_queries += 1
        if done:
            break

    scale_month = (24.0 / hours) * DAYS_PER_MONTH
    statements_per_day = round(executions_total * (24.0 / hours), 2)
    projected_monthly_billed_bytes = round(billed_bytes_total * scale_month)
    projected_monthly_cost_usd = round(
        (projected_monthly_billed_bytes / TIB_BYTES) * ATHENA_PRICE_PER_TIB_USD, 4
    )
    return {
        "workgroup": workgroup,
        "executions_total": executions_total,
        "billed_queries": billed_queries,
        "by_state": dict(sorted(by_state.items())),
        "raw_bytes_total": raw_bytes_total,
        "billed_bytes_total": billed_bytes_total,
        "avg_raw_bytes_per_execution": (
            round(raw_bytes_total / executions_total, 2) if executions_total else None
        ),
        "statements_per_day": statements_per_day,
        "projected_monthly_billed_bytes": projected_monthly_billed_bytes,
        "projected_monthly_cost_usd": projected_monthly_cost_usd,
    }


def _evenly_spaced(items, limit):
    if len(items) <= limit:
        return items
    return [items[(idx * len(items)) // limit] for idx in range(limit)]


def _classify_execution(status, events):
    entered = [
        event["stateEnteredEventDetails"]["name"]
        for event in events
        if event.get("type", "").endswith("StateEntered") and "stateEnteredEventDetails" in event
    ]
    transitions = len(entered)
    if "Busy" in entered:
        kind = "busy"
    elif status == "SUCCEEDED" and "Detect" in entered:
        kind = "active"
    elif status == "SUCCEEDED":
        kind = "skipped"
    else:
        kind = "other"
    return kind, transitions


def measure_step_functions(sfn, state_machine_arn, since, hours, *, max_history_samples=50):
    cutoff = utc(since)
    by_status = defaultdict(int)
    executions = []
    done = False

    for page in sfn.get_paginator("list_executions").paginate(
        stateMachineArn=state_machine_arn, maxResults=100
    ):
        for item in page.get("executions", []):
            started = utc(item["startDate"])
            if started < cutoff:
                done = True
                break
            by_status[item["status"]] += 1
            executions.append(item)
        if done:
            break

    terminal = [item for item in executions if item["status"] in TERMINAL_SFN_STATUSES]
    sampled = _evenly_spaced(terminal, max_history_samples)
    transitions_by_kind = defaultdict(list)

    for item in sampled:
        events = []
        for page in sfn.get_paginator("get_execution_history").paginate(
            executionArn=item["executionArn"], maxResults=100
        ):
            events.extend(page.get("events", []))
        kind, count = _classify_execution(item["status"], events)
        transitions_by_kind[kind].append(count)

    all_transitions = [n for group in transitions_by_kind.values() for n in group]
    sampled_count = len(sampled)
    observed_cycles_per_day = round(len(executions) * (24.0 / hours), 2)
    avg_transitions = sum(all_transitions) / sampled_count if sampled_count else 0.0

    projected_monthly_transitions_observed = round(
        avg_transitions * observed_cycles_per_day * DAYS_PER_MONTH
    )
    projected_monthly_cost_observed_usd = round(
        max(0.0, projected_monthly_transitions_observed - SFN_FREE_TRANSITIONS)
        / 1000.0
        * SFN_PRICE_PER_1K_USD,
        4,
    )
    projected_monthly_transitions_steady = round(
        avg_transitions * CYCLES_PER_DAY_STEADY * DAYS_PER_MONTH
    )
    projected_monthly_cost_steady_usd = round(
        max(0.0, projected_monthly_transitions_steady - SFN_FREE_TRANSITIONS)
        / 1000.0
        * SFN_PRICE_PER_1K_USD,
        4,
    )

    return {
        "state_machine_arn": state_machine_arn,
        "executions_total": len(executions),
        "by_status": dict(sorted(by_status.items())),
        "sampled_executions": sampled_count,
        "observed_cycles_per_day": observed_cycles_per_day,
        "transitions_all": summarize_numbers(all_transitions),
        "transitions_by_kind": {
            kind: summarize_numbers(vals) for kind, vals in sorted(transitions_by_kind.items())
        },
        "projected_monthly_transitions_observed": projected_monthly_transitions_observed,
        "projected_monthly_cost_observed_usd": projected_monthly_cost_observed_usd,
        "projected_monthly_transitions_steady_288_per_day": projected_monthly_transitions_steady,
        "projected_monthly_cost_steady_288_per_day_usd": projected_monthly_cost_steady_usd,
    }


def collect_measurements(
    *,
    env,
    hours,
    run_log_table,
    reader_workgroup,
    writer_workgroup,
    state_machine_arn,
    athena,
    sfn,
    now,
    max_history_samples=50,
):
    end = utc(now())
    since = end - timedelta(hours=hours)
    rows = query_athena_rows(athena, reader_workgroup, run_log_sql(run_log_table, since))
    run_log = summarize_run_log(rows)
    athena_wg = measure_workgroup(athena, writer_workgroup, since, hours)
    sfn_stats = measure_step_functions(
        sfn, state_machine_arn, since, hours, max_history_samples=max_history_samples
    )

    steps = run_log["steps"]
    total_cycles = steps.get("cycle", {}).get("runs", 0) + steps.get(
        "cycle_detection_skipped", {}
    ).get("runs", 0)
    statements_per_cycle = (
        round(athena_wg["executions_total"] / total_cycles, 2) if total_cycles else None
    )

    return {
        "env": env,
        "window": {"since": since.isoformat(), "until": end.isoformat(), "hours": hours},
        "run_log": run_log,
        "athena_writer": athena_wg | {"statements_per_cycle": statements_per_cycle},
        "step_functions": sfn_stats,
        "plan_estimate_9_3": PLAN_ESTIMATE_9_3,
    }


def format_markdown(report):
    win = report["window"]
    wg = report["athena_writer"]
    sfn = report["step_functions"]
    est = report["plan_estimate_9_3"]
    athena_est_lo, athena_est_hi = est["athena_cycle_monthly_usd"]
    sfn_est_lo, sfn_est_hi = est["sfn_monthly_usd"]
    lines = [
        f"## Measurements (`{report['env']}`, {win['hours']:g}h window: "
        f"{win['since']} -> {win['until']})",
        "",
        "### `run_log` Step Durations & Bytes Scanned",
        "| Step | Runs (ok/fail) | p50 duration (ms) | p95 duration (ms) "
        "| Max duration (ms) | Mean bytes scanned |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for step, stats in report["run_log"]["steps"].items():
        dur = stats["duration_ms"]
        byt = stats["bytes_scanned"]
        lines.append(
            f"| `{step}` | {stats['runs']} ({stats['succeeded']}/{stats['failed']}) | "
            f"{dur['p50']} | {dur['p95']} | {dur['max']} | {byt['mean']} |"
        )
    if not report["run_log"]["steps"]:
        lines.append("| _(none)_ | 0 | - | - | - | - |")

    lines.extend(
        [
            "",
            "### Cost & Transition Comparison (`docs/plan.md` 9.3)",
            "| Component | Estimate (plan 9.3) | Measured | Projected 30d |",
            "| --- | --- | --- | --- |",
            "| Athena writer statements/day | "
            f"~{est['athena_statements_per_day']} (14/active cycle) | "
            f"{wg['statements_per_day']}/day ({wg['executions_total']} in {win['hours']:g}h, "
            f"{wg['raw_bytes_total'] / (1024**2):.2f} MiB raw) | "
            f"${wg['projected_monthly_cost_usd']:.2f}/mo "
            f"(${athena_est_lo:.0f}-{athena_est_hi:.0f} est) |",
            "| Step Functions transitions | "
            f"~{est['sfn_transitions_active']} active / "
            f"{est['sfn_transitions_skipped']} skipped | "
            f"mean {sfn['transitions_all']['mean']} across "
            f"{sfn['sampled_executions']} sampled runs | "
            f"${sfn['projected_monthly_cost_observed_usd']:.2f}/mo observed "
            f"(${sfn['projected_monthly_cost_steady_288_per_day_usd']:.2f}/mo at 288/day; "
            f"${sfn_est_lo:.0f}-{sfn_est_hi:.0f} est) |",
        ]
    )
    return "\n".join(lines)


def _aws_clients(profile):
    import boto3
    from botocore.config import Config as SDKConfig

    sdk = SDKConfig(
        connect_timeout=5, read_timeout=30, retries={"total_max_attempts": 3, "mode": "standard"}
    )
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    return session.client("athena", config=sdk), session.client("stepfunctions", config=sdk)


def main(
    argv=None, *, run=subprocess.run, clients_factory=_aws_clients, now=lambda: datetime.now(UTC)
):
    parser = argparse.ArgumentParser(
        description="Measure Athena bytes, SFN transitions, and durations."
    )
    parser.add_argument("--env", default=os.environ.get("ENV", ""))
    parser.add_argument("--hours", default=os.environ.get("HOURS", "24"))
    parser.add_argument(
        "--profile", default=os.environ.get("PROFILE") or os.environ.get("AWS_PROFILE", "")
    )
    parser.add_argument("--max-samples", default=os.environ.get("MAX_SAMPLES", "50"))
    parser.add_argument("--markdown", action="store_true")
    args = parser.parse_args(argv)

    try:
        hours = parse_hours(args.hours)
        max_samples = parse_max_samples(args.max_samples)
        targets = load_targets(args.env, run=run)
        athena, sfn = clients_factory(args.profile)
        report = collect_measurements(
            env=args.env,
            hours=hours,
            run_log_table=targets["run_log_table"],
            reader_workgroup=targets["reader_workgroup"],
            writer_workgroup=targets["writer_workgroup"],
            state_machine_arn=targets["state_machine_arn"],
            athena=athena,
            sfn=sfn,
            now=now,
            max_history_samples=max_samples,
        )
        print(
            format_markdown(report)
            if args.markdown
            else json.dumps(report, indent=2, sort_keys=True)
        )
        return 0
    except Exception as exc:  # noqa: BLE001 -- host CLI prints concise error summary
        print(f"measurement failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
