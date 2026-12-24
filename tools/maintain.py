"""Read Iceberg metadata with the reader workgroup and delegate writes to their owners."""

import argparse
import json
import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.config import Config

from pipeline.maintain import cycle_tables, dbt_tables, inspect_table
from pipeline.merge import Athena
from pipeline.merge_sql import table
from tools.dbt_daily import VALID_ENVS, terraform_outputs


def snapshot(outputs, *, session):
    platform = outputs["platform"]
    staged = outputs["staged_database_name"]
    curated = staged.removesuffix("_staged") + "_curated"
    run_log = platform["run_log_table"]
    names = cycle_tables(staged, curated, run_log) + dbt_tables(curated)
    glue = session.client("glue")
    athena = Athena(session.client("athena"), platform["reader_workgroup"], lambda: 300_000)
    tables = {}
    benchmarks = {}
    captured = datetime.now(UTC).isoformat()
    for name in names:
        db, model = name.split(".")
        try:
            glue.get_table(DatabaseName=db, Name=model)
        except glue.exceptions.EntityNotFoundException:
            tables[name] = {"status": "missing"}
            continue
        metrics = inspect_table(athena, name)
        tables[name] = metrics | {"status": "ok" if metrics["data_file_count"] else "empty"}

    queries = {
        "api_activity_24h_count": (
            f"{staged}.api_activity",
            "count(*)",
            "WHERE event_time >= current_timestamp - INTERVAL '1' DAY",
        ),
        "run_log_7d_summary": (
            run_log,
            "job, step, count(*), sum(bytes_scanned)",
            "WHERE started_at >= current_timestamp - INTERVAL '7' DAY GROUP BY job, step",
        ),
        "obs_baseline_scan": (
            f"{curated}.obs_principal_operation_daily",
            "sum(event_count), count(distinct principal_key)",
            "",
        ),
    }
    for key, (name, projection, predicate) in queries.items():
        if tables[name]["status"] == "missing":
            benchmarks[key] = {"status": "missing"}
            continue
        statement = f"SELECT {projection} FROM {table(*name.split('.'))} {predicate}"  # noqa: S608
        before = getattr(athena, "bytes_scanned", 0)
        result = athena.execute(statement, table=name, check=key, fetch_results=True)
        benchmarks[key] = {
            "status": tables[name]["status"],
            "data_scanned_bytes": getattr(athena, "bytes_scanned", 0) - before,
            "engine_execution_time_ms": result.engine_ms,
            "total_execution_time_ms": result.total_ms,
        }
    return {"captured_at": captured, "tables": tables, "benchmarks": benchmarks}


def invoke(client, function, payload):
    response = client.invoke(
        FunctionName=function,
        InvocationType="RequestResponse",
        Payload=json.dumps(payload).encode(),
    )
    if response.get("FunctionError") or response.get("StatusCode") != 200:
        raise RuntimeError(f"{function} invocation failed")
    return json.loads(response["Payload"].read())


def run_cycle(outputs, *, states, functions, force_optimize=False, sleep=time.sleep):
    machine = outputs["cycle_state_machine_arn"]
    while states.list_executions(stateMachineArn=machine, statusFilter="RUNNING", maxResults=1)[
        "executions"
    ]:
        sleep(5)
    payload = {"manual": True, "maintain": True}
    if force_optimize:
        payload["force_optimize"] = True
    start = invoke(functions, outputs["cycle_start_function_name"], payload)
    if not start["started"]:
        raise RuntimeError("cycle starter declined execution")
    arn = machine.replace(":stateMachine:", ":execution:") + ":" + start["name"]
    while True:
        execution = states.describe_execution(executionArn=arn)
        status = execution["status"]
        if status != "RUNNING":
            break
        sleep(5)
    if status != "SUCCEEDED":
        raise RuntimeError(f"cycle {arn} ended with {status}")
    output = json.loads(execution["output"])
    if "maintain_error" in output:
        err = output["maintain_error"]
        raise RuntimeError(f"cycle maintenance failed: {err.get('Error', 'unknown')}")
    if "maintain_result" not in output:
        raise RuntimeError("Busy or maintenance skipped")
    return output["maintain_result"]["value"]


def run(outputs, *, session, owner, force_optimize=False):
    functions = session.client(
        "lambda", config=Config(read_timeout=920, retries={"total_max_attempts": 1})
    )
    results = {}
    if owner in {"cycle", "all"}:
        results["cycle"] = run_cycle(
            outputs,
            states=session.client("stepfunctions"),
            functions=functions,
            force_optimize=force_optimize,
        )
    if owner in {"dbt", "all"}:
        payload = {"step": "maintain", "run_id": f"maintain-{uuid.uuid4().hex}"}
        if force_optimize:
            payload["force_optimize"] = True
        results["dbt"] = invoke(functions, outputs["dbt_function_name"], payload)
    return results


def deltas(before, after):
    changes = {}
    for group in ("tables", "benchmarks"):
        changes[group] = {}
        for name, end in after[group].items():
            start = before[group].get(name, {})
            changes[group][name] = {
                key: value - start[key]
                for key, value in end.items()
                if isinstance(value, int | float) and isinstance(start.get(key), int | float)
            }
    return changes


def markdown(report):
    lines = [f"## Iceberg maintenance ({report['env']})"]
    for owner, result in report.get("run", {}).items():
        lines.append(
            f"- {owner} maintained {result['tables_maintained']}, "
            f"optimized {result['tables_optimized']}, vacuumed {result['tables_vacuumed']}, "
            f"deferred {result['tables_deferred']}"
        )
    for group in ("tables", "benchmarks"):
        end = report.get("after", report)
        if group not in end:
            continue
        lines.extend(
            [
                "",
                f"### {group.title()}",
                "",
                "| Name | Metric | Before | After | Change |",
                "|---|---|---:|---:|---:|",
            ]
        )
        for name, row in end[group].items():
            start = report.get("before", {}).get(group, {}).get(name, {})
            diff = report.get("deltas", {}).get(group, {}).get(name, {})
            for key, value in row.items():
                lines.append(
                    f"| {name} | {key} | {start.get(key, '—')} | {value} | {diff.get(key, '—')} |"
                )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", choices=sorted(VALID_ENVS), default=os.getenv("ENV"))
    parser.add_argument("--profile", default=os.getenv("PROFILE") or None)
    parser.add_argument("--action", choices=["snapshot", "run", "measure"], required=True)
    parser.add_argument("--owner", choices=["cycle", "dbt", "all"], default="all")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--force-optimize", action="store_true")
    args = parser.parse_args(argv)
    if args.env not in VALID_ENVS:
        parser.error("set ENV to security-live or security-replay")
    outputs = terraform_outputs(args.env)
    session = boto3.Session(profile_name=args.profile, region_name="us-east-1")
    report = {"env": args.env}
    if args.action == "snapshot":
        report.update(snapshot(outputs, session=session))
    else:
        if args.action == "measure":
            report["before"] = snapshot(outputs, session=session)
        report["run"] = run(
            outputs, session=session, owner=args.owner, force_optimize=args.force_optimize
        )
        if args.action == "measure":
            report["after"] = snapshot(outputs, session=session)
            report["deltas"] = deltas(report["before"], report["after"])
    encoded = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded + "\n", encoding="utf-8")
    print(markdown(report) if args.markdown else encoded)


if __name__ == "__main__":
    main()
