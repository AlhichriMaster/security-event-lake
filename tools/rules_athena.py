"""Every rule's fixture cases on real Athena: `make rules-athena` ("Rules (truth)").

The same cases as tests/test_rules.py, through the same shared harness
(tools/rule_fixtures.py), but staged into Iceberg tables in a throwaway Glue
database `ci_<run>` and evaluated by Athena engine 3 in the CI workgroup, so
the Trino SQL itself is under test, not a transpilation of it.

The database, its tables and their files are always removed, also on failure.
Output is case names, cycle numbers and counts only: GitHub Actions logs of a
public repository are public, so no SQL, values, bucket or Athena messages.
"""

# Identifiers are a validated run id and schemas.json names; values are escaped
# by merge_sql, as in the merge. Athena DDL does not bind parameters.
# ruff: noqa: S608

import dataclasses
import math
import os
import re
import secrets
import sys
import time
from datetime import UTC, datetime

from pipeline import detect
from pipeline.merge_sql import literal, table, timestamp
from tools import rule_fixtures as fixtures

DEFAULT_WORKGROUP = "sec-live-ci"
DATABASE = re.compile(r"^ci_[a-z0-9_]{1,60}$")
BUCKET = re.compile(r"^s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/athena-results/ci/$")
WORKGROUP = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
ATHENA_TYPES = {
    "string": "string",
    "boolean": "boolean",
    "int": "int",
    "bigint": "bigint",
    "double": "double",
    "timestamp": "timestamp",
}
TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}
INSERT_BATCH = 25
QUERY_TIMEOUT_S = 300


class AthenaError(RuntimeError):
    """Safe to print: a label and Athena's state and error category only."""


def database_name(now, token):
    name = f"ci_{now.strftime('%Y%m%d%H%M%S')}_{token}"
    if not DATABASE.fullmatch(name):
        raise ValueError("bad CI database name")
    return name


def bucket_of(output_location):
    match = BUCKET.fullmatch(output_location or "")
    if not match:
        raise ValueError("the CI workgroup's results are not under athena-results/ci/")
    return match[1]


def value_sql(value, kind):
    athena_type = ATHENA_TYPES[kind]
    if value is None:
        return f"CAST(NULL AS {athena_type})"
    if kind == "timestamp":
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise ValueError("timestamps must be zone-aware")
        return timestamp(value.astimezone(UTC))
    if kind == "boolean":
        if not isinstance(value, bool):
            raise ValueError("boolean column with a non-boolean value")
        return "TRUE" if value else "FALSE"
    if kind in ("int", "bigint"):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("integer column with a non-integer value")
        return f"CAST({value} AS {athena_type})"
    if kind == "double":
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ValueError("double column with a non-numeric value")
        if not math.isfinite(value):
            raise ValueError("non-finite double")
        return f"CAST({float(value)!r} AS double)"
    if not isinstance(value, str):
        raise ValueError("string column with a non-string value")
    return literal(value)


def create_table_sql(database, name, bucket):
    columns = ", ".join(
        f"`{column['name']}` {ATHENA_TYPES[column['type']]}" for column in fixtures.STAGED[name]
    )
    # As the staged tables (infra/modules/sec_lake/merge.tf): Iceberg, by day.
    return (
        f"CREATE TABLE `{database}`.`{name}` ({columns}) "
        "PARTITIONED BY (day(`event_time`)) "
        f"LOCATION 's3://{bucket}/warehouse/{database}/{name}/' "
        "TBLPROPERTIES ('table_type'='ICEBERG')"
    )


def insert_sql(database, name, rows):
    columns = fixtures.STAGED[name]
    values = ",\n".join(
        "(" + ", ".join(value_sql(row[c["name"]], c["type"]) for c in columns) + ")" for row in rows
    )
    return f"INSERT INTO {table(database, name)} VALUES\n{values}"


class Runner:
    def __init__(self, client, workgroup, sleep=time.sleep, clock=time.monotonic):
        self.client = client
        self.workgroup = workgroup
        self.sleep = sleep
        self.clock = clock

    def query(self, sql, label):
        query_id = self.client.start_query_execution(
            QueryString=sql,
            WorkGroup=self.workgroup,
            ResultReuseConfiguration={"ResultReuseByAgeConfiguration": {"Enabled": False}},
        )["QueryExecutionId"]
        deadline = self.clock() + QUERY_TIMEOUT_S
        while True:
            execution = self.client.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]
            status = execution["Status"]
            if status["State"] in TERMINAL:
                break
            if self.clock() > deadline:
                self.client.stop_query_execution(QueryExecutionId=query_id)
                raise AthenaError(f"{label}: timed out")
            self.sleep(0.5)
        if status["State"] != "SUCCEEDED":
            category = status.get("AthenaError", {}).get("ErrorCategory", "?")
            error_type = status.get("AthenaError", {}).get("ErrorType", "?")
            raise AthenaError(
                f"{label}: {status['State'].lower()} (category {category}, type {error_type})"
            )
        return query_id

    def rows(self, sql, label):
        return detect.result_rows(self.client, self.query(sql, label))


def athena_engine(runner, config):
    """A rule_fixtures engine: insert only rows not yet in Athena, as later
    merges add only new events, then run the rendered rule unchanged."""
    inserted = {name: set() for name in fixtures.STAGED}

    def engine(rule, slot, staged):
        for name, rows in staged.tables.items():
            new = [(key, row) for key, row in rows.items() if key not in inserted[name]]
            for start in range(0, len(new), INSERT_BATCH):
                batch = new[start : start + INSERT_BATCH]
                runner.query(
                    insert_sql(config.staged_db, name, [row for _, row in batch]),
                    f"insert {name}",
                )
                inserted[name].update(key for key, _ in batch)
        return runner.rows(detect.render(rule, slot, config), f"rule {rule['id']}")

    return engine, inserted


def run_cases(runner, config, rules, out):
    """Every case of every rule; returns the number of failed cases."""
    failures = 0
    for rule_id, rule in sorted(rules.items()):
        for case_name, path in fixtures.case_paths(rule_id).items():
            label = f"{rule_id}/{case_name}"
            case = fixtures.load_case(path)
            if case.get("not_applicable"):
                print(f"{label}: n/a", file=out)
                continue
            engine, inserted = athena_engine(runner, config)
            try:
                results = fixtures.run_case(rule, case, engine)
            except (AthenaError, detect.DetectionError, fixtures.FixtureError) as exc:
                failures += 1
                reason = str(exc) if isinstance(exc, AthenaError) else type(exc).__name__
                print(f"{label}: FAILED ({reason})", file=out)
            else:
                bad = [
                    f"cycle {index + 1}: produced {len(got)}, expected {len(want)}"
                    + ("" if len(got) != len(want) else " (contents differ)")
                    for index, got, want in results
                    if got != want
                ]
                if bad:
                    failures += 1
                    print(f"{label}: FAILED {'; '.join(bad)}", file=out)
                else:
                    counts = ", ".join(str(len(got)) for _, got, _ in results)
                    print(f"{label}: ok ({counts})", file=out)
            finally:
                for name in [name for name, keys in inserted.items() if keys]:
                    runner.query(f"DELETE FROM {table(config.staged_db, name)}", f"reset {name}")
    return failures


def run(athena, s3, workgroup, database, rules, out=sys.stdout):
    if not WORKGROUP.fullmatch(workgroup):
        raise ValueError("bad workgroup name")
    if not DATABASE.fullmatch(database):
        raise ValueError("bad CI database name")
    output = athena.get_work_group(WorkGroup=workgroup)["WorkGroup"]["Configuration"][
        "ResultConfiguration"
    ]["OutputLocation"]
    bucket = bucket_of(output)
    runner = Runner(athena, workgroup)
    config = dataclasses.replace(fixtures.CONFIG, workgroup=workgroup, staged_db=database)
    created = []
    failures = 0
    try:
        runner.query(f"CREATE DATABASE `{database}`", "create database")
        created.append(None)
        for name in fixtures.STAGED:
            runner.query(create_table_sql(database, name, bucket), f"create {name}")
            created.append(name)
        failures = run_cases(runner, config, rules, out)
    finally:
        failures += cleanup(runner, s3, bucket, database, created, out)
    print(f"{len(rules)} rule(s), {failures} failure(s)", file=out)
    return failures


def cleanup(runner, s3, bucket, database, created, out):
    """Drop what was created, then delete any file left under the database's
    prefix (DROP TABLE removes Iceberg data, this is the backstop)."""
    failed = 0
    for name in [name for name in reversed(created) if name is not None]:
        try:
            runner.query(f"DROP TABLE IF EXISTS `{database}`.`{name}`", f"drop {name}")
        except Exception as exc:  # noqa: BLE001 -- keep cleaning; reported below
            failed += 1
            print(f"cleanup: drop {name} failed ({type(exc).__name__})", file=out)
    if created:
        try:
            runner.query(f"DROP DATABASE IF EXISTS `{database}`", "drop database")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"cleanup: drop database failed ({type(exc).__name__})", file=out)
    try:
        prefix = f"warehouse/{database}/"
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
            keys = [{"Key": item["Key"]} for item in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    except Exception as exc:  # noqa: BLE001
        failed += 1
        print(f"cleanup: warehouse files not removed ({type(exc).__name__})", file=out)
    return failed


def main():
    import boto3  # noqa: PLC0415 -- host-only; offline tests inject fakes

    workgroup = os.environ.get("RULES_WORKGROUP") or DEFAULT_WORKGROUP
    database = database_name(datetime.now(UTC), secrets.token_hex(4))
    try:
        failures = run(
            boto3.client("athena"),
            boto3.client("s3"),
            workgroup,
            database,
            fixtures.load_rules(),
        )
    except Exception as exc:  # noqa: BLE001 -- print the type only, never AWS text
        print(f"rules-athena failed ({type(exc).__name__})")
        return 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
