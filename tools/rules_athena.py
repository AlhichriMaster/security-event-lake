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

import contextlib
import dataclasses
import math
import os
import re
import secrets
import sys
import time
from datetime import UTC, date, datetime

from pipeline import detect
from pipeline.merge_sql import literal, table, timestamp
from tools import geo_enrichment
from tools import rule_fixtures as fixtures

DEFAULT_WORKGROUP = "sec-live-ci"
DATABASE = re.compile(r"^ci_[a-z0-9_]{1,60}$")
BUCKET = re.compile(r"^s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/athena-results/ci/$")
WORKGROUP = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
# Athena DDL (Hive names) and DML (Trino names) spell types differently.
DDL_TYPES = {
    "string": "string",
    "boolean": "boolean",
    "int": "int",
    "bigint": "bigint",
    "double": "double",
    "date": "date",
    "timestamp": "timestamp",
}
DML_TYPES = {
    "string": "varchar",
    "boolean": "boolean",
    "int": "integer",
    "bigint": "bigint",
    "double": "double",
    "date": "date",
    "timestamp": "timestamp(6)",
}
TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}
INSERT_BATCH = 25
QUERY_TIMEOUT_S = 300
SETTLE_TIMEOUT_S = 60


class AthenaError(RuntimeError):
    """Safe to print: a label and Athena's state and error category only."""


class UnsettledQuery(RuntimeError):
    """A query could not be confirmed finished: tables may still change, so the
    run aborts to cleanup rather than evaluate another case on them."""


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
    athena_type = DML_TYPES[kind]
    if value is None:
        return f"CAST(NULL AS {athena_type})"
    if kind == "date":
        if not isinstance(value, date) or isinstance(value, datetime):
            raise ValueError("date column with a non-date value")
        return f"DATE '{value.isoformat()}'"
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
        f"`{column['name']}` {DDL_TYPES[column['type']]}" for column in fixtures.STAGED[name]
    )
    # As the staged tables (infra/modules/sec_lake/merge.tf): Iceberg, by day.
    return (
        f"CREATE TABLE `{database}`.`{name}` ({columns}) "
        "PARTITIONED BY (day(`event_time`)) "
        f"LOCATION 's3://{bucket}/warehouse/{database}/{name}/' "
        "TBLPROPERTIES ('table_type'='ICEBERG')"
    )


def create_geo_ranges_sql(database, bucket):
    columns = ", ".join(
        f"`{column['name']}` {DDL_TYPES[column['type']]}" for column in fixtures.GEO_RANGES_COLUMNS
    )
    return (
        f"CREATE TABLE `{database}`.`geo_ranges` ({columns}) "
        "PARTITIONED BY (range_kind) "
        f"LOCATION 's3://{bucket}/warehouse/{database}/geo_ranges/' "
        "TBLPROPERTIES ('table_type'='ICEBERG')"
    )


def create_obs_principal_operation_daily_sql(database, bucket):
    columns = ", ".join(
        f"`{column['name']}` {DDL_TYPES[column['type']]}"
        for column in fixtures.OBS_PRINCIPAL_OPERATION_DAILY_COLUMNS
    )
    return (
        f"CREATE TABLE `{database}`.`obs_principal_operation_daily` ({columns}) "
        "PARTITIONED BY (obs_date) "
        f"LOCATION 's3://{bucket}/warehouse/{database}/obs_principal_operation_daily/' "
        "TBLPROPERTIES ('table_type'='ICEBERG')"
    )


def create_obs_key_location_daily_sql(database, bucket):
    columns = ", ".join(
        f"`{column['name']}` {DDL_TYPES[column['type']]}"
        for column in fixtures.OBS_KEY_LOCATION_DAILY_COLUMNS
    )
    return (
        f"CREATE TABLE `{database}`.`obs_key_location_daily` ({columns}) "
        "PARTITIONED BY (obs_date) "
        f"LOCATION 's3://{bucket}/warehouse/{database}/obs_key_location_daily/' "
        "TBLPROPERTIES ('table_type'='ICEBERG')"
    )


def create_view_sql(database, view_name):
    body = geo_enrichment.render_view_sql(view_name, staged_db=database, curated_db=database)
    return f"CREATE OR REPLACE VIEW {table(database, view_name)} AS\n{body}"


def insert_sql(database, name, rows):
    columns = fixtures.STAGED[name]
    values = ",\n".join(
        "(" + ", ".join(value_sql(row[c["name"]], c["type"]) for c in columns) + ")" for row in rows
    )
    return f"INSERT INTO {table(database, name)} VALUES\n{values}"


def insert_geo_ranges_sql(database, rows):
    columns = fixtures.GEO_RANGES_COLUMNS
    values = ",\n".join(
        "(" + ", ".join(value_sql(row[c["name"]], c["type"]) for c in columns) + ")" for row in rows
    )
    return f"INSERT INTO {table(database, 'geo_ranges')} VALUES\n{values}"


def insert_obs_principal_operation_daily_sql(database, rows):
    columns = fixtures.OBS_PRINCIPAL_OPERATION_DAILY_COLUMNS
    values = ",\n".join(
        "(" + ", ".join(value_sql(row[c["name"]], c["type"]) for c in columns) + ")" for row in rows
    )
    return f"INSERT INTO {table(database, 'obs_principal_operation_daily')} VALUES\n{values}"


def insert_obs_key_location_daily_sql(database, rows):
    columns = fixtures.OBS_KEY_LOCATION_DAILY_COLUMNS
    values = ",\n".join(
        "(" + ", ".join(value_sql(row[c["name"]], c["type"]) for c in columns) + ")" for row in rows
    )
    return f"INSERT INTO {table(database, 'obs_key_location_daily')} VALUES\n{values}"


class Runner:
    """Runs one statement at a time and tracks every statement that may still
    be running: `unsettled` maps its idempotency token to (sql, label, query id
    or None when even the submission is unconfirmed)."""

    def __init__(self, client, workgroup, sleep=None, clock=None):
        self.client = client
        self.workgroup = workgroup
        self.sleep = sleep or time.sleep
        self.clock = clock or time.monotonic
        self.unsettled = {}

    def submit(self, sql, token):
        # The same token returns the query Athena already accepted, if any.
        return self.client.start_query_execution(
            QueryString=sql,
            WorkGroup=self.workgroup,
            ClientRequestToken=token,
            ResultReuseConfiguration={"ResultReuseByAgeConfiguration": {"Enabled": False}},
        )["QueryExecutionId"]

    def query(self, sql, label):
        token = secrets.token_hex(16)
        query_id = None
        for attempt in range(3):
            try:
                query_id = self.submit(sql, token)
                break
            except Exception:  # noqa: BLE001 -- the response may be lost after acceptance
                if attempt < 2:
                    self.sleep(1)
        if query_id is None:
            self.unsettled[token] = (sql, label, None)
            raise UnsettledQuery(f"{label}: submission not confirmed")
        deadline = self.clock() + QUERY_TIMEOUT_S
        try:
            while True:
                execution = self.client.get_query_execution(QueryExecutionId=query_id)
                status = execution["QueryExecution"]["Status"]
                if status["State"] in TERMINAL:
                    break
                if self.clock() > deadline:
                    raise AthenaError(f"{label}: timed out")
                self.sleep(0.5)
        except Exception as exc:
            # Never leave a submitted statement running behind a reset or cleanup.
            self.settle(query_id, token, sql, label)
            if isinstance(exc, AthenaError):
                raise
            raise AthenaError(f"{label}: polling failed ({type(exc).__name__})") from None
        if status["State"] != "SUCCEEDED":
            category = status.get("AthenaError", {}).get("ErrorCategory", "?")
            error_type = status.get("AthenaError", {}).get("ErrorType", "?")
            raise AthenaError(
                f"{label}: {status['State'].lower()} (category {category}, type {error_type})"
            )
        return query_id

    def settle(self, query_id, token, sql, label):
        """Stop a query and wait until Athena reports it finished."""
        with contextlib.suppress(Exception):
            self.client.stop_query_execution(QueryExecutionId=query_id)
        deadline = self.clock() + SETTLE_TIMEOUT_S
        while True:  # poll at least once, however coarse the clock
            with contextlib.suppress(Exception):
                execution = self.client.get_query_execution(QueryExecutionId=query_id)
                if execution["QueryExecution"]["Status"]["State"] in TERMINAL:
                    return
            if self.clock() > deadline:
                break
            self.sleep(1)
        self.unsettled[token] = (sql, label, query_id)
        raise UnsettledQuery(f"{label}: could not confirm the query finished")

    def settle_all(self):
        """Retry every unsettled statement; True when none may still be writing.

        An unconfirmed submission is resubmitted with its token: that returns
        the accepted query, or starts it now, and either way it is then
        stopped and awaited before anything is removed."""
        for token, (sql, label, query_id) in list(self.unsettled.items()):
            del self.unsettled[token]
            if query_id is None:
                try:
                    query_id = self.submit(sql, token)
                except Exception:  # noqa: BLE001
                    self.unsettled[token] = (sql, label, None)
                    continue
            with contextlib.suppress(UnsettledQuery):
                self.settle(query_id, token, sql, label)
        return not self.unsettled

    def rows(self, sql, label):
        return detect.result_rows(self.client, self.query(sql, label))


def athena_engine(runner, config):
    """A rule_fixtures engine: insert only rows not yet in Athena, as later
    merges add only new events, then run the rendered rule unchanged.

    `touched` names every table an INSERT was submitted to, recorded before
    submission: an INSERT can commit even when its status poll fails."""
    inserted = {name: set() for name in fixtures.STAGED}
    geo_inserted = False
    prev_obs = None
    prev_obs_key = None
    touched = set()

    def engine(rule, slot, staged):
        nonlocal geo_inserted, prev_obs, prev_obs_key
        if staged.geo_ranges and not geo_inserted:
            for start in range(0, len(staged.geo_ranges), INSERT_BATCH):
                batch = staged.geo_ranges[start : start + INSERT_BATCH]
                touched.add("geo_ranges")
                runner.query(
                    insert_geo_ranges_sql(config.curated_db or config.staged_db, batch),
                    "insert geo_ranges",
                )
            geo_inserted = True
        if staged.obs_principal_operation_daily != prev_obs:
            obs_db = config.curated_db or config.staged_db
            if prev_obs:
                touched.add("obs_principal_operation_daily")
                runner.query(
                    f"DELETE FROM {table(obs_db, 'obs_principal_operation_daily')}",
                    "reset obs_principal_operation_daily",
                )
            for start in range(0, len(staged.obs_principal_operation_daily), INSERT_BATCH):
                batch = staged.obs_principal_operation_daily[start : start + INSERT_BATCH]
                touched.add("obs_principal_operation_daily")
                runner.query(
                    insert_obs_principal_operation_daily_sql(obs_db, batch),
                    "insert obs_principal_operation_daily",
                )
            prev_obs = list(staged.obs_principal_operation_daily)
        if staged.obs_key_location_daily != prev_obs_key:
            obs_db = config.curated_db or config.staged_db
            if prev_obs_key:
                touched.add("obs_key_location_daily")
                runner.query(
                    f"DELETE FROM {table(obs_db, 'obs_key_location_daily')}",
                    "reset obs_key_location_daily",
                )
            for start in range(0, len(staged.obs_key_location_daily), INSERT_BATCH):
                batch = staged.obs_key_location_daily[start : start + INSERT_BATCH]
                touched.add("obs_key_location_daily")
                runner.query(
                    insert_obs_key_location_daily_sql(obs_db, batch),
                    "insert obs_key_location_daily",
                )
            prev_obs_key = list(staged.obs_key_location_daily)
        for name, rows in staged.tables.items():
            new = [(key, row) for key, row in rows.items() if key not in inserted[name]]
            for start in range(0, len(new), INSERT_BATCH):
                batch = new[start : start + INSERT_BATCH]
                touched.add(name)
                runner.query(
                    insert_sql(config.staged_db, name, [row for _, row in batch]),
                    f"insert {name}",
                )
                inserted[name].update(key for key, _ in batch)
        return runner.rows(detect.render(rule, slot, config), f"rule {rule['id']}")

    return engine, inserted, touched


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
            engine, _, touched = athena_engine(runner, config)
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
                # A writer that may still be running would race the reset;
                # the UnsettledQuery propagating from here aborts to cleanup.
                for name in sorted(touched) if not runner.unsettled else []:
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
    config = dataclasses.replace(
        fixtures.CONFIG, workgroup=workgroup, staged_db=database, curated_db=database
    )
    created = []
    created_views = []
    failures = 0
    try:
        # Recorded before submission: a statement may succeed even if its
        # polling fails, and every drop below is IF EXISTS.
        created.append(None)
        runner.query(f"CREATE DATABASE `{database}`", "create database")
        for name in fixtures.STAGED:
            created.append(name)
            runner.query(create_table_sql(database, name, bucket), f"create {name}")
        created.append("geo_ranges")
        runner.query(create_geo_ranges_sql(database, bucket), "create geo_ranges")
        created.append("obs_principal_operation_daily")
        runner.query(
            create_obs_principal_operation_daily_sql(database, bucket),
            "create obs_principal_operation_daily",
        )
        created.append("obs_key_location_daily")
        runner.query(
            create_obs_key_location_daily_sql(database, bucket),
            "create obs_key_location_daily",
        )
        for view_name in detect.CURATED_VIEWS:
            created_views.append(view_name)
            runner.query(create_view_sql(database, view_name), f"create {view_name}")
        failures = run_cases(runner, config, rules, out)
    finally:
        failures += cleanup(runner, s3, bucket, database, created, out, views=created_views)
    print(f"{len(rules)} rule(s), {failures} failure(s)", file=out)
    return failures


def cleanup(runner, s3, bucket, database, created, out, *, views=()):
    """Drop what was created, then delete any file left under the database's
    prefix (DROP TABLE removes Iceberg data, this is the backstop).

    While a query may still be writing, nothing is removed: the database is
    left for `RULES_ATHENA_CLEANUP=<database> make rules-athena`."""

    def incomplete():
        print(
            f"cleanup incomplete: {len(runner.unsettled)} query(ies) may still be running; "
            f"left {database} for RULES_ATHENA_CLEANUP={database} make rules-athena",
            file=out,
        )
        return 1

    if not runner.settle_all():
        return incomplete()
    failed = 0
    for view_name in reversed(list(views)):
        try:
            runner.query(f"DROP VIEW IF EXISTS {table(database, view_name)}", f"drop {view_name}")
        except UnsettledQuery:
            return incomplete()
        except Exception as exc:  # noqa: BLE001 -- keep cleaning; reported below
            failed += 1
            print(f"cleanup: drop {view_name} failed ({type(exc).__name__})", file=out)
    for name in [name for name in reversed(created) if name is not None]:
        try:
            runner.query(f"DROP TABLE IF EXISTS `{database}`.`{name}`", f"drop {name}")
        except UnsettledQuery:
            return incomplete()  # a drop that may still run: remove nothing more
        except Exception as exc:  # noqa: BLE001 -- keep cleaning; reported below
            failed += 1
            print(f"cleanup: drop {name} failed ({type(exc).__name__})", file=out)
    if created:
        try:
            runner.query(f"DROP DATABASE IF EXISTS `{database}`", "drop database")
        except UnsettledQuery:
            return incomplete()
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"cleanup: drop database failed ({type(exc).__name__})", file=out)
    if runner.unsettled:
        return incomplete()
    try:
        prefix = f"warehouse/{database}/"
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
            keys = [{"Key": item["Key"]} for item in page.get("Contents", [])]
            for attempt in range(3):
                if not keys:
                    break
                response = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
                # DeleteObjects reports per-key failures in its response, not as errors.
                failed_keys = {error["Key"] for error in response.get("Errors", [])}
                keys = [key for key in keys if key["Key"] in failed_keys]
                if keys and attempt < 2:
                    time.sleep(1)
            if keys:
                failed += 1
                print(f"cleanup: {len(keys)} warehouse file(s) not removed", file=out)
    except Exception as exc:  # noqa: BLE001
        failed += 1
        print(f"cleanup: warehouse files not removed ({type(exc).__name__})", file=out)
    return failed


def cleanup_only(athena, s3, workgroup, database, out=sys.stdout):
    """Remove a database an earlier run left behind (cleanup incomplete)."""
    if not WORKGROUP.fullmatch(workgroup):
        raise ValueError("bad workgroup name")
    if not DATABASE.fullmatch(database):
        raise ValueError("bad CI database name")
    output = athena.get_work_group(WorkGroup=workgroup)["WorkGroup"]["Configuration"][
        "ResultConfiguration"
    ]["OutputLocation"]
    runner = Runner(athena, workgroup)
    failures = cleanup(
        runner,
        s3,
        bucket_of(output),
        database,
        [
            None,
            *fixtures.STAGED,
            "geo_ranges",
            "obs_principal_operation_daily",
            "obs_key_location_daily",
        ],
        out,
        views=detect.CURATED_VIEWS,
    )
    print(f"cleanup of {database}: {failures} failure(s)", file=out)
    return failures


def main():
    import boto3  # noqa: PLC0415 -- host-only; offline tests inject fakes

    workgroup = os.environ.get("RULES_WORKGROUP") or DEFAULT_WORKGROUP
    leftover = os.environ.get("RULES_ATHENA_CLEANUP")
    database = leftover or database_name(datetime.now(UTC), secrets.token_hex(4))
    try:
        if leftover:
            failures = cleanup_only(boto3.client("athena"), boto3.client("s3"), workgroup, database)
        else:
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
