"""Generic crash-and-recovery test harness over real moto AWS services + DuckDB.

Exercises the production handlers (`ingestion.normaliser.handler`, `pipeline.cycle`,
`pipeline.merge`, `pipeline.detect`, `pipeline.alerts`, `pipeline.project`) in the
exact `cycle.asl.json.tftpl` order, allowing faults to be injected after any step
or inside `notify` / `project` before re-running to convergence.
"""

import gzip
import io
import json
import os
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import boto3
import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import sqlglot
from moto import mock_aws

from ingestion.normaliser import handler as normaliser
from pipeline import alerts, cycle, detect, merge, project
from tools import geo_enrichment
from tools import rule_fixtures as fixtures

ROOT = Path(__file__).resolve().parents[1]
REGION = "us-east-1"
STATE_MACHINE_ARN = "arn:aws:states:us-east-1:111111111111:stateMachine:sec-test-cycle"
WORKGROUP = "sec-test-writer"
METRIC_NAMESPACE = "SecurityEventLake/sec-test"

STEPS = (
    "guard",
    "merge",
    "decide",
    "detect",
    "reconcile",
    "assign_alerts",
    "project",
    "notify",
    "mark_success",
)

DUCKDB_TYPES = {
    "string": "VARCHAR",
    "boolean": "BOOLEAN",
    "int": "INTEGER",
    "bigint": "BIGINT",
    "double": "DOUBLE",
    "date": "DATE",
    "timestamp": "TIMESTAMP",
}
PROJECTION_TYPES = {
    "string": "VARCHAR",
    "int": "INTEGER",
    "timestamp": "TIMESTAMP",
    "json": "VARCHAR",
    "array<string>": "VARCHAR[]",
}
BATCH_TYPES = {
    "string": "VARCHAR",
    "int": "INTEGER",
    "timestamp": "VARCHAR",
    "json": "VARCHAR",
    "array<string>": "VARCHAR[]",
}

PROJ_MERGE_RE = re.compile(
    r'MERGE INTO "sec_test_curated"\."(\w+)" t USING .* WHERE batch = \'([0-9a-f]{32})\'\) s'
)


class CrashInjected(BaseException):
    """Raised by the harness to simulate a process/Lambda crash at a kill point."""


def _naive_utc(value):
    if hasattr(value, "tzinfo") and value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def _format_cell(value):
    if value is None:
        return {}
    if isinstance(value, datetime):
        return {"VarCharValue": value.strftime("%Y-%m-%d %H:%M:%S.%f")}
    if isinstance(value, list):
        return {"VarCharValue": json.dumps(value)}
    if isinstance(value, bool):
        return {"VarCharValue": "true" if value else "false"}
    return {"VarCharValue": str(value)}


class _ExecutionAlreadyExists(Exception):
    pass


class _ExecutionDoesNotExist(Exception):
    pass


class _FakeStatesPaginator:
    def __init__(self, states):
        self._states = states

    def paginate(self, *, stateMachineArn, statusFilter):  # noqa: N803
        assert stateMachineArn == STATE_MACHINE_ARN
        rows = [
            {"executionArn": arn}
            for arn, item in self._states.executions.items()
            if item["status"] == statusFilter
        ]
        yield {"executions": rows}


class FakeStates:
    """Minimal Step Functions execution tracker compatible with pipeline.cycle."""

    class exceptions:  # noqa: N801
        ExecutionAlreadyExists = _ExecutionAlreadyExists
        ExecutionDoesNotExist = _ExecutionDoesNotExist

    def __init__(self):
        self.executions = {}

    def start_execution(self, *, stateMachineArn, name, input, started_at):  # noqa: N803, A002
        arn = f"arn:aws:states:{REGION}:111111111111:execution:sec-test-cycle:{name}"
        if arn in self.executions:
            raise _ExecutionAlreadyExists(arn)
        self.executions[arn] = {"executionArn": arn, "status": "RUNNING", "startDate": started_at}
        return {"executionArn": arn, "startDate": started_at}

    def describe_execution(self, *, executionArn):  # noqa: N803
        item = self.executions.get(executionArn)
        if item is None:
            raise _ExecutionDoesNotExist(executionArn)
        return {"status": item["status"], "executionArn": executionArn}

    def get_paginator(self, operation):
        assert operation == "list_executions"
        return _FakeStatesPaginator(self)

    def mark(self, execution_arn, status):
        self.executions[execution_arn]["status"] = status


class _AthenaResultsPaginator:
    def __init__(self, client, page_size=2):
        self._client = client
        self._page_size = page_size

    def paginate(self, *, QueryExecutionId, PaginationConfig=None):  # noqa: N803
        entry = self._client.queries[QueryExecutionId]
        if entry["updated"] is not None:
            yield {
                "UpdateCount": entry["updated"],
                "ResultSet": {"ResultSetMetadata": {"ColumnInfo": []}, "Rows": []},
            }
            return
        meta = {"ColumnInfo": [{"Name": name} for name in entry["columns"]]}
        header = {"Data": [{"VarCharValue": name} for name in entry["columns"]]}
        data = [{"Data": [_format_cell(val) for val in row]} for row in entry["rows"]]
        page_size = (PaginationConfig or {}).get("PageSize", self._page_size)
        first_slice = data[:page_size]
        yield {"ResultSet": {"ResultSetMetadata": meta, "Rows": [header, *first_slice]}}
        for idx in range(page_size, len(data), page_size):
            yield {"ResultSet": {"ResultSetMetadata": meta, "Rows": data[idx : idx + page_size]}}


class _ListQueryExecutionsPaginator:
    def __init__(self, client):
        self._client = client

    def paginate(self, *, WorkGroup, PaginationConfig=None):  # noqa: N803
        page_size = (PaginationConfig or {}).get("PageSize", 50)
        ids = [
            qid
            for qid in reversed(self._client.order)
            if self._client.queries[qid]["workgroup"] == WorkGroup
        ]
        for idx in range(0, max(1, len(ids)), page_size):
            yield {"QueryExecutionIds": ids[idx : idx + page_size]}


class DuckDBAthenaClient:
    """Boto3-shaped Athena client executing transpiled Trino SQL on DuckDB."""

    def __init__(self, s3, platform_bucket, now_fn):
        self._s3 = s3
        self._platform_bucket = platform_bucket
        self._now = now_fn
        self._seq = 0
        self.queries = {}
        self.order = []
        self.con = duckdb.connect()
        self._init_schemas()

    def _init_schemas(self):
        for schema in ("sec_test_landing", "sec_test_staged", "sec_test_curated", "sec_test_ops"):
            self.con.execute(f'CREATE SCHEMA "{schema}"')
        for name, cols in fixtures.SCHEMAS.items():
            landing_cols = (
                ", ".join(f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in cols)
                + ', arrival_date VARCHAR, arrival_hour VARCHAR, "$path" VARCHAR'
            )
            staged_cols = (
                ", ".join(f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in cols)
                + ', "_staged_at" TIMESTAMP'
            )
            self.con.execute(f'CREATE TABLE "sec_test_landing"."{name}" ({landing_cols})')
            self.con.execute(f'CREATE TABLE "sec_test_staged"."{name}" ({staged_cols})')
        self.con.execute(
            'CREATE TABLE "sec_test_landing"."receipts" ('
            "arrival_date VARCHAR, arrival_hour VARCHAR, object_hash VARCHAR, "
            'source_file VARCHAR, "_run_id" VARCHAR, "_ingested_at" TIMESTAMP, '
            "rows_per_table MAP(VARCHAR, INTEGER))"
        )
        self.con.execute(
            'CREATE TABLE "sec_test_ops"."run_log" ('
            "run_id VARCHAR, job VARCHAR, step VARCHAR, status VARCHAR, "
            "started_at TIMESTAMP, finished_at TIMESTAMP, window_start TIMESTAMP, "
            "window_end TIMESTAMP, rows_in INTEGER, rows_out INTEGER, "
            "bytes_scanned BIGINT, duration_ms INTEGER, error VARCHAR)"
        )
        for kind, spec in project.TABLES.items():
            pcols = ", ".join(
                f'"{c["name"]}" {PROJECTION_TYPES[c["type"]]}' for c in spec["columns"]
            )
            bcols = (
                ", ".join(f'"{c["name"]}" {BATCH_TYPES[c["type"]]}' for c in spec["columns"])
                + ", batch VARCHAR"
            )
            self.con.execute(f'CREATE TABLE "sec_test_curated"."{kind}" ({pcols})')
            self.con.execute(f'CREATE TABLE "sec_test_curated"."{kind}_batch" ({bcols})')
        geo_cols = ", ".join(
            f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in fixtures.GEO_RANGES_COLUMNS
        )
        self.con.execute(f'CREATE TABLE "sec_test_curated"."geo_ranges" ({geo_cols})')
        obs_cols = ", ".join(
            f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}'
            for c in fixtures.OBS_PRINCIPAL_OPERATION_DAILY_COLUMNS
        )
        self.con.execute(
            f'CREATE TABLE "sec_test_curated"."obs_principal_operation_daily" ({obs_cols})'
        )
        obs_key_cols = ", ".join(
            f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}'
            for c in fixtures.OBS_KEY_LOCATION_DAILY_COLUMNS
        )
        self.con.execute(
            f'CREATE TABLE "sec_test_curated"."obs_key_location_daily" ({obs_key_cols})'
        )
        for view_name in detect.CURATED_VIEWS:
            view_sql = sqlglot.transpile(
                geo_enrichment.render_view_sql(
                    view_name, staged_db="sec_test_staged", curated_db="sec_test_curated"
                ),
                read="trino",
                write="duckdb",
            )[0]
            self.con.execute(
                f'CREATE OR REPLACE VIEW "sec_test_curated"."{view_name}" AS {view_sql}'
            )

    def sync_landing(self):
        """Load landing Parquet files and receipts from moto S3 into DuckDB."""
        for tbl in (*fixtures.SCHEMAS, "receipts"):
            self.con.execute(f'DELETE FROM "sec_test_landing"."{tbl}"')  # noqa: S608

        paginator = self._s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket="sec-test-landing", Prefix="landing/"):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                parts = key.split("/")
                if len(parts) < 5:
                    continue
                table_name = parts[1]
                arrival_date = parts[2].split("=", 1)[1]
                arrival_hour = parts[3].split("=", 1)[1]
                body = self._s3.get_object(Bucket="sec-test-landing", Key=key)["Body"].read()
                if table_name == "_receipts" and key.endswith(".json"):
                    receipt = json.loads(body.decode("utf-8"))
                    ingested = _naive_utc(
                        datetime.fromisoformat(receipt["_ingested_at"].replace("Z", "+00:00"))
                    )
                    self.con.execute(
                        'INSERT INTO "sec_test_landing"."receipts" VALUES (?, ?, ?, ?, ?, ?, ?)',
                        [
                            arrival_date,
                            arrival_hour,
                            receipt["object_hash"],
                            receipt["source_file"],
                            receipt["_run_id"],
                            ingested,
                            {k: int(v) for k, v in receipt["rows_per_table"].items()},
                        ],
                    )
                elif table_name in fixtures.SCHEMAS and key.endswith(".parquet"):
                    arrow_tbl = pq.read_table(io.BytesIO(body))
                    n = arrow_tbl.num_rows
                    arrow_tbl = (
                        arrow_tbl.append_column("arrival_date", pa.array([arrival_date] * n))
                        .append_column("arrival_hour", pa.array([arrival_hour] * n))
                        .append_column("$path", pa.array([f"s3://sec-test-landing/{key}"] * n))
                    )
                    self.con.register("_tmp_landing_batch", arrow_tbl)
                    self.con.execute(
                        f'INSERT INTO "sec_test_landing"."{table_name}" '  # noqa: S608
                        "SELECT * FROM _tmp_landing_batch"
                    )
                    self.con.unregister("_tmp_landing_batch")

    def _sync_projection_batch(self, kind, batch):
        key = f"projection/{kind}/batch={batch}/rows.json"
        body = self._s3.get_object(Bucket=self._platform_bucket, Key=key)["Body"].read().decode()
        spec = project.TABLES[kind]
        col_names = [c["name"] for c in spec["columns"]]
        self.con.execute(
            f'DELETE FROM "sec_test_curated"."{kind}_batch" WHERE batch = ?',  # noqa: S608
            [batch],
        )
        placeholders = ", ".join("?" for _ in range(len(col_names) + 1))
        for line in body.splitlines():
            row_dict = json.loads(line)
            vals = [row_dict.get(col) for col in col_names] + [batch]
            self.con.execute(
                f'INSERT INTO "sec_test_curated"."{kind}_batch" VALUES ({placeholders})',  # noqa: S608
                vals,
            )

    def inject_orphan(self, submitted_at, *, workgroup=WORKGROUP, query="SELECT 1"):
        self._seq += 1
        qid = f"orphan-{self._seq:06d}"
        self.queries[qid] = {
            "id": qid,
            "workgroup": workgroup,
            "query": query,
            "state": "RUNNING",
            "submitted_at": submitted_at,
            "columns": [],
            "rows": [],
            "updated": None,
        }
        self.order.append(qid)
        return qid

    def start_query_execution(self, *, QueryString, WorkGroup, **kwargs):  # noqa: N803
        if "sec_test_landing" in QueryString:
            self.sync_landing()
        proj_match = PROJ_MERGE_RE.match(QueryString)
        if proj_match:
            self._sync_projection_batch(proj_match.group(1), proj_match.group(2))

        self._seq += 1
        qid = f"q-{self._seq:06d}"
        duck_sql = sqlglot.transpile(QueryString, read="trino", write="duckdb")[0]
        cur = self.con.execute(duck_sql)
        upper = QueryString.lstrip().upper()
        columns, rows, updated = [], [], None
        if cur.description and not upper.startswith(("MERGE INTO", "INSERT INTO")):
            columns = [col[0] for col in cur.description]
            rows = cur.fetchall()
        elif upper.startswith("MERGE INTO"):
            fetched = cur.fetchone()
            updated = int(fetched[0]) if fetched and fetched[0] is not None else 0
        elif upper.startswith("INSERT INTO"):
            updated = 1

        self.queries[qid] = {
            "id": qid,
            "workgroup": WorkGroup,
            "query": QueryString,
            "state": "SUCCEEDED",
            "submitted_at": self._now(),
            "columns": columns,
            "rows": rows,
            "updated": updated,
        }
        self.order.append(qid)
        return {"QueryExecutionId": qid}

    def get_query_execution(self, *, QueryExecutionId):  # noqa: N803
        entry = self.queries[QueryExecutionId]
        return {
            "QueryExecution": {
                "QueryExecutionId": QueryExecutionId,
                "Query": entry["query"],
                "WorkGroup": entry["workgroup"],
                "Status": {
                    "State": entry["state"],
                    "SubmissionDateTime": entry["submitted_at"],
                },
                "Statistics": {"DataScannedInBytes": 0},
            }
        }

    def batch_get_query_execution(self, *, QueryExecutionIds):  # noqa: N803
        return {
            "QueryExecutions": [
                self.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
                for qid in QueryExecutionIds
            ]
        }

    def stop_query_execution(self, *, QueryExecutionId):  # noqa: N803
        entry = self.queries[QueryExecutionId]
        if entry["state"] in {"QUEUED", "RUNNING"}:
            entry["state"] = "CANCELLED"
        return {}

    def get_paginator(self, operation):
        if operation == "get_query_results":
            return _AthenaResultsPaginator(self)
        if operation == "list_query_executions":
            return _ListQueryExecutionsPaginator(self)
        raise ValueError(f"Unsupported Athena paginator: {operation}")


class CrashWorld:
    """Self-contained moto + DuckDB environment for crash-and-recovery testing."""

    def __init__(self, base_time=datetime(2026, 12, 14, 20, 0, 0, tzinfo=UTC)):
        self._mock = mock_aws()
        self.clock_now = base_time
        self.rules = fixtures.load_rules()
        self.seq = 0

    def __enter__(self):
        self._mock.start()
        self.s3 = boto3.client("s3", region_name=REGION)
        self.sqs = boto3.client("sqs", region_name=REGION)
        self.sns = boto3.client("sns", region_name=REGION)
        self.cw = boto3.client("cloudwatch", region_name=REGION)
        self.kms = boto3.client("kms", region_name=REGION)
        self.ddb = boto3.resource("dynamodb", region_name=REGION)

        self.kms_key_arn = self.kms.create_key(Description="test lake key")["KeyMetadata"]["Arn"]
        for bucket in ("sec-test-raw", "sec-test-landing", "sec-test-platform"):
            self.s3.create_bucket(Bucket=bucket)

        self.ops_topic_arn = self.sns.create_topic(Name="sec-test-ops")["TopicArn"]
        self.alerts_topic_arn = self.sns.create_topic(Name="sec-test-alerts")["TopicArn"]
        self.alerts_queue_url = self.sqs.create_queue(QueueName="sec-test-alerts-inbox")["QueueUrl"]
        queue_arn = self.sqs.get_queue_attributes(
            QueueUrl=self.alerts_queue_url, AttributeNames=["QueueArn"]
        )["Attributes"]["QueueArn"]
        self.sns.subscribe(
            TopicArn=self.alerts_topic_arn,
            Protocol="sqs",
            Endpoint=queue_arn,
            Attributes={"RawMessageDelivery": "true"},
        )

        self.state = self.ddb.create_table(
            TableName="sec-test-state",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[
                {"AttributeName": "PK", "KeyType": "HASH"},
                {"AttributeName": "SK", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "PK", "AttributeType": "S"},
                {"AttributeName": "SK", "AttributeType": "S"},
                {"AttributeName": "assign_pending", "AttributeType": "S"},
                {"AttributeName": "notify_pending", "AttributeType": "S"},
                {"AttributeName": "notify_since", "AttributeType": "S"},
                {"AttributeName": "project_pending", "AttributeType": "S"},
                {"AttributeName": "updated_at", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "assign_pending",
                    "KeySchema": [
                        {"AttributeName": "assign_pending", "KeyType": "HASH"},
                        {"AttributeName": "SK", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                },
                {
                    "IndexName": "notify_pending",
                    "KeySchema": [
                        {"AttributeName": "notify_pending", "KeyType": "HASH"},
                        {"AttributeName": "notify_since", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                },
                {
                    "IndexName": "project_pending",
                    "KeySchema": [
                        {"AttributeName": "project_pending", "KeyType": "HASH"},
                        {"AttributeName": "updated_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                },
            ],
        )

        self.states = FakeStates()
        self.athena_client = DuckDBAthenaClient(self.s3, "sec-test-platform", self.now)
        self.athena = merge.Athena(
            self.athena_client, WORKGROUP, lambda: 300_000, sleep=lambda _: None
        )

        self.cycle_cfg = cycle.Config(
            state_machine_arn=STATE_MACHINE_ARN,
            workgroup=WORKGROUP,
            run_log_table="sec_test_ops.run_log",
            orphan_age_seconds=360,
            fence_lookback_seconds=7200,
            metric_namespace=METRIC_NAMESPACE,
        )
        self.merge_cfg = merge.Config(
            workgroup=WORKGROUP,
            landing_db="sec_test_landing",
            staged_db="sec_test_staged",
            run_log_table="sec_test_ops.run_log",
            ops_topic_arn=self.ops_topic_arn,
            read_settle_seconds=60,
            initial_start="2026-12-13T00:00:00Z",
        )
        self.detect_cfg = detect.Config(
            workgroup=WORKGROUP,
            staged_db="sec_test_staged",
            ops_topic_arn=self.ops_topic_arn,
            horizon_hours=24,
            curated_db="sec_test_curated",
        )
        self.project_cfg = project.Config(
            workgroup=WORKGROUP,
            curated_db="sec_test_curated",
            run_log_table="sec_test_ops.run_log",
            ops_topic_arn=self.ops_topic_arn,
            bucket="sec-test-platform",
            kms_key_arn=self.kms_key_arn,
        )
        return self

    def __exit__(self, exc_type, exc, tb):
        self._mock.stop()

    def now(self):
        return self.clock_now

    def advance(self, seconds):
        self.clock_now += timedelta(seconds=seconds)
        return self.clock_now

    def ingest_records(self, records, *, arrival_time=None, key_suffix="batch"):
        t = (arrival_time or self.clock_now).astimezone(UTC)
        self.seq += 1
        key = (
            f"cloudtrail/AWSLogs/o-exampleorg1/111111111111/CloudTrail/{REGION}/"
            f"{t:%Y/%m/%d}/{key_suffix}-{self.seq}.json.gz"
        )
        body = gzip.compress(json.dumps({"Records": records}).encode("utf-8"), mtime=0)
        put = self.s3.put_object(Bucket="sec-test-raw", Key=key, Body=body)
        etag = put["ETag"].strip('"')
        sqs_event = {
            "Records": [
                {
                    "messageId": f"msg-{self.seq}",
                    "body": json.dumps(
                        {
                            "detail": {
                                "bucket": {"name": "sec-test-raw"},
                                "object": {"key": key, "etag": etag},
                            }
                        }
                    ),
                }
            ]
        }
        with patch.dict(os.environ, {"DATA_ORIGIN": "capture", "NORMALISER_VERSION": "test"}):
            result = normaliser.process_batch(
                sqs_event,
                s3=self.s3,
                landing_bucket="sec-test-landing",
                now=lambda: t,
                run_id=f"norm-{self.seq}",
            )
        assert result == {"batchItemFailures": []}
        return key

    def run_cycle(self, *, slot=None, kill_after=None, before_step=None):
        """Run one cycle in exact cycle.asl.json.tftpl order; kill after `kill_after` if set."""
        slot_dt = (slot or self.clock_now).astimezone(UTC).replace(second=0, microsecond=0)
        self.seq += 1
        exec_name = f"exec-{self.seq:04d}-{slot_dt:%Y%m%dT%H%MZ}"
        started = self.states.start_execution(
            stateMachineArn=STATE_MACHINE_ARN,
            name=exec_name,
            input=json.dumps({"slot": merge.iso(slot_dt), "trigger": "manual"}),
            started_at=self.clock_now,
        )
        execution_arn = started["executionArn"]
        base_event = {
            "slot": merge.iso(slot_dt),
            "execution_arn": execution_arn,
            "started_at": merge.iso(self.clock_now),
        }

        def maybe_kill(step):
            if kill_after == step:
                self.states.mark(execution_arn, "FAILED")
                raise CrashInjected(f"killed after {step}")

        def run_step(step, fn):
            if before_step:
                before_step(step)
            res = fn()
            maybe_kill(step)
            return res

        try:
            guard_res = run_step(
                "guard",
                lambda: cycle.guard(
                    base_event,
                    config=self.cycle_cfg,
                    states=self.states,
                    athena=self.athena,
                    state=self.state,
                    now=self.now,
                    remaining_ms=lambda: 300_000,
                ),
            )
            if not guard_res["proceed"]:
                self.states.mark(execution_arn, "SUCCEEDED")
                return {"status": "busy", "guard": guard_res}

            merge_res = run_step(
                "merge",
                lambda: merge.run_merge(
                    {},
                    config=self.merge_cfg,
                    athena=self.athena,
                    state=self.state,
                    sns=self.sns,
                    now=self.now,
                    run_id=execution_arn,
                ),
            )
            decision = run_step(
                "decide",
                lambda: cycle.decide(base_event | {"guard": guard_res, "merge": merge_res}),
            )
            if not decision["skip"]:
                detect_res = run_step(
                    "detect",
                    lambda: detect.detect(
                        base_event,
                        config=self.detect_cfg,
                        rules=self.rules,
                        athena=self.athena_client,
                        state=self.state,
                        sns=self.sns,
                        remaining_ms=lambda: 300_000,
                    ),
                )
                run_step(
                    "reconcile",
                    lambda: detect.reconcile(
                        base_event | {"detect": detect_res},
                        config=self.detect_cfg,
                        rules=self.rules,
                        athena=self.athena_client,
                        state=self.state,
                        now=self.now,
                    ),
                )
            run_step(
                "assign_alerts",
                lambda: alerts.assign_alerts(
                    base_event, rules=self.rules, state=self.state, now=self.now
                ),
            )
            run_step(
                "project",
                lambda: project.project(
                    base_event,
                    config=self.project_cfg,
                    state=self.state,
                    athena=self.athena,
                    s3=self.s3,
                    sns=self.sns,
                    now=self.now,
                    run_id=execution_arn,
                ),
            )
            run_step(
                "notify",
                lambda: alerts.notify(
                    base_event,
                    state=self.state,
                    sns=self.sns,
                    topic_arn=self.alerts_topic_arn,
                    cloudwatch=self.cw,
                    namespace=METRIC_NAMESPACE,
                    now=self.now,
                ),
            )
            run_step(
                "mark_success",
                lambda: cycle.mark_success(
                    base_event | {"merge": merge_res, "decision": decision},
                    config=self.cycle_cfg,
                    athena=self.athena,
                    state=self.state,
                    cloudwatch=self.cw,
                    now=self.now,
                ),
            )
            self.states.mark(execution_arn, "SUCCEEDED")
            return {"status": "succeeded", "merge": merge_res, "decision": decision}
        except BaseException:
            self.states.mark(execution_arn, "FAILED")
            raise

    def run_until_settled(self, *, max_cycles=5, step_seconds=300):
        """Advance and run cycles until no pending flags remain and the final cycle succeeded."""
        for _ in range(max_cycles):
            self.advance(step_seconds)
            res = self.run_cycle()
            if not self.pending_flags():
                assert res["status"] == "succeeded", f"expected succeeded cycle, got {res}"
                return res
        raise AssertionError(f"State did not settle within {max_cycles} cycles")

    def pending_flags(self):
        return {
            index: alerts.index_keys(self.state, index, "1")
            for index in ("assign_pending", "notify_pending", "project_pending")
            if alerts.index_keys(self.state, index, "1")
        }

    def drain_notifications(self):
        """Read every delivered SNS notification from the subscribed SQS inbox."""
        messages = []
        while True:
            resp = self.sqs.receive_message(
                QueueUrl=self.alerts_queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=0
            )
            batch = resp.get("Messages", [])
            if not batch:
                break
            for msg in batch:
                messages.append(json.loads(msg["Body"]))
                self.sqs.delete_message(
                    QueueUrl=self.alerts_queue_url, ReceiptHandle=msg["ReceiptHandle"]
                )
        return messages

    def scan_state(self):
        items, start_key = [], None
        while True:
            kwargs = {"ConsistentRead": True}
            if start_key:
                kwargs["ExclusiveStartKey"] = start_key
            page = self.state.scan(**kwargs)
            items.extend(cycle.plain(item) for item in page.get("Items", []))
            start_key = page.get("LastEvaluatedKey")
            if not start_key:
                return items

    def snapshot(self):
        """Canonical state snapshot across DynamoDB and DuckDB curated projections."""
        items = self.scan_state()
        occurrences = {}
        alerts_map = {}
        members = set()
        registries = set()
        raw_state = {}
        for item in items:
            pk, sk = item["PK"], item["SK"]
            if pk == "STATE" and sk == "STATE":
                raw_state = item
            elif pk.startswith("OCC#") and not pk.endswith("#ID"):
                assert "assign_pending" not in item
                assert "project_pending" not in item
                occurrences[(pk, sk)] = {
                    k: v
                    for k, v in item.items()
                    if k
                    not in {
                        "created_at",
                        "updated_at",
                        "last_produced_slot",
                        "condition_staged_at",
                    }
                }
            elif pk.startswith("ALERT#") and sk == "ALERT":
                assert "notify_pending" not in item
                assert "project_pending" not in item
                alerts_map[pk] = {
                    k: v
                    for k, v in item.items()
                    if k not in {"created_at", "updated_at", "notified_at", "notify_since"}
                }
            elif pk.startswith("ALERT#") and sk.startswith("MEMBER#"):
                members.add((pk, sk))
            elif pk.startswith("DEDUP#") and sk.startswith("OPEN#"):
                registries.add((pk, sk))

        curated_detections = self._curated_rows(
            "detections",
            exclude={
                "created_at",
                "updated_at",
                "revision",
                "condition_staged_at",
                "last_produced_slot",
            },
            order_by="occurrence_id",
        )
        curated_alerts = self._curated_rows(
            "alerts",
            exclude={"created_at", "updated_at", "notified_at", "revision"},
            order_by="alert_id",
        )
        required_markers = (
            "last_started_at",
            "last_success_at",
            "last_success_staged_at",
            "last_full_eval_at",
            "merged_through",
            "projected_through",
        )
        parsed = {k: merge.parse_time(raw_state[k]) for k in required_markers if k in raw_state}
        state_norm = {
            "claim_released": "active_execution" not in raw_state,
            "markers_present": all(k in raw_state for k in required_markers),
            "success_covers_started": (
                "last_success_at" in parsed
                and "last_started_at" in parsed
                and parsed["last_success_at"] >= parsed["last_started_at"]
            ),
            "merged_covers_started": (
                "merged_through" in parsed
                and "last_started_at" in parsed
                and parsed["merged_through"] >= parsed["last_started_at"]
            ),
            "projected_covers_full_eval": (
                "projected_through" in parsed
                and "last_full_eval_at" in parsed
                and parsed["projected_through"] >= parsed["last_full_eval_at"]
            ),
            "projected_at_slot": (
                "projected_through" in parsed
                and "last_started_at" in parsed
                and parsed["projected_through"] >= parsed["last_started_at"]
            ),
        }
        return {
            "occurrences": occurrences,
            "alerts": alerts_map,
            "members": members,
            "registries": registries,
            "curated_detections": curated_detections,
            "curated_alerts": curated_alerts,
            "state": state_norm,
        }

    def _curated_rows(self, kind, *, exclude, order_by):
        cols = [c["name"] for c in project.TABLES[kind]["columns"]]
        cur = self.athena_client.con.execute(
            f'SELECT {", ".join(f"{c}" for c in cols)} FROM "sec_test_curated"."{kind}" '  # noqa: S608
            f'ORDER BY "{order_by}"'
        )
        rows = []
        for raw in cur.fetchall():
            row = {}
            for col, val in zip(cols, raw, strict=True):
                if col in exclude:
                    continue
                row[col] = (
                    val.strftime("%Y-%m-%d %H:%M:%S.%f") if isinstance(val, datetime) else val
                )
            rows.append(row)
        return rows


def _notification_signature(note):
    return json.dumps(note, sort_keys=True)


def assert_converged(
    baseline_snap,
    baseline_notes,
    recovered_snap,
    recovered_notes,
    *,
    allowed_duplicates=0,
):
    """Assert identical state, occurrences, alerts, aggregates, projections, and bounded alerts."""
    assert all(baseline_snap["state"].values()), (
        f"baseline STATE unhealthy: {baseline_snap['state']}"
    )
    for key in (
        "occurrences",
        "alerts",
        "members",
        "registries",
        "curated_detections",
        "curated_alerts",
        "state",
    ):
        assert recovered_snap[key] == baseline_snap[key], f"mismatch in {key}"

    expected_counts = Counter(_notification_signature(n) for n in baseline_notes)
    actual_counts = Counter(_notification_signature(n) for n in recovered_notes)
    assert set(actual_counts) == set(expected_counts), (
        f"notification payload mismatch: expected={sorted(expected_counts)} "
        f"actual={sorted(actual_counts)}"
    )
    for sig, exp_n in expected_counts.items():
        assert actual_counts[sig] >= exp_n, f"missing notification for {sig}"
    extra = sum(actual_counts[sig] - exp_n for sig, exp_n in expected_counts.items())
    assert extra <= allowed_duplicates, (
        f"too many duplicate notifications: extra={extra} allowed={allowed_duplicates}"
    )


def fault_after_sns_publish(world):
    """Wrap world.sns.publish so Notify publishes once, then crashes before mark_sent."""
    original_publish = world.sns.publish
    fired = {"done": False}

    def fail_after_publish(*args, **kwargs):
        res = original_publish(*args, **kwargs)
        if kwargs.get("TopicArn") == world.alerts_topic_arn and not fired["done"]:
            fired["done"] = True
            raise CrashInjected("crash right after SNS publish before mark_sent")
        return res

    return patch.object(world.sns, "publish", side_effect=fail_after_publish)


def fault_after_project_merge(world):
    """Wrap world.athena.execute so Project MERGE runs, then crash before clearing flags."""
    original_execute = world.athena.execute
    fired = {"done": False}

    def fail_after_merge(statement, **kwargs):
        res = original_execute(statement, **kwargs)
        if PROJ_MERGE_RE.match(statement) and not fired["done"]:
            fired["done"] = True
            raise CrashInjected("crash right after Project MERGE before clearing project_pending")
        return res

    return patch.object(world.athena, "execute", side_effect=fail_after_merge)
