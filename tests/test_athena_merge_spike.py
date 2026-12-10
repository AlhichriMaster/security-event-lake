"""Offline proof for the host-run spike; no AWS process is ever launched here."""

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from tools.spikes.athena_merge import fixtures
from tools.spikes.athena_merge import run as runner

BUCKET = "example-platform-bucket"
ACCOUNT = "123456" + "789012"


def io_plan():
    # Shape from https://trino.io/docs/current/sql/explain.html#explain-type-io,
    # with the engine-v3 constraint wrapper specified in fix request F1.
    def interval(low, high, bound="EXACTLY"):
        return {"low": {"value": low, "bound": "EXACTLY"}, "high": {"value": high, "bound": bound}}

    return {
        "inputTableColumnInfos": [
            {
                "table": {
                    "catalog": "awsdatacatalog",
                    "schemaTable": {"schema": runner.DATABASE, "table": "landing"},
                },
                "constraint": {
                    "none": False,
                    "columnConstraints": [
                        {
                            "columnName": "arrival_date",
                            "type": "varchar",
                            "domain": {
                                "nullsAllowed": False,
                                "ranges": [interval("2026-01-01", "2026-01-02")],
                            },
                        },
                        {
                            "columnName": "arrival_hour",
                            "type": "varchar",
                            "domain": {
                                "nullsAllowed": False,
                                "ranges": [interval("00", "02", "BELOW"), interval("22", "23")],
                            },
                        },
                    ],
                },
            }
        ],
    }


def test_deterministic_parquet_and_expectations(tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    expected = fixtures.generate(first)
    assert fixtures.generate(second) == expected
    first_files = {
        path.relative_to(first): path.read_bytes() for path in first.rglob("*") if path.is_file()
    }
    second_files = {
        path.relative_to(second): path.read_bytes() for path in second.rglob("*") if path.is_file()
    }
    assert first_files == second_files
    files = list(first.rglob("*.parquet"))
    assert len(files) == 8
    assert len({path.parent.name for path in files}) == 5
    assert len({path.parent.parent.name for path in files}) == 2
    for path in files:
        table = pq.ParquetFile(path).read()
        assert table.schema.field("event_time").type == pa.timestamp("us")
        assert table.column_names == [*fixtures.COLUMNS, "_source_file", "event_time_us"]
    assert expected["initial_count"] == 12
    assert expected["final_count"] == 13
    assert expected["new_keys"] == ["k"]
    assert expected["threshold_crossings"] == [["c"], ["d"]]
    assert not any(row[0].startswith("outside-") for row in expected["final_snapshot"])
    # Old rows, including provenance and staging time, stay byte-for-byte equivalent.
    assert [row for row in expected["final_snapshot"] if row[0] != "k"] == expected[
        "initial_snapshot"
    ]


def test_cross_midnight_window_and_scan_expectations(tmp_path):
    expected = fixtures.generate(tmp_path)
    # Hand counted: 3 + 3 + 2 + 3 + 7 one-character keys inside the window.
    assert expected["scan_window"] == [["18"]]
    assert expected["scan_all"] == [[str(18 + 2 * (1 + 512 * len("outside-0000")))]]
    assert fixtures.in_window("2026-01-01", "22", fixtures.INITIAL_WINDOW)
    assert fixtures.in_window("2026-01-02", "01", fixtures.INITIAL_WINDOW)
    assert not fixtures.in_window("2026-01-01", "21", fixtures.INITIAL_WINDOW)
    assert not fixtures.in_window("2026-01-02", "02", fixtures.INITIAL_WINDOW)
    assert fixtures.in_window("2026-01-02", "02", fixtures.LATE_WINDOW)
    assert not fixtures.in_window("2026-01-02", "03", fixtures.LATE_WINDOW)
    predicate = (
        "(arrival_date = '2026-01-01' AND arrival_hour >= '22') OR "
        "(arrival_date = '2026-01-02' AND arrival_hour < '02')"
    )
    values = {
        "database": runner.DATABASE,
        **fixtures.INITIAL_WINDOW,
        "staged_at": fixtures.INITIAL_STAGE,
    }
    for filename in ("04_merge.sql", "07_scan_window.sql", "09_explain.sql"):
        assert f"WHERE {predicate}" in runner.render_sql(filename, values)
    initial = {row[0]: row for row in expected["initial_snapshot"]}
    assert "arrival_date=2026-01-01/arrival_hour=23" in initial["c"][6]
    assert "arrival_date=2026-01-02/arrival_hour=01" in initial["g"][6]


def test_hand_checked_windows_with_peers_boundary_and_gap():
    rows = [
        fixtures.event("a", 0),
        fixtures.event("b", 0, operation="ListRoles"),
        fixtures.event("c", 5, operation="GetUser"),
        fixtures.event("d", 11),
        fixtures.event("other", 5, principal="bob"),
    ]
    assert fixtures.window_counts(rows, 5) == {"a": 2, "b": 2, "c": 3, "d": 1, "other": 1}
    # One microsecond outside the boundary must exclude both peers at minute zero.
    rows[2]["event_time"] = rows[2]["event_time"].replace(microsecond=1)
    assert fixtures.window_counts(rows, 5)["c"] == 1


def test_hand_checked_distinct_ten_minute_boundary():
    rows = [
        fixtures.event("a", 0),
        fixtures.event("b", 0, operation="ListRoles"),
        fixtures.event("c", 10, operation="GetUser"),
        fixtures.event("d", 10, second=1),
    ]
    assert fixtures.window_counts(rows, 10, "principal_key", True) == {
        "a": 2,
        "b": 2,
        "c": 3,
        "d": 2,
    }


def test_hand_checked_crossings_tie_order_and_reset():
    rows = [
        fixtures.event("z", 0),
        fixtures.event("a", 0),
        fixtures.event("b", 5),
        fixtures.event("c", 11),
        fixtures.event("e", 12),
        fixtures.event("d", 12),
    ]
    counts = fixtures.window_counts(rows, 5)
    assert fixtures.threshold_crossings(rows, counts, 3) == ["b", "d"]
    assert fixtures.threshold_crossings(rows, counts, 2) == ["a", "d"]


def test_sql_substitution_and_required_projection_literals():
    values = {
        "bucket": BUCKET,
        "prefix": runner.PREFIX,
        "database": runner.DATABASE,
        **fixtures.INITIAL_WINDOW,
        "staged_at": fixtures.INITIAL_STAGE,
        "threshold": 3,
        "precision_table": "landing",
        "precision_uid": "m",
        "precision_predicate": "TRUE",
    }
    for path in (runner.HERE / "sql").glob("*.sql"):
        sql = runner.render_sql(path.name, values)
        if path.name in {"02_landing.sql", "14_landing_us.sql"}:
            for token in runner.PROJECTION_TOKENS:
                assert token in sql
                sql = sql.replace(token, "")
        assert "${" not in sql
        assert "$${" not in sql
    with pytest.raises(KeyError):
        runner.render_sql("04_merge.sql", {})
    with pytest.raises(ValueError, match="placeholder"):
        runner.render_sql("01_database.sql", {"database": "${unexpected}"})


def test_explain_requires_actual_bounded_partition_domains():
    plan = io_plan()
    assert runner.partition_constraint([[json.dumps(plan)]])
    assert not runner.partition_constraint(
        [["arrival_date = '2026-01-02' AND arrival_hour < '02'"]]
    )
    constraints = plan["inputTableColumnInfos"][0]["constraint"]["columnConstraints"]
    constraints[1]["domain"]["ranges"][0]["high"]["value"] = "03"
    assert not runner.partition_constraint([[json.dumps(plan)]])
    constraints.pop()
    assert not runner.partition_constraint([[json.dumps(plan)]])


def test_explain_open_ended_hour_ranges():
    plan = io_plan()
    ranges = plan["inputTableColumnInfos"][0]["constraint"]["columnConstraints"][1]["domain"][
        "ranges"
    ]
    ranges[0]["low"] = {"bound": "ABOVE"}
    ranges[1]["high"] = {"bound": "BELOW"}
    assert runner.partition_constraint([[json.dumps(plan)]])
    ranges[0]["low"]["bound"] = "BELOW"
    assert not runner.partition_constraint([[json.dumps(plan)]])
    ranges[0]["low"]["bound"] = "ABOVE"
    ranges[1]["high"]["bound"] = "ABOVE"
    assert not runner.partition_constraint([[json.dumps(plan)]])


def test_explain_split_across_rows_and_cells_with_header():
    lines = json.dumps(io_plan(), indent=2).splitlines()
    rows = [[None, "Query Plan"], [], [None]]
    rows.extend(
        [lines[index], None, *lines[index + 1 : index + 2]] for index in range(0, len(lines), 2)
    )
    assert runner.partition_constraint(rows)
    assert not runner.partition_constraint([[None, "Query Plan"], [None]])


class FakeAWS:
    """Scripted service responses for transport/orchestration tests, not a SQL evaluator."""

    def __init__(self, expected=None, distinct_error=None):
        self.expected = expected
        self.distinct_error = distinct_error
        self.calls = []
        self.queries = {}
        self.merges = 0
        self.fail_sql = None
        self.bad_snapshot = False
        self.command_error = None
        self.drop_error = None
        self.prefix_exists = False
        self.database_exists = False
        self.variant_error = None
        self.precision_values = {}
        self.explain_plan = io_plan()

    def __call__(self, command, **kwargs):
        assert kwargs.get("capture_output") and kwargs.get("text")
        self.calls.append(command)
        if command[0] == sys.executable:
            assert command[1] == str(runner.HERE / "fixtures.py")
            fixtures.generate(Path(command[2]))
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        assert command[:4] == ["aws", "--region", "us-east-1", "--no-cli-pager"]
        assert "env" not in kwargs  # Inherit AWS_PROFILE.
        assert not kwargs.get("shell")
        if self.command_error:
            return SimpleNamespace(returncode=1, stdout="", stderr=self.command_error)
        args = command[4:]
        result = {}
        if args[:2] == ["sts", "get-caller-identity"]:
            assert args == ["sts", "get-caller-identity", "--query", "Account", "--output", "text"]
            return SimpleNamespace(returncode=0, stdout=ACCOUNT + "\n", stderr="")
        if args[:2] == ["s3api", "list-objects-v2"]:
            result = {"Contents": [{"Key": "orphan"}]} if self.prefix_exists else {}
        elif args[:2] == ["athena", "list-databases"]:
            result = {"DatabaseList": [{"Name": runner.DATABASE}] if self.database_exists else []}
        elif args[:2] == ["athena", "start-query-execution"]:
            sql = args[args.index("--query-string") + 1]
            query_id = f"query-{len(self.queries)}"
            self.queries[query_id] = sql
            if sql.startswith(f"MERGE INTO {runner.DATABASE}.target AS"):
                self.merges += 1
            result = {"QueryExecutionId": query_id}
        elif args[:2] == ["athena", "get-query-execution"]:
            sql = self.queries[args[args.index("--query-execution-id") + 1]]
            error = self.distinct_error if "count(DISTINCT" in sql else None
            if "landing_us" in sql and not sql.startswith("DROP"):
                error = self.variant_error
            if sql.startswith("DROP"):
                error = self.drop_error
            error = "Access denied" if self.fail_sql and self.fail_sql in sql else error
            result = {
                "QueryExecution": {
                    "Status": {
                        "State": "FAILED" if error else "SUCCEEDED",
                        "StateChangeReason": error,
                    },
                    "Statistics": {
                        "DataScannedInBytes": 100 if "WHERE (arrival_date" in sql else 1000,
                        "EngineExecutionTimeInMillis": 12,
                        "TotalExecutionTimeInMillis": 34,
                    },
                    "ResultConfiguration": {"OutputLocation": f"s3://{BUCKET}/athena-results/"},
                }
            }
        elif args[:2] == ["athena", "get-query-results"]:
            sql = self.queries[args[args.index("--query-execution-id") + 1]]
            rows = self.rows(sql)
            columns = [f"col{index}" for index in range(len(rows[0]) if rows else 1)]
            result = {
                "ResultSet": {
                    "ResultSetMetadata": {"ColumnInfo": [{"Name": col} for col in columns]},
                    "Rows": [
                        {"Data": [{"VarCharValue": cell} for cell in row]}
                        for row in [columns, *rows]
                    ],
                }
            }
        else:
            assert args[:2] in (["s3", "sync"], ["s3", "rm"])
        return SimpleNamespace(returncode=0, stdout=json.dumps(result), stderr="")

    def rows(self, sql):
        if sql.startswith("EXPLAIN"):
            return [[json.dumps(self.explain_plan)]]
        if self.expected is None:
            return []
        expected = self.expected
        phase = "final" if self.merges == 3 else "initial"
        if sql.startswith("SELECT CAST(event_time AS varchar)"):
            table = sql.split("FROM ")[1].split()[0].split(".")[-1]
            return self.precision_values.get(table, expected["precision_rows"])
        if sql.startswith("SELECT count(*)"):
            return [[str(expected[f"{phase}_count"])]]
        if sql.startswith("SELECT event_uid, substr(CAST"):
            return [] if self.bad_snapshot else expected[f"{phase}_snapshot"]
        if sql.startswith("SELECT sum"):
            return expected["scan_window" if "WHERE" in sql else "scan_all"]
        if sql.startswith("WITH counts"):
            return expected["threshold_crossings"]
        if "count(DISTINCT" in sql or "array_distinct" in sql:
            return expected["distinct_counts"]
        if "AS window_count" in sql:
            return expected["range_counts"]
        return []


@pytest.mark.parametrize(
    "distinct_error",
    [None, "NOT_SUPPORTED: DISTINCT in window function parameters not yet supported"],
)
def test_mocked_full_run_and_command_contract(tmp_path, monkeypatch, distinct_error):
    expected = fixtures.generate(tmp_path / "fixtures")
    fake = FakeAWS(expected, distinct_error)
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "results.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 0
    report = json.loads(output.read_text())
    assert report["passed"]
    steps = {step["name"]: step for step in report["steps"]}
    assert steps["partition_pruning"]["passed"]
    assert steps["explain_window"]["rows"] == [[json.dumps(fake.explain_plan)]]
    assert steps["distinct_native"]["accepted"] == (distinct_error is None)
    assert steps["distinct_array"]["passed"]
    assert report["window_predicates"]["initial"] == runner.window_predicate(
        fixtures.INITIAL_WINDOW
    )
    assert fake.calls[1] == [
        "aws",
        "--region",
        "us-east-1",
        "--no-cli-pager",
        "s3api",
        "list-objects-v2",
        "--bucket",
        BUCKET,
        "--prefix",
        f"{runner.PREFIX}/",
        "--max-items",
        "1",
        "--output",
        "json",
    ]
    assert fake.calls[2] == [
        "aws",
        "--region",
        "us-east-1",
        "--no-cli-pager",
        "athena",
        "list-databases",
        "--catalog-name",
        "AwsDataCatalog",
        "--output",
        "json",
    ]
    merges = [
        sql
        for sql in fake.queries.values()
        if sql.startswith(f"MERGE INTO {runner.DATABASE}.target AS")
    ]
    assert len(merges) == 3
    assert merges[0] == merges[1]
    assert "arrival_hour >= '02'" in merges[2]
    assert steps["snapshot_initial"]["rows"] == steps["snapshot_replay"]["rows"]
    starts = [call for call in fake.calls if "start-query-execution" in call]
    for call in starts:
        assert call[call.index("--work-group") + 1] == "sec-live-writer"
        assert "--result-configuration" not in call
        assert json.loads(call[call.index("--result-reuse-configuration") + 1]) == {
            "ResultReuseByAgeConfiguration": {"Enabled": False}
        }
    uploads = [call for call in fake.calls if "sync" in call]
    assert len(uploads) == 2
    assert all(f"s3://{BUCKET}/spike/athena-merge/landing/" in call for call in uploads)
    assert Path(uploads[0][6]).name == "initial"
    assert Path(uploads[1][6]).name == "late"
    assert BUCKET not in output.read_text()
    for step in report["steps"]:
        if step["query_id"]:
            assert step["engine_execution_ms"] == 12
            assert step["total_execution_ms"] == 34
            assert step["estimated_cost_usd"] == 0.00005


@pytest.mark.parametrize("error", ["Access denied", "Syntax error", "Query exhausted resources"])
def test_native_distinct_unrelated_failure_is_not_expected(tmp_path, monkeypatch, error):
    fake = FakeAWS(distinct_error=error)
    monkeypatch.setattr(subprocess, "run", fake)
    harness = runner.Harness(BUCKET, tmp_path / "result.json")
    step = harness.query("distinct_native", "12_distinct.sql", expected=[], distinct_probe=True)
    assert not step["passed"]
    assert not step["expected_failure"]


def test_mismatched_contents_cause_nonzero_exit(tmp_path, monkeypatch):
    fake = FakeAWS(fixtures.generate(tmp_path / "fixtures"))
    fake.bad_snapshot = True
    monkeypatch.setattr(subprocess, "run", fake)
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(tmp_path / "result.json")]) == 1


def test_setup_failure_stops_uploads_and_preserves_diagnostics(tmp_path, monkeypatch):
    fake = FakeAWS()
    fake.fail_sql = "CREATE DATABASE"
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 1
    assert not any("sync" in call for call in fake.calls)
    report = json.loads(output.read_text())
    assert report["steps"][-1]["query_id"]
    assert report["steps"][-1]["error"] == "Access denied"


@pytest.mark.parametrize("occupied", ["prefix_exists", "database_exists"])
def test_preflight_aborts_before_any_changes(tmp_path, monkeypatch, occupied):
    fake = FakeAWS()
    setattr(fake, occupied, True)
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 1
    assert not fake.queries
    assert all(
        call[5] in {"get-caller-identity", "list-objects-v2", "list-databases"}
        for call in fake.calls
    )
    report = json.loads(output.read_text())
    assert len(report["steps"]) == 2
    assert "prefix not empty; run cleanup" in report["steps"][-1]["error"]


def test_preflight_fails_closed_on_cli_error(tmp_path, monkeypatch):
    fake = FakeAWS()
    fake.command_error = "Access denied"
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 1
    assert len(fake.calls) == 1
    assert "lookup failed" in json.loads(output.read_text())["steps"][0]["error"]


@pytest.mark.parametrize("command", ["run", "cleanup"])
def test_both_commands_require_explicit_output(command, monkeypatch, capsys):
    def unexpected_call(*args, **kwargs):
        pytest.fail("Missing --out must fail before running any subprocess")

    monkeypatch.setattr(subprocess, "run", unexpected_call)
    with pytest.raises(SystemExit) as exc:
        runner.main([command, "--bucket", BUCKET])
    assert exc.value.code == 2
    assert "--out" in capsys.readouterr().err


def test_cleanup_attempts_all_drops_and_only_deletes_spike(tmp_path, monkeypatch):
    fake = FakeAWS()
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "cleanup.json"
    assert (
        runner.main(
            ["cleanup", "--bucket", BUCKET, "--out", str(output), "--workgroup", "example-writer"]
        )
        == 0
    )
    assert len(fake.queries) == 6
    assert all("IF EXISTS" in sql for sql in fake.queries.values())
    assert fake.calls[-1] == [
        "aws",
        "--region",
        "us-east-1",
        "--no-cli-pager",
        "s3",
        "rm",
        f"s3://{BUCKET}/spike/athena-merge/",
        "--recursive",
        "--only-show-errors",
    ]
    for call in fake.calls:
        if "start-query-execution" in call:
            assert call[call.index("--work-group") + 1] == "example-writer"


def test_failed_cleanup_preserves_metadata_for_retry(tmp_path, monkeypatch):
    fake = FakeAWS()
    fake.fail_sql = "DROP TABLE"
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "cleanup.json"
    assert runner.main(["cleanup", "--bucket", BUCKET, "--out", str(output)]) == 1
    assert len(fake.queries) == 6
    assert not any("rm" in call for call in fake.calls)
    assert json.loads(output.read_text())["steps"][-1]["state"] == "BLOCKED"


@pytest.mark.parametrize(
    "message",
    [
        "SCHEMA_NOT_FOUND: Schema 'sec_live_spike' does not exist",
        "FAILED: SemanticException [Error 10072]: Database does not exist: sec_live_spike",
    ],
)
def test_cleanup_with_absent_database_still_deletes_orphans(tmp_path, monkeypatch, message):
    fake = FakeAWS()
    fake.drop_error = message
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "cleanup.json"
    assert runner.main(["cleanup", "--bucket", BUCKET, "--out", str(output)]) == 0
    assert "rm" in fake.calls[-1]
    steps = json.loads(output.read_text())["steps"]
    assert all(step["expected_failure"] for step in steps[1:7])


def test_cli_error_redacts_locations_and_account_numbers(tmp_path, monkeypatch):
    fake = FakeAWS()
    account = "123456" + "789012"
    fake.command_error = (
        f"Access denied for arn:aws:iam::{account}:role/test on s3://{BUCKET}/private"
    )
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "error.json"
    step = runner.Harness(BUCKET, output).query("database", "01_database.sql")
    assert not step["passed"]
    text = output.read_text()
    assert account not in text and BUCKET not in text and "s3://" not in text
    assert "[account omitted]" in text
    assert "[S3 location omitted]" in text


def test_save_preserves_numeric_uuid_tail_and_hash_but_redacts_account_context(tmp_path):
    account = "123456" + "789012"
    query_id = f"abcdefab-abcd-abcd-abcd-{account}"
    digest = "a" * 26 + account + "b" * 26
    source = f"activity/{digest}.parquet"
    output = tmp_path / "result.json"
    harness = runner.Harness(BUCKET, output)
    step = harness.new_step("redaction")
    step.update(query_id=query_id, rows=[[source]], error=f"arn:aws:iam::{account}:role/test")
    harness.report["AccountId"] = account
    harness.report["nested"] = {"aws_account_id": account, "account-number": int(account)}
    harness.save()
    saved = json.loads(output.read_text())
    assert saved["steps"][0]["query_id"] == query_id
    assert saved["steps"][0]["rows"] == [[source]]
    assert saved["steps"][0]["error"] == "arn:aws:iam::[account omitted]:role/test"
    assert saved["AccountId"] == "[account omitted]"
    assert set(saved["nested"].values()) == {"[account omitted]"}


def test_result_pagination_and_null_cells(tmp_path, monkeypatch):
    calls = []

    def fake(command, **kwargs):
        calls.append(command)
        if "start-query-execution" in command:
            result = {"QueryExecutionId": "query-test"}
        elif "get-query-execution" in command:
            result = {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}
        else:
            metadata = {"ColumnInfo": [{"Name": "value"}]}
            if "--next-token" in command:
                assert command[command.index("--next-token") + 1] == "page-two"
                result = {"ResultSet": {"ResultSetMetadata": metadata, "Rows": [{"Data": [{}]}]}}
            else:
                result = {
                    "ResultSet": {
                        "ResultSetMetadata": metadata,
                        "Rows": [
                            {"Data": [{"VarCharValue": "value"}]},
                            {"Data": [{"VarCharValue": "first"}]},
                        ],
                    },
                    "NextToken": "page-two",
                }
        return SimpleNamespace(returncode=0, stdout=json.dumps(result), stderr="")

    monkeypatch.setattr(subprocess, "run", fake)
    step = runner.Harness(BUCKET, tmp_path / "result.json").query(
        "rows", "06_count.sql", expected=[["first"], [None]]
    )
    assert step["passed"]
    assert len(calls) == 4


def test_polling_timeout_records_last_state_and_id(tmp_path, monkeypatch):
    def fake(command, **kwargs):
        result = (
            {"QueryExecutionId": "query-running"}
            if "start-query-execution" in command
            else {"QueryExecution": {"Status": {"State": "RUNNING"}}}
        )
        return SimpleNamespace(returncode=0, stdout=json.dumps(result), stderr="")

    monkeypatch.setattr(subprocess, "run", fake)
    harness = runner.Harness(BUCKET, tmp_path / "timeout.json", timeout=-1)
    step = harness.query("database", "01_database.sql")
    assert not step["passed"]
    assert step["state"] == "RUNNING"
    assert step["query_id"] == "query-running"
    assert "may still run" in step["error"]


@pytest.mark.parametrize(
    "bucket", ["s3://example-bucket", "example-bucket/path", "a'; DROP DATABASE x"]
)
def test_reject_bucket_paths_and_sql_injection(tmp_path, bucket):
    with pytest.raises(ValueError):
        runner.Harness(bucket, tmp_path / "output.json")


def test_cost_rounding_and_minimum():
    assert runner.cost_estimate(0) == 0.00005
    assert runner.cost_estimate(10_000_001) == 0.000055
    assert runner.cost_estimate(1_000_000_000_000) == 5


def test_real_fixture_precision_is_isolated_and_tied_crossing_is_hand_checked(tmp_path):
    expected = fixtures.generate(tmp_path)
    rows = [
        row
        for path in (tmp_path / "initial").rglob("*.parquet")
        for row in pq.ParquetFile(path).read().to_pylist()
    ]
    precision = [row for row in rows if row["event_uid"] == "m"]
    assert len(precision) == 1
    assert precision[0]["event_time"].microsecond == 123456
    assert expected["precision_rows"] == [["2026-01-01 23:45:00.123456"]]
    assert not any(
        row["principal_key"] == precision[0]["principal_key"]
        or row["src_ip"] == precision[0]["src_ip"]
        for row in rows
        if row["event_uid"] != "m"
    )
    counts = dict(expected["range_counts"])
    assert counts["m"] == "1"
    assert counts["l"] == "2"  # Reset at minute 10 (includes c at minute 5).
    assert counts["d"] == counts["e"] == "3"  # l plus both minute-11 peers.
    assert expected["threshold_crossings"] == [["c"], ["d"]]


@pytest.mark.parametrize("command", ["run", "cleanup"])
@pytest.mark.parametrize("failure", ["cli_error", "invalid_response"])
def test_identity_failure_aborts_before_all_other_work(tmp_path, monkeypatch, command, failure):
    calls = []

    def fake(args, **kwargs):
        calls.append(args)
        assert args[4:] == ["sts", "get-caller-identity", "--query", "Account", "--output", "text"]
        return SimpleNamespace(
            returncode=1 if failure == "cli_error" else 0,
            stdout=f"unexpected response {ACCOUNT}",
            stderr=f"Error for account {ACCOUNT}",
        )

    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "failed.json"
    assert runner.main([command, "--bucket", BUCKET, "--out", str(output)]) == 1
    assert len(calls) == 1
    assert ACCOUNT not in output.read_text()
    report = json.loads(output.read_text())
    assert len(report["steps"]) == 1
    assert report["steps"][0]["name"] == "caller_identity"
    assert "lookup failed" in report["steps"][0]["error"]


def test_identity_exact_redaction_everywhere_including_unlabelled_text(tmp_path, monkeypatch):
    fake = FakeAWS()
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "redaction.json"
    harness = runner.Harness(BUCKET, output)
    assert harness.identity()
    assert harness.account == ACCOUNT
    unrelated = "987654" + "321098"
    harness.report["diagnostics"] = {
        f"key-{ACCOUNT}": [f"Account {ACCOUNT} denied", int(ACCOUNT), f"uuid-tail-{ACCOUNT}"],
        "unrelated_hash": "a" * 26 + unrelated + "b" * 26,
    }
    harness.save()
    saved = output.read_text()
    assert ACCOUNT not in saved
    assert unrelated in saved
    assert "[account omitted]" in saved
    assert json.loads(saved)["steps"][0]["rows"] == []


@pytest.mark.parametrize("variant_error", [None, "ParseException: timestamp(6) not supported"])
def test_precision_variant_records_acceptance_or_rejection(tmp_path, monkeypatch, variant_error):
    fake = FakeAWS(fixtures.generate(tmp_path / "fixtures"))
    fake.variant_error = variant_error
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 0
    assert fake.calls[0][4:] == [
        "sts",
        "get-caller-identity",
        "--query",
        "Account",
        "--output",
        "text",
    ]
    report = json.loads(output.read_text())
    observations = report["mapping"]["precision_observations"]
    for table in ("landing", "target"):
        assert observations[table]["preserves_microseconds"] is True
        assert observations[table]["fractional_digits"] == [6]
        assert observations[table]["rows"] == [["2026-01-01 23:45:00.123456"]]
    steps = {step["name"]: step for step in report["steps"]}
    variant = steps["create_landing_us"]
    assert variant["accepted"] == (variant_error is None)
    assert variant["expected_failure"] == (variant_error is not None)
    if variant_error:
        assert observations["landing_us"]["preserves_microseconds"] is None
        assert observations["target_us"]["state"] == "NOT_RUN"
        assert "merge_us" not in steps
    else:
        assert observations["landing_us"]["preserves_microseconds"] is True
        assert observations["target_us"]["preserves_microseconds"] is True
        assert "timestamp(6)" in next(
            sql
            for sql in fake.queries.values()
            if sql.startswith("CREATE EXTERNAL TABLE") and "landing_us" in sql
        )


@pytest.mark.parametrize("table", ["landing", "target", "landing_us", "target_us", "target_epoch"])
@pytest.mark.parametrize("fraction", ["123", "123000"])
def test_precision_loss_is_observed_separately_from_q1_snapshots(
    tmp_path, monkeypatch, table, fraction
):
    fake = FakeAWS(fixtures.generate(tmp_path / "fixtures"))
    fake.precision_values[table] = [[f"2026-01-01 23:45:00.{fraction}"]]
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 0
    report = json.loads(output.read_text())
    assert report["passed"]
    observed = report["mapping"]["precision_observations"][table]
    assert observed["preserves_microseconds"] is False
    assert observed["rows"] == fake.precision_values[table]
    assert observed["fractional_digits"] == [len(fraction)]
    steps = {step["name"]: step for step in report["steps"]}
    assert steps[f"precision_{table}"]["passed"]
    assert steps[f"precision_{table}"]["matches_expected"] is False
    assert steps["snapshot_initial"]["expected"] == fake.expected["initial_snapshot"]
    assert all(steps[f"snapshot_{phase}"]["passed"] for phase in ("initial", "replay", "late"))
    assert steps["threshold_crossings"]["passed"]
    for mapping in report["mapping"]["variants"].values():
        if mapping["target"] == table:
            assert mapping["observation"] == observed


def test_variant_transport_failure_is_not_an_engine_observation(tmp_path, monkeypatch):
    fake = FakeAWS()
    fake.command_error = "CLI transport failed"
    monkeypatch.setattr(subprocess, "run", fake)
    harness = runner.Harness(BUCKET, tmp_path / "result.json")
    step = harness.query("create_landing_us", "14_landing_us.sql", variant_probe=True)
    assert not step["passed"]
    assert not step["expected_failure"]
    assert step["state"] == "PENDING"


def test_precision_engine_rejections_are_observations(tmp_path, monkeypatch):
    fake = FakeAWS(fixtures.generate(tmp_path / "fixtures"))
    fake.fail_sql = "AS observed_event_time"
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 0
    report = json.loads(output.read_text())
    for table in ("landing", "target", "landing_us", "target_epoch"):
        observed = report["mapping"]["precision_observations"][table]
        assert observed["state"] == "FAILED"
        assert observed["preserves_microseconds"] is None
        assert observed["fractional_digits"] == []
    assert all(step["passed"] for step in report["steps"])


def test_baseline_precision_transport_failure_remains_a_harness_failure(tmp_path, monkeypatch):
    fake = FakeAWS()
    fake.command_error = "CLI transport failed"
    monkeypatch.setattr(subprocess, "run", fake)
    harness = runner.Harness(BUCKET, tmp_path / "result.json")
    step = harness.precision("target", {"precision_uid": "m", "precision_rows": []})
    assert not step["passed"]
    assert not harness.report["passed"]
    assert (
        harness.report["mapping"]["precision_observations"]["target"]["preserves_microseconds"]
        is None
    )


@pytest.mark.parametrize("change", ["excluded_included", "included_excluded", "none", "unknown"])
def test_nested_explain_rejects_incorrect_domains_and_preserves_rows(tmp_path, monkeypatch, change):
    fake = FakeAWS(fixtures.generate(tmp_path / "fixtures"))
    constraint = fake.explain_plan["inputTableColumnInfos"][0]["constraint"]
    ranges = constraint["columnConstraints"][1]["domain"]["ranges"]
    if change == "excluded_included":
        ranges[0]["high"]["value"] = "03"  # Wrongly admits excluded hour 02.
    elif change == "included_excluded":
        ranges[0]["high"]["value"] = "01"  # Wrongly omits included hour 01.
    elif change == "none":
        constraint["none"] = True
    else:
        del constraint["none"]
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 1
    steps = {step["name"]: step for step in json.loads(output.read_text())["steps"]}
    assert not steps["partition_pruning"]["passed"]
    assert steps["explain_window"]["rows"] == [[json.dumps(fake.explain_plan)]]


def test_flat_explain_compatibility():
    plan = io_plan()
    table = plan["inputTableColumnInfos"][0]
    table["table"] = table["table"]["schemaTable"]
    table["columnConstraints"] = table.pop("constraint")["columnConstraints"]
    assert runner.partition_constraint([[json.dumps(plan)]])


def test_q1_snapshots_truncate_only_event_time_and_precision_probe_remains_exact(tmp_path):
    expected = fixtures.generate(tmp_path)
    row = fixtures.event("m", 45)
    row.update(event_time=row["event_time"].replace(microsecond=123456), _source_file="example")
    staged = {"m": "2026-01-02 02:00:00.654321"}
    preserved = fixtures.snapshot([row], staged)
    row["event_time"] = row["event_time"].replace(microsecond=123000)
    assert fixtures.snapshot([row], staged) == preserved
    assert preserved[0][1] == "2026-01-01 23:45:00.123"
    assert preserved[0][-1] == staged["m"]
    assert next(row for row in expected["initial_snapshot"] if row[0] == "m")[1] == preserved[0][1]
    assert expected["precision_rows"] == [["2026-01-01 23:45:00.123456"]]
    sql = runner.render_sql("05_snapshot.sql", {"database": runner.DATABASE})
    assert "substr(CAST(event_time AS varchar), 1, 23)" in sql
    assert 'CAST("_staged_at" AS varchar)' in sql
    assert {row[-1] for row in expected["initial_snapshot"]} == {"2026-01-02 02:00:00.000000"}
    probe = runner.render_sql(
        "17_precision.sql",
        {
            "database": runner.DATABASE,
            "precision_table": "target",
            "precision_uid": "m",
            "precision_predicate": "TRUE",
        },
    )
    assert "substr" not in probe
    assert "CAST(event_time AS varchar)" in probe
    for filename in ("05_snapshot.sql", "17_precision.sql"):
        text = (runner.HERE / "sql" / filename).read_text().lower()
        assert "date_format" not in text
        assert "%f" not in text


@pytest.mark.parametrize("fraction", ["123", "123000"])
def test_precision_comparison_normalizes_without_hiding_fractional_digits(
    tmp_path, monkeypatch, fraction
):
    expected = {"precision_uid": "m", "precision_rows": [["2026-01-01 23:45:00.123000"]]}
    fake = FakeAWS(expected)
    fake.precision_values["target"] = [[f"2026-01-01 23:45:00.{fraction}"]]
    monkeypatch.setattr(subprocess, "run", fake)
    harness = runner.Harness(BUCKET, tmp_path / "result.json")
    step = harness.precision("target", expected)
    observed = harness.report["mapping"]["precision_observations"]["target"]
    assert step["passed"] and step["matches_expected"]
    assert observed["preserves_microseconds"] is True
    assert observed["fractional_digits"] == [len(fraction)]
    assert observed["rows"] == fake.precision_values["target"]


def test_epoch_fixture_and_merge_bypass_hive_timestamp_precision(tmp_path):
    fixtures.generate(tmp_path)
    rows = [
        row
        for path in (tmp_path / "initial").rglob("*.parquet")
        for row in pq.ParquetFile(path).read().to_pylist()
    ]
    # 2026-01-01 00:00 UTC epoch seconds plus 23h45m and 123456 microseconds.
    assert next(row for row in rows if row["event_uid"] == "m")["event_time_us"] == (
        (1767225600 + 23 * 3600 + 45 * 60) * 1_000_000 + 123456
    )
    for path in tmp_path.rglob("*.parquet"):
        assert pq.ParquetFile(path).schema_arrow.field("event_time_us").type == pa.int64()
    sql = runner.render_sql(
        "19_merge_epoch.sql",
        {
            "database": runner.DATABASE,
            **fixtures.INITIAL_WINDOW,
            "staged_at": fixtures.INITIAL_STAGE,
        },
    )
    assert "from_unixtime_nanos(source.event_time_us * BIGINT '1000')" in sql
    assert "AT TIME ZONE 'UTC' AS timestamp(6)" in sql
    assert "source.event_time," not in sql
    assert "SELECT *" not in sql
    assert "row_number() OVER (PARTITION BY event_uid" in sql


@pytest.mark.parametrize(
    "failed_sql", [None, "CREATE TABLE sec_live_spike.target_epoch", "from_unixtime_nanos"]
)
def test_epoch_variant_runs_after_hive_rejection_and_reports_outcome(
    tmp_path, monkeypatch, failed_sql
):
    fake = FakeAWS(fixtures.generate(tmp_path / "fixtures"))
    fake.variant_error = "ParseException: timestamp(6) not supported"
    fake.fail_sql = failed_sql
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 0
    report = json.loads(output.read_text())
    mapping = report["mapping"]
    assert set(mapping["variants"]) == {"baseline", "hive_timestamp_6", "epoch_microseconds"}
    assert mapping["mapping_used_for_q1_checks"] == "Baseline Hive timestamp -> CAST timestamp(6)"
    assert "selected_mapping" not in mapping
    observation = mapping["variants"]["epoch_microseconds"]["observation"]
    if failed_sql:
        assert observation["state"] == "FAILED"
        assert observation["preserves_microseconds"] is None
        assert "epoch_microseconds" not in mapping["microsecond_preserving_variants"]
    else:
        assert observation["preserves_microseconds"] is True
        assert observation["rows"] == fake.expected["precision_rows"]
        assert "epoch_microseconds" in mapping["microsecond_preserving_variants"]
    steps = {step["name"]: step for step in report["steps"]}
    assert steps["snapshot_initial"]["passed"]
    assert steps["snapshot_replay"]["passed"]
    assert steps["snapshot_late"]["passed"]


def test_mapping_reports_when_no_variant_demonstrates_microseconds(tmp_path, monkeypatch):
    fake = FakeAWS(fixtures.generate(tmp_path / "fixtures"))
    fake.precision_values = {
        table: [["2026-01-01 23:45:00.123000"]]
        for table in ("landing", "target", "landing_us", "target_us", "target_epoch")
    }
    monkeypatch.setattr(subprocess, "run", fake)
    output = tmp_path / "result.json"
    assert runner.main(["run", "--bucket", BUCKET, "--out", str(output)]) == 0
    mapping = json.loads(output.read_text())["mapping"]
    assert mapping["microsecond_preserving_variants"] == []
    assert all(
        variant["observation"]["preserves_microseconds"] is False
        for variant in mapping["variants"].values()
    )
