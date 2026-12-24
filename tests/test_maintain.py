"""Offline owner, retention, audit, packaging and host measurement proofs."""

import io
import json
import re
import subprocess
import sys
from dataclasses import asdict, replace
from unittest.mock import Mock

import pytest
from test_cycle import EVENT, NOW, State
from test_merge_infra import ACCOUNT, BINDINGS
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, ROOT, resources

from pipeline import cycle, maintain
from pipeline import maintain_sql as sql
from pipeline.detect import DetectionError
from pipeline.merge import MergeFailure, QueryResult
from tools import maintain as cli
from transform import handler

POLICY = maintain.DEFAULT_CYCLE_POLICY
TABLE = "staged.api_activity"
CONFIG = maintain.Config("staged", "curated", "ops.run_log", "ops-topic")
DBT = handler.Config("dbt", "bucket", "landing", "staged", "curated", "ops.run_log")
OUTPUTS = {
    "cycle_state_machine_arn": "arn:aws:states:us-east-1:123:stateMachine:sec-live-cycle",
    "cycle_start_function_name": "starter",
    "dbt_function_name": "daily-dbt",
    "staged_database_name": "sec_live_staged",
    "platform": {"reader_workgroup": "reader", "run_log_table": "sec_live_ops.run_log"},
}


class Athena:
    def __init__(self, data=5, deletes=0, snapshots=2):
        self.counts = data, deletes, snapshots
        self.calls = []
        self.bytes_scanned = 1000
        self.audited = False

    def execute(self, statement, *, table, check, fetch_results=True, audit=False):
        self.calls.append((statement, table, check))
        self.bytes_scanned += 11
        data, deletes, snaps = self.counts
        if check == "files":
            assert fetch_results
            return QueryResult(
                [[str(data), str(deletes), "512", "12.5", "1", "34", "1", "9"]], None
            )
        if check == "snapshots":
            return QueryResult([[str(snaps), None, None]], None)
        if check == "audit_exists":
            return QueryResult([[int(self.audited)]], None)
        if audit:
            self.audited = True
        return QueryResult([], None, 4, 9)


@pytest.mark.parametrize("field", asdict(POLICY))
@pytest.mark.parametrize("value", [0, -1, True, 1.2, "3", None])
def test_positive_integer_policy(field, value):
    with pytest.raises(ValueError):
        replace(POLICY, **{field: value})


@pytest.mark.parametrize("kind", ["data", "delete"])
def test_threshold_upper_bound(kind, monkeypatch):
    key = f"OPTIMIZE_{kind.upper()}_FILE_THRESHOLD"
    monkeypatch.setenv(key, "49")
    assert asdict(maintain.policy_from_env(POLICY))[f"optimize_rewrite_{kind}_file_threshold"] == 49
    monkeypatch.setenv(key, "50")
    with pytest.raises(ValueError):
        maintain.policy_from_env(POLICY)


def test_sql_properties_and_metrics():
    props = sql.set_properties_sql(TABLE, POLICY)
    assert props.startswith("ALTER TABLE `staged`.`api_activity` SET TBLPROPERTIES (")
    for key, value in asdict(POLICY).items():
        assert f"'{key}' = '{value}'" in props
    assert sql.optimize_sql(TABLE) == "OPTIMIZE staged.api_activity REWRITE DATA USING BIN_PACK"
    assert sql.vacuum_sql(TABLE) == "VACUUM staged.api_activity"
    files = sql.files_stats_sql(TABLE)
    assert '"staged"."api_activity$files"' in files
    assert "count_if(content <> 0)" in files
    assert "content = 0 AND file_size_in_bytes < 1048576" in files
    assert "CASE WHEN content = 0 THEN record_count ELSE 0 END" in files
    snapshots = sql.snapshots_stats_sql(TABLE)
    assert '"staged"."api_activity$snapshots"' in snapshots
    assert "min(committed_at)" in snapshots and "max(committed_at)" in snapshots
    for invalid in ("x", "a.b.c", "x.y; DROP TABLE z", 'x."y"', "x.y$files"):
        for builder in (
            sql.optimize_sql,
            sql.vacuum_sql,
            sql.files_stats_sql,
            sql.snapshots_stats_sql,
        ):
            with pytest.raises(ValueError):
                builder(invalid)


@pytest.mark.parametrize(
    "data,deletes,snaps,force,optimize,vacuum",
    [
        (0, 0, 0, True, False, False),
        (4, 1, 1, False, False, True),
        (5, 0, 1, False, True, True),
        (1, 2, 2, False, True, True),
        (1, 0, 1, True, True, True),
    ],
)
def test_statement_order_and_scan_deltas(data, deletes, snaps, force, optimize, vacuum):
    athena = Athena(data, deletes, snaps)
    result = maintain.maintain_tables(
        [TABLE], athena=athena, policy=POLICY, remaining_ms=lambda: 60_000, force_optimize=force
    )
    expected = ["files", "snapshots", "properties"]
    if optimize:
        expected.append("optimize")
    if vacuum:
        expected.append("vacuum")
    assert [c[2] for c in athena.calls] == expected + ["files", "snapshots"]
    row = result["tables"][TABLE]
    assert row["bytes_scanned"] == result["bytes_scanned"] == len(athena.calls) * 11
    assert row["before"]["bytes_scanned"] == 22
    assert row["after"]["avg_file_bytes"] == 12.5
    assert row["duration_ms"] >= 0
    assert result["tables_optimized"] == int(optimize)
    assert result["tables_vacuumed"] == int(vacuum)


def test_budget_defers_whole_tail_and_legacy_fake_has_no_counter():
    athena = Athena()
    budget = iter([60_000] * 14 + [59_999])
    result = maintain.maintain_tables(
        maintain.dbt_tables("curated"),
        athena=athena,
        policy=POLICY,
        remaining_ms=lambda: next(budget),
    )
    assert result["tables_deferred"] == result["tables_maintained"] == 2
    assert result["bytes_scanned"] == 14 * 11
    assert result["tables"]["curated.geo_ranges"] == {"status": "deferred_budget"}

    class Legacy:
        execute = athena.execute

    assert maintain.inspect_table(Legacy(), TABLE)["bytes_scanned"] == 0


@pytest.mark.parametrize("completed_queries", range(1, 7))
def test_mid_table_budget_preserves_progress_and_defers_tail(completed_queries):
    athena = Athena()
    budget = iter([60_000] * completed_queries + [59_999])
    result = maintain.maintain_tables(
        [TABLE, "curated.alerts"], athena=athena, policy=POLICY, remaining_ms=budget.__next__
    )
    row = result["tables"][TABLE]
    assert row["status"] == "deferred_budget"
    assert (
        row["completed_steps"]
        == ["inspect_before", "properties", "optimize", "vacuum"][: completed_queries - 1]
    )
    assert row["optimized"] is (completed_queries >= 4)
    assert row["vacuumed"] is (completed_queries >= 5)
    assert row["duration_ms"] >= 0
    assert len(athena.calls) == completed_queries
    assert row["bytes_scanned"] == result["bytes_scanned"] == completed_queries * 11
    assert result["tables"]["curated.alerts"] == {"status": "deferred_budget"}
    assert result["tables_deferred"] == 2
    assert result["tables_maintained"] == 0


def cycle_run(state, athena, sns):
    return maintain.maintain_cycle(
        EVENT | {"step": "maintain"},
        config=CONFIG,
        state=state,
        athena=athena,
        sns=sns,
        now=lambda: NOW,
        remaining_ms=lambda: 300000,
    )


def test_mid_table_query_timeout_still_audits_cycle():
    state, athena, sns = State(active_execution="self"), Athena(), Mock()
    execute = athena.execute

    def timeout_on_vacuum(statement, **kwargs):
        if kwargs["check"] == "vacuum":
            raise MergeFailure("query_timeout", TABLE)
        return execute(statement, **kwargs)

    athena.execute = timeout_on_vacuum
    result = cycle_run(state, athena, sns)
    row = result["tables"][TABLE]
    assert row["status"] == "deferred_budget"
    assert row["completed_steps"] == ["inspect_before", "properties", "optimize"]
    assert row["optimized"] and not row["vacuumed"]
    assert row["duration_ms"] >= 0
    assert row["bytes_scanned"] == result["bytes_scanned"] == 44
    assert result["tables_deferred"] == 6
    assert result["tables_optimized"] == 1
    assert result["tables_vacuumed"] == 0
    assert len(athena.calls) == 5
    assert "'cycle_maintain', 'succeeded'" in athena.calls[-1][0]
    assert ", 44, 0," in athena.calls[-1][0]
    assert state.receipts["AUDIT#self#cycle_maintain"]["completed_at"]
    sns.publish.assert_not_called()


def test_other_merge_failures_propagate():
    athena = Athena()
    athena.execute = Mock(side_effect=MergeFailure("files:athena_failed", TABLE))
    with pytest.raises(MergeFailure, match="files:athena_failed"):
        maintain.maintain_tables([TABLE], athena=athena, policy=POLICY, remaining_ms=lambda: 90_000)


def test_claim_failure_before_queries_and_safe_ops_alert():
    athena, sns = Athena(), Mock()
    with pytest.raises(DetectionError):
        cycle_run(State(active_execution="someone"), athena, sns)
    assert not athena.calls
    sns.publish.assert_called_once()
    assert sns.publish.call_args.kwargs["TopicArn"] == "ops-topic"
    athena.execute = Mock(side_effect=RuntimeError("private SQL"))
    with pytest.raises(RuntimeError, match="private SQL"):
        cycle_run(State(active_execution="self"), athena, sns)
    assert "private" not in sns.publish.call_args.kwargs["Message"]


def test_cycle_owner_and_receipt():
    state, athena, sns = State(active_execution="self"), Athena(), Mock()
    out = cycle_run(state, athena, sns)
    assert list(out["tables"]) == [
        TABLE,
        "staged.authentication",
        "staged.detection_finding",
        "curated.detections",
        "curated.alerts",
        "ops.run_log",
    ]
    assert out["bytes_scanned"] == 6 * 7 * 11
    assert state.receipts["AUDIT#self#cycle_maintain"]["completed_at"]
    assert cycle_run(state, athena, sns) == out
    assert len(athena.calls) == 43
    assert "'self', 'cycle', 'cycle_maintain', 'succeeded'" in athena.calls[-1][0]
    assert ", 462, 0," in athena.calls[-1][0]
    sns.publish.assert_not_called()


class EntityNotFoundException(Exception):
    pass


def test_dbt_handler_owner_dedup_and_audit_total(monkeypatch):
    athena, glue = Athena(), Mock()
    glue.get_table.side_effect = [{}, EntityNotFoundException(), {}, {}] * 2
    monkeypatch.setattr(handler, "_config_from_env", lambda: DBT)
    monkeypatch.setattr(handler.merge, "Athena", lambda *_: athena)
    monkeypatch.setattr("boto3.client", lambda *args, **kwargs: glue)
    event = {"step": "maintain", "run_id": "daily-1"}
    first = handler.lambda_handler(event, None)
    assert first["tables_maintained"] == 3 and not first["deduplicated"]
    assert first["tables"]["curated.obs_key_location_daily"]["status"] == "skipped_missing"
    assert first["policy"]["vacuum_max_snapshot_age_seconds"] == 604800
    assert first["bytes_scanned"] == 231
    assert handler.lambda_handler(event, None)["deduplicated"]
    inserts = [s for s, _, check in athena.calls if check == "audit"]
    assert len(inserts) == 1 and "'daily_dbt', 'dbt_maintain', 'succeeded'" in inserts[0]
    assert ", 231," in inserts[0]
    assert "step = 'dbt_maintain'" in athena.calls[-1][0]
    athena.audited = False  # The daily step has no receipt yet.
    out = handler.audit_run(
        event | {"observations_result": {"bytes_scanned": 9}, "maintain_result": first},
        config=DBT,
        athena=athena,
    )
    assert out["bytes_scanned"] == 9
    assert "step = 'daily_dbt'" in athena.calls[-2][0]
    assert "'daily_dbt', 'daily_dbt', 'succeeded'" in athena.calls[-1][0]
    assert ", 9, 0," in athena.calls[-1][0]


def test_manual_override_and_strict_validation():
    for flag in (True, False):
        _, payload = cycle.start_input({"manual": True, "maintain": flag}, lambda: NOW)
        assert payload == {"trigger": "manual", "slot": EVENT["slot"], "maintain": flag}
    for event in (
        {"manual": True, "maintain": 1},
        {"manual": True, "maintain": "yes"},
        {"manual": True, "force_optimize": True},
        {"manual": True, "extra": False},
        {"scheduled_time": EVENT["slot"], "maintain": True},
    ):
        with pytest.raises(ValueError):
            cycle.start_input(event, lambda: NOW)


def test_frozen_policy_and_owner_prefixes(tmp_path):
    bindings = BINDINGS | {
        "local.curated_database": "sec_live_curated",
        "aws_cloudwatch_log_group.maintain[0].arn": (
            f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-maintain"
        ),
    }
    policy = render_binding(tmp_path, "aws_iam_role_policy", "maintain", "policy", bindings)
    assert policy == json.loads((ROOT / "tests/golden/maintain/maintain.json").read_text())
    statements = {s["Sid"]: s for s in policy["Statement"]}
    for forbidden in (
        "dim_principal",
        "geo_ranges",
        "obs_",
        "mart_",
        "landing",
        "raw",
        "warehouse/sec_live_curated/*",
    ):
        assert forbidden not in json.dumps(policy)
    prefixes = [
        "warehouse/sec_live_staged/*",
        "warehouse/sec_live_curated/detections/*",
        "warehouse/sec_live_curated/alerts/*",
        "warehouse/sec_live_ops/run_log/*",
        "athena-results/writer/*",
    ]
    assert [s["Resource"] for s in policy["Statement"] if "s3:DeleteObject" in s["Action"]] == [
        [f"arn:aws:s3:::platform-offline/{p}" for p in prefixes]
    ]
    assert statements["PlatformList"]["Condition"]["StringLike"]["s3:prefix"] == prefixes


def test_lambda_packaging_and_settings(tmp_path):
    body = resources("aws_lambda_function")["maintain"]
    for key, value in {
        "handler": '"pipeline.maintain.lambda_handler"',
        "timeout": "300",
        "reserved_concurrent_executions": "1",
        "runtime": '"python3.13"',
        "architectures": '["arm64"]',
        "memory_size": "256",
    }.items():
        setting(body, key, value)
    for name, policy in (("maintain", POLICY), ("dbt", maintain.DEFAULT_DBT_POLICY)):
        for key, value in asdict(policy).items():
            setting(
                resources("aws_lambda_function")[name],
                key.upper().replace("OPTIMIZE_REWRITE_", "OPTIMIZE_"),
                f'"{value}"',
            )
    hcl = (LAKE / "maintain.tf").read_text()
    paths = json.loads(re.search(r"toset\((\[.*?\])\)", hcl)[1])
    assert len(paths) == 9
    for path in paths:
        dest = tmp_path / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes((ROOT / path).read_bytes())
    subprocess.run(
        [
            sys.executable,
            "-IS",
            "-c",  # noqa: S603
            "import sys; sys.path.insert(0,'.'); from pipeline.maintain import lambda_handler; "
            "from pipeline.alerts import check_claim; from pipeline.cycle import audit_once",
        ],
        cwd=tmp_path,
        check=True,
    )
    docker = (ROOT / "transform/Dockerfile").read_text()
    assert "pipeline/maintain.py" in docker and "pipeline/maintain_sql.py" in docker


def response(payload):
    return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(payload).encode())}


def test_wait_for_idle_start_and_poll():
    states, functions, sleep = Mock(), Mock(), Mock()
    states.list_executions.side_effect = [{"executions": [{}]}, {"executions": []}]
    functions.invoke.return_value = response({"started": True, "name": "manual-1"})
    states.describe_execution.side_effect = [
        {"status": "RUNNING"},
        {
            "status": "SUCCEEDED",
            "output": json.dumps({"maintain_result": {"value": {"tables_maintained": 6}}}),
        },
    ]
    assert cli.run_cycle(OUTPUTS, states=states, functions=functions, sleep=sleep) == {
        "tables_maintained": 6
    }
    assert sleep.call_count == 2
    assert json.loads(functions.invoke.call_args.kwargs["Payload"]) == {
        "manual": True,
        "maintain": True,
    }
    assert states.describe_execution.call_args.kwargs["executionArn"].endswith(
        ":execution:sec-live-cycle:manual-1"
    )


@pytest.mark.parametrize("status", ["ABORTED", "TIMED_OUT", "FAILED", "SUCCEEDED"])
def test_unsuccessful_or_busy_cycle(status):
    states, functions = Mock(), Mock()
    states.list_executions.return_value = {"executions": []}
    functions.invoke.return_value = response({"started": True, "name": "manual-1"})
    states.describe_execution.return_value = {"status": status, "output": "{}"}
    with pytest.raises(RuntimeError, match="Busy" if status == "SUCCEEDED" else status):
        cli.run_cycle(OUTPUTS, states=states, functions=functions)


def test_cycle_reports_caught_maintain_error():
    states, functions = Mock(), Mock()
    states.list_executions.return_value = {"executions": []}
    functions.invoke.return_value = response({"started": True, "name": "manual-1"})
    states.describe_execution.return_value = {
        "status": "SUCCEEDED",
        "output": json.dumps({"maintain_error": {"Error": "MergeFailure"}}),
    }
    with pytest.raises(RuntimeError, match="cycle maintenance failed: MergeFailure"):
        cli.run_cycle(OUTPUTS, states=states, functions=functions)


def test_dbt_direct_invocation_and_errors():
    session = Mock()
    functions = session.client.return_value
    functions.invoke.return_value = response({"status": "succeeded"})
    assert (
        cli.run(OUTPUTS, session=session, owner="dbt", force_optimize=True)["dbt"]["status"]
        == "succeeded"
    )
    request = functions.invoke.call_args.kwargs
    assert request["FunctionName"] == "daily-dbt"
    assert json.loads(request["Payload"])["force_optimize"] is True
    functions.invoke.return_value = {"FunctionError": "Unhandled"}
    with pytest.raises(RuntimeError):
        cli.run(OUTPUTS, session=session, owner="dbt")


def test_snapshot_benchmarks_empty_missing_and_deltas(monkeypatch):
    session, athena = Mock(), Athena(0, 0, 0)
    glue = session.client.return_value
    glue.exceptions.EntityNotFoundException = EntityNotFoundException
    glue.get_table.side_effect = [{}] * 9 + [EntityNotFoundException()]
    factory = Mock(return_value=athena)
    monkeypatch.setattr(cli, "Athena", factory)
    before = cli.snapshot(OUTPUTS, session=session)
    assert factory.call_args.args[1] == "reader"
    assert len(before["tables"]) == 10
    assert before["tables"]["sec_live_curated.geo_ranges"] == {"status": "missing"}
    assert len(before["benchmarks"]) == 3
    for row in before["benchmarks"].values():
        assert row == {
            "status": "empty",
            "data_scanned_bytes": 11,
            "engine_execution_time_ms": 4,
            "total_execution_time_ms": 9,
        }
    assert all(s.startswith("SELECT") for s, _, _ in athena.calls)
    after = {
        "tables": {"sec_live_staged.api_activity": {"data_file_count": 2}},
        "benchmarks": {"obs_baseline_scan": {"engine_execution_time_ms": 2}},
    }
    changes = cli.deltas(before, after)
    assert changes["tables"]["sec_live_staged.api_activity"]["data_file_count"] == 2
    assert changes["benchmarks"]["obs_baseline_scan"]["engine_execution_time_ms"] == -2
    md = cli.markdown({"env": "security-live", "before": before, "after": after, "deltas": changes})
    assert "| obs_baseline_scan | engine_execution_time_ms | 4 | 2 | -2 |" in md


def test_measure_writes_json_even_in_markdown_mode(tmp_path, monkeypatch, capsys):
    out = tmp_path / "report.json"
    readings = iter([5, 1])
    calls = []

    def snapshot(outputs, *, session):
        calls.append("snapshot")
        return {"tables": {TABLE: {"data_file_count": next(readings)}}, "benchmarks": {}}

    def run(outputs, *, session, owner, force_optimize):
        calls.append(owner)
        assert force_optimize
        return {
            "cycle": {
                "tables_maintained": 1,
                "tables_optimized": 1,
                "tables_vacuumed": 1,
                "tables_deferred": 0,
            }
        }

    monkeypatch.setattr(cli, "terraform_outputs", lambda env: OUTPUTS)
    monkeypatch.setattr(cli.boto3, "Session", Mock())
    monkeypatch.setattr(cli, "snapshot", snapshot)
    monkeypatch.setattr(cli, "run", run)
    cli.main(
        [
            "--env",
            "security-replay",
            "--action",
            "measure",
            "--owner",
            "cycle",
            "--markdown",
            "--out",
            str(out),
            "--force-optimize",
        ]
    )
    assert calls == ["snapshot", "cycle", "snapshot"]
    assert json.loads(out.read_text())["deltas"]["tables"][TABLE]["data_file_count"] == -4
    assert "| data_file_count | 5 | 1 | -4 |" in capsys.readouterr().out


def test_file_stats_on_local_parquet_compaction(tmp_path):
    import duckdb

    with duckdb.connect() as db:
        db.execute("CREATE SCHEMA staged")
        db.execute("""CREATE TABLE staged."api_activity$files"
            (content INTEGER, file_size_in_bytes BIGINT, record_count BIGINT)""")
        db.execute("CREATE TABLE events AS SELECT range AS event_id FROM range(5000)")
        for parts in (5, 1):
            db.execute('DELETE FROM staged."api_activity$files"')
            for i in range(parts):
                path = tmp_path / f"events-{parts}-{i}.parquet"
                db.sql(
                    "SELECT * FROM events WHERE event_id % ? = ? ORDER BY event_id",
                    params=[parts, i],
                ).write_parquet(str(path), compression="zstd")
                rows = db.execute("SELECT count(*) FROM read_parquet(?)", [str(path)]).fetchone()[0]
                db.execute(
                    'INSERT INTO staged."api_activity$files" VALUES (0, ?, ?)',
                    [path.stat().st_size, rows],
                )
            stats = db.execute(sql.files_stats_sql(TABLE)).fetchone()
            assert stats[0] == stats[6] == parts
            assert stats[1] == 0 and stats[7] == 5000
            assert stats[2] > 0 and stats[4] <= stats[3] <= stats[5]
            print(parts, stats)


def test_maintain_lambda_alarms_configured():
    alarms = resources("aws_cloudwatch_metric_alarm")
    for name, metric in (
        ("maintain_lambda_errors", "Errors"),
        ("maintain_lambda_throttles", "Throttles"),
    ):
        assert name in alarms
        setting(alarms[name], "count", "var.enable_merge ? 1 : 0")
        setting(alarms[name], "namespace", '"AWS/Lambda"')
        setting(alarms[name], "metric_name", f'"{metric}"')
        setting(alarms[name], "alarm_actions", "[aws_sns_topic.ops.arn]")
        assert "aws_lambda_function.maintain[0].function_name" in alarms[name]
