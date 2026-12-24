"""Offline tests for pipeline/dbt_job.py, transform/handler.py, daily_dbt DAG, and dbt CI (#32)."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from orchestration.airflow.dags import daily_dbt
from pipeline import dbt_job
from tools import dbt_ci, dbt_daily
from transform import handler as dbt_handler


def test_dbt_starter_schedule_and_manual_inputs():
    now = lambda: datetime(2026, 12, 16, 5, 1, 2, tzinfo=UTC)  # noqa: E731
    name, payload = dbt_job.start_input({"scheduled_time": "2026-12-16T05:00:00Z"}, now)
    assert name == "daily-20261216"
    assert payload == {"run_date": "2026-12-16", "trigger": "schedule", "vars": {}}

    name_m, payload_m = dbt_job.start_input(
        {"manual": True, "run_date": "2026-12-15", "vars": {"start": "2026-12-14"}},
        now,
    )
    assert name_m == "manual-20261216T050102Z"
    assert payload_m == {
        "run_date": "2026-12-15",
        "trigger": "manual",
        "vars": {"start": "2026-12-14"},
    }

    for bad in [
        {},
        {"manual": False},
        {"scheduled_time": "2026-12-16T05:00:00"},
        {"manual": True, "run_date": "2026-12-15"},
        {"manual": True, "vars": {"unknown_var": "x"}},
        {"manual": True, "vars": {"start": "bad-date"}},
        {"manual": True, "run_date": "not-a-date"},
    ]:
        with pytest.raises(ValueError):
            dbt_job.start_input(bad, now)


def test_dbt_starter_is_self_contained_without_pipeline_merge():
    source = (dbt_ci.ROOT / "pipeline/dbt_job.py").read_text()
    assert "pipeline.merge" not in source


def test_dbt_starter_handles_duplicates_and_existing_execution():
    class AlreadyExists(Exception):
        pass

    class FakeStates:
        exceptions = SimpleNamespace(ExecutionAlreadyExists=AlreadyExists)

        def __init__(self, mode="ok"):
            self.mode = mode
            self.calls = []

        def start_execution(self, **kwargs):
            self.calls.append(kwargs)
            if self.mode == "exists":
                raise AlreadyExists("dup")
            if self.mode == "stale":
                return {"startDate": datetime(2026, 12, 16, 4, 59, 0, tzinfo=UTC)}
            return {"startDate": datetime(2026, 12, 16, 5, 0, 0, tzinfo=UTC)}

    now = lambda: datetime(2026, 12, 16, 5, 0, 0, tzinfo=UTC)  # noqa: E731
    out_ok = dbt_job.start(
        {"scheduled_time": "2026-12-16T05:00:00Z"},
        states=FakeStates("ok"),
        state_machine_arn="arn:aws:states:us-east-1:111111111111:stateMachine:sm",
        now=now,
    )
    assert out_ok["started"] is True

    out_dup = dbt_job.start(
        {"scheduled_time": "2026-12-16T05:00:00Z"},
        states=FakeStates("exists"),
        state_machine_arn="arn:aws:states:us-east-1:111111111111:stateMachine:sm",
        now=now,
    )
    assert out_dup == {"started": False, "reason": "duplicate", "name": "daily-20261216"}

    out_stale = dbt_job.start(
        {"scheduled_time": "2026-12-16T05:00:00Z"},
        states=FakeStates("stale"),
        state_machine_arn="arn:aws:states:us-east-1:111111111111:stateMachine:sm",
        now=now,
    )
    assert out_stale["started"] is False


def _make_fake_aws(bucket: str, curated_db: str, *, existing_locs: dict[str, tuple[str, str]]):
    class FakeGlue:
        def __init__(self):
            self.tables: dict[str, dict] = {}
            self.updated: list[dict] = []
            self.deleted_tables: list[str] = []
            for name, (loc, prev_loc) in existing_locs.items():
                params = {"sec_lake:previous_location": prev_loc} if prev_loc else {}
                self.tables[name] = {
                    "Name": name,
                    "StorageDescriptor": {"Location": loc, "Columns": []},
                    "PartitionKeys": [],
                    "TableType": "EXTERNAL_TABLE",
                    "Parameters": params,
                }

        def get_table(self, DatabaseName, Name):  # noqa: N803
            if Name not in self.tables:
                exc = RuntimeError("missing")
                exc.response = {"Error": {"Code": "EntityNotFoundException"}}
                raise exc
            return {"Table": self.tables[Name]}

        def create_table(self, DatabaseName, TableInput):  # noqa: N803
            self.tables[TableInput["Name"]] = TableInput
            self.updated.append(TableInput)

        def update_table(self, DatabaseName, TableInput):  # noqa: N803
            self.tables[TableInput["Name"]] = TableInput
            self.updated.append(TableInput)

        def delete_table(self, DatabaseName, Name):  # noqa: N803
            self.deleted_tables.append(Name)
            self.tables.pop(Name, None)

    class FakeS3:
        def __init__(self):
            self.deleted_prefixes: list[str] = []

        def get_paginator(self, name):
            assert name == "list_objects_v2"
            outer = self

            class Paginator:
                def paginate(self, Bucket, Prefix):  # noqa: N803
                    outer.deleted_prefixes.append(Prefix)
                    yield {"Contents": [{"Key": f"{Prefix}metadata/v1.json"}]}

            return Paginator()

        def delete_objects(self, Bucket, Delete):  # noqa: N803
            return {}

    class FakeAthena:
        def __init__(self, row_count: int = 42):
            self.row_count = row_count
            self.executed: list[tuple[str, dict]] = []

        def execute(self, statement, **kwargs):
            self.executed.append((statement, kwargs))
            return SimpleNamespace(rows=[[str(self.row_count)]], updated=None)

    return FakeGlue(), FakeS3(), FakeAthena()


def test_transform_handler_build_and_audit(tmp_path):
    cfg = dbt_handler.Config(
        workgroup="sec-replay-dbt",
        platform_bucket="sec-replay-platform-example",
        landing_db="sec_replay_landing",
        staged_db="sec_replay_staged",
        curated_db="sec_replay_curated",
        run_log_table="sec_replay_ops.run_log",
        env_name="replay",
        profiles_dir=tmp_path / "profiles",
        target_path=tmp_path / "target",
        log_path=tmp_path / "logs",
    )

    seen_args = []
    bucket = cfg.platform_bucket
    curated = cfg.curated_db
    old_dim_loc = f"s3://{bucket}/warehouse/{curated}/dim_principal_data/20261215T050000Z_old"
    superseded_dim_loc = (
        f"s3://{bucket}/warehouse/{curated}/dim_principal_data/20261214T050000Z_older"
    )
    old_geo_loc = f"s3://{bucket}/warehouse/{curated}/geo_ranges/uuid-prev"
    glue, s3, athena = _make_fake_aws(
        bucket,
        curated,
        existing_locs={
            "dim_principal": (old_dim_loc, superseded_dim_loc),
            "geo_ranges": (old_geo_loc, ""),
        },
    )

    def fake_invoke(args):
        seen_args.append(args)
        model = args[args.index("--select") + 1]
        dbt_vars = json.loads(args[args.index("--vars") + 1])
        assert "stage_location" not in dbt_vars
        written_profile = yaml.safe_load((cfg.profiles_dir / "profiles.yml").read_text())
        replay_out = written_profile["security_event_lake"]["outputs"]["replay"]
        assert replay_out["s3_data_naming"] == "unique"
        assert replay_out["s3_data_dir"].startswith(
            f"s3://{bucket}/warehouse/{curated}/{model}_data/"
        )
        stage_table = f"{model}{dbt_vars['stage_suffix']}"
        glue.tables[stage_table] = {
            "Name": stage_table,
            "StorageDescriptor": {"Location": f"{replay_out['s3_data_dir']}/uuid-1", "Columns": []},
            "PartitionKeys": [],
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"table_type": "ICEBERG"},
        }
        (cfg.target_path / "run_results.json").write_text(
            json.dumps(
                {
                    "elapsed_time": 4.25,
                    "results": [
                        {
                            "unique_id": f"model.security_event_lake.{model}",
                            "status": "success",
                            "adapter_response": {"data_scanned_in_bytes": 1024},
                        },
                        {
                            "unique_id": f"test.security_event_lake.not_null_{model}",
                            "status": "pass",
                            "adapter_response": {"data_scanned_in_bytes": 256},
                        },
                    ],
                }
            )
        )
        return True, None

    out = dbt_handler.run_dbt_step(
        {"step": "build", "select": ["dim_principal", "geo_ranges"]},
        config=cfg,
        invoke=fake_invoke,
        glue=glue,
        s3=s3,
        athena=athena,
        now=lambda: datetime(2026, 12, 16, 5, 0, 0, tzinfo=UTC),
    )
    assert out["status"] == "succeeded"
    assert out["passed"] == 4
    assert out["failed"] == 0
    assert out["bytes_scanned"] == 2560
    assert out["rows_out"] == 84
    written_profile = yaml.safe_load((cfg.profiles_dir / "profiles.yml").read_text())
    replay_out = written_profile["security_event_lake"]["outputs"]["replay"]
    assert replay_out["work_group"] == "sec-replay-dbt"
    assert replay_out["s3_data_naming"] == "unique"
    assert "--select" in seen_args[0]

    # Previous live snapshot stays intact; only the two-generations-old snapshot is reclaimed.
    assert glue.tables["dim_principal"]["Parameters"]["sec_lake:previous_location"] == old_dim_loc
    assert glue.tables["geo_ranges"]["Parameters"]["sec_lake:previous_location"] == old_geo_loc
    assert s3.deleted_prefixes == [
        f"warehouse/{curated}/dim_principal_data/20261214T050000Z_older/"
    ]
    assert all(
        name.startswith(("dim_principal__stage_", "geo_ranges__stage_"))
        for name in glue.deleted_tables
    )

    with pytest.raises(ValueError, match="invalid dbt selector"):
        dbt_handler.validate_select(["--full-refresh"])

    # Failed staged build must NOT promote and must clean up only the failed staging prefix.
    fail_glue, fail_s3, fail_athena = _make_fake_aws(
        bucket, curated, existing_locs={"geo_ranges": (old_geo_loc, "")}
    )

    def failing_invoke(args):
        dbt_vars = json.loads(args[args.index("--vars") + 1])
        written_profile = yaml.safe_load((cfg.profiles_dir / "profiles.yml").read_text())
        s3_dir = written_profile["security_event_lake"]["outputs"]["replay"]["s3_data_dir"]
        stage_table = f"geo_ranges{dbt_vars['stage_suffix']}"
        fail_glue.tables[stage_table] = {
            "Name": stage_table,
            "StorageDescriptor": {"Location": f"{s3_dir}/uuid-fail", "Columns": []},
            "PartitionKeys": [],
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {},
        }
        (cfg.target_path / "run_results.json").write_text(
            json.dumps({"results": [{"unique_id": "test.fail", "status": "fail"}]})
        )
        return False, None

    with pytest.raises(dbt_handler.DbtJobError):
        dbt_handler.run_dbt_step(
            {"step": "build", "select": ["geo_ranges"]},
            config=cfg,
            invoke=failing_invoke,
            glue=fail_glue,
            s3=fail_s3,
            athena=fail_athena,
            now=lambda: datetime(2026, 12, 16, 5, 1, 0, tzinfo=UTC),
        )
    assert fail_glue.updated == []
    assert fail_glue.tables["geo_ranges"]["StorageDescriptor"]["Location"] == old_geo_loc
    assert len(fail_s3.deleted_prefixes) == 1
    assert fail_s3.deleted_prefixes[0].startswith(f"warehouse/{curated}/geo_ranges_data/")

    # Empty dim_principal is allowed in replay (no IAM snapshots seeded), never in live.
    replay_empty_glue, replay_empty_s3, replay_empty_athena = _make_fake_aws(
        bucket, curated, existing_locs={}
    )
    replay_empty_athena.row_count = 0

    def _empty_invoke(target_name):
        def _run(args):
            model = args[args.index("--select") + 1]
            dbt_vars = json.loads(args[args.index("--vars") + 1])
            written_profile = yaml.safe_load((cfg.profiles_dir / "profiles.yml").read_text())
            s3_dir = written_profile["security_event_lake"]["outputs"][target_name]["s3_data_dir"]
            stage_table = f"{model}{dbt_vars['stage_suffix']}"
            replay_empty_glue.tables[stage_table] = {
                "Name": stage_table,
                "StorageDescriptor": {"Location": f"{s3_dir}/uuid-empty", "Columns": []},
                "PartitionKeys": [],
                "TableType": "EXTERNAL_TABLE",
                "Parameters": {},
            }
            (cfg.target_path / "run_results.json").write_text(
                json.dumps(
                    {
                        "elapsed_time": 1.0,
                        "results": [{"unique_id": f"model.{model}", "status": "success"}],
                    }
                )
            )
            return True, None

        return _run

    empty_out = dbt_handler.run_dbt_step(
        {"step": "build", "select": ["dim_principal"]},
        config=cfg,
        invoke=_empty_invoke("replay"),
        glue=replay_empty_glue,
        s3=replay_empty_s3,
        athena=replay_empty_athena,
        now=lambda: datetime(2026, 12, 16, 5, 2, 0, tzinfo=UTC),
    )
    assert empty_out["rows_out"] == 0
    live_cfg = dbt_handler.Config(**{**cfg.__dict__, "env_name": "live"})
    with pytest.raises(dbt_handler.DbtJobError, match="refusing to promote empty dim_principal"):
        dbt_handler.run_dbt_step(
            {"step": "build", "select": ["dim_principal"]},
            config=live_cfg,
            invoke=_empty_invoke("live"),
            glue=replay_empty_glue,
            s3=replay_empty_s3,
            athena=replay_empty_athena,
            now=lambda: datetime(2026, 12, 16, 5, 3, 0, tzinfo=UTC),
        )

    # Audit success writes real rows_out and bytes_scanned (rows_in = 0), and is idempotent.
    audit_athena = SimpleNamespace(executed=[], existing_count=0)

    def _audit_exec(statement, **kwargs):
        audit_athena.executed.append((statement, kwargs))
        if kwargs.get("check") == "audit_exists":
            return SimpleNamespace(rows=[[str(audit_athena.existing_count)]], updated=None)
        return SimpleNamespace(rows=[], updated=None)

    audit_athena.execute = _audit_exec
    audit_out = dbt_handler.audit_run(
        {
            "step": "audit",
            "run_date": "2026-12-16",
            "execution_arn": "arn:aws:states:us-east-1:111111111111:execution:sm:daily-20261216",
            "started_at": "2026-12-16T05:00:00Z",
            "dimensions_result": {"passed": 31, "rows_out": 84, "bytes_scanned": 2000},
            "views_result": {"passed": 2, "bytes_scanned": 500},
            "observations_result": {"passed": 10, "rows_out": 16, "bytes_scanned": 300},
        },
        config=cfg,
        athena=audit_athena,
        maintain_result={"bytes_scanned": 123},
        now=lambda: datetime(2026, 12, 16, 5, 1, 5, tzinfo=UTC),
    )
    assert audit_out["status"] == "succeeded"
    assert audit_out["passed"] == 43
    assert audit_out["rows_out"] == 100
    assert audit_out["bytes_scanned"] == 2800
    assert audit_out["duration_ms"] == 65_000
    assert audit_out["deduplicated"] is False
    assert "'daily_dbt'" in audit_athena.executed[1][0]
    assert "'daily-20261216'" in audit_athena.executed[1][0]

    # Retrying an already-recorded audit row skips the INSERT.
    audit_athena.existing_count = 1
    dup_out = dbt_handler.audit_run(
        {
            "step": "audit",
            "run_date": "2026-12-16",
            "execution_arn": "arn:aws:states:us-east-1:111111111111:execution:sm:daily-20261216",
            "started_at": "2026-12-16T05:00:00Z",
        },
        config=cfg,
        athena=audit_athena,
        now=lambda: datetime(2026, 12, 16, 5, 1, 6, tzinfo=UTC),
    )
    assert dup_out["deduplicated"] is True
    assert len(audit_athena.executed) == 3

    audit_athena.existing_count = 0
    fail_audit = dbt_handler.audit_run(
        {
            "step": "audit",
            "status": "failed",
            "run_date": "2026-12-16",
            "execution_arn": "arn:aws:states:us-east-1:111111111111:execution:sm:daily-20261216",
            "started_at": "2026-12-16T05:00:00Z",
            "error": {"Error": "DbtJobError", "Cause": "sensitive SQL omitted"},
        },
        config=cfg,
        athena=audit_athena,
        now=lambda: datetime(2026, 12, 16, 5, 0, 10, tzinfo=UTC),
    )
    assert fail_audit["status"] == "failed"
    assert fail_audit["error"] == "DbtJobError"
    assert "sensitive SQL omitted" not in audit_athena.executed[4][0]


def test_airflow_dag_defaults_to_replay_and_builds_commands(monkeypatch):
    monkeypatch.delenv("SEC_LAKE_DBT_ENV", raising=False)
    assert daily_dbt.resolve_env() == "security-replay"
    with pytest.raises(ValueError):
        daily_dbt.resolve_env("prod")

    default_dim_cmd = daily_dbt.build_dbt_command(daily_dbt.DAILY_DBT_STEPS[0])
    assert "{{ data_interval_end | ds }}" in default_dim_cmd
    assert "--run-id" in default_dim_cmd
    assert "airflow-{{ run_id | replace('+', '_') }}" in default_dim_cmd
    assert "--started-at" in default_dim_cmd
    assert "--state-dir" in default_dim_cmd
    assert "/tmp/sec-lake-dbt/{{ run_id | replace('+', '_') }}" in default_dim_cmd  # noqa: S108

    # Simulate Airflow 2.10 run_id after the Jinja replace filter runs.
    sanitized_airflow_id = "airflow-" + "scheduled__2026-12-21T05:00:00+00:00".replace("+", "_")
    assert dbt_handler.RUN_ID_RE.match(sanitized_airflow_id)

    dim_cmd = daily_dbt.build_dbt_command(daily_dbt.DAILY_DBT_STEPS[0], ds="2026-12-16")
    assert dim_cmd[:6] == ["python3", "-m", "tools.dbt_daily", "--env", "security-replay", "--step"]
    assert "dim_principal" in dim_cmd and "geo_ranges" in dim_cmd
    obs_cmd = daily_dbt.build_dbt_command(daily_dbt.DAILY_DBT_STEPS[2], ds="2026-12-16")
    assert "obs_principal_operation_daily" in obs_cmd and "obs_key_location_daily" in obs_cmd
    maintain_cmd = daily_dbt.build_dbt_command(daily_dbt.DAILY_DBT_STEPS[3])
    assert maintain_cmd[6] == "maintain" and "--select" not in maintain_cmd
    audit_cmd = daily_dbt.build_dbt_command(daily_dbt.DAILY_DBT_STEPS[4], ds="2026-12-16")
    assert "--step" in audit_cmd and "audit" in audit_cmd


def test_dbt_ci_seeds_runs_and_cleans_views_tables_and_s3():
    db = dbt_ci.database_name(datetime(2026, 12, 16, 6, 0, 0, tzinfo=UTC), "abcd1234")
    assert db == "ci_dbt_20261216060000_abcd1234"
    assert dbt_ci.ci_value_sql([], "array<string>") == "CAST(ARRAY[] AS array(varchar))"
    assert dbt_ci.ci_value_sql(["ReadOnlyAccess"], "array<string>") == "ARRAY['ReadOnlyAccess']"

    seeds = dbt_ci.build_seed_data()
    assert set(seeds) == {
        "iam_inventory",
        "geoip_city_blocks_ipv4",
        "geoip_city_locations_en",
        "geoip_asn_blocks_ipv4",
        "authentication",
        "api_activity",
    }

    statements = []

    class FakeAthena:
        def get_work_group(self, WorkGroup):  # noqa: N803
            return {
                "WorkGroup": {
                    "Configuration": {
                        "ResultConfiguration": {
                            "OutputLocation": "s3://sec-live-platform-example/athena-results/ci/"
                        }
                    }
                }
            }

        def start_query_execution(
            self, QueryString, WorkGroup, ClientRequestToken, ResultReuseConfiguration
        ):  # noqa: N803
            qid = f"q-{len(statements)}"
            statements.append(QueryString)
            return {"QueryExecutionId": qid}

        def get_query_execution(self, QueryExecutionId):  # noqa: N803
            return {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}

        def get_paginator(self, name):
            assert name == "get_query_results"

            class Paginator:
                def paginate(self, QueryExecutionId):  # noqa: N803
                    sql = statements[int(QueryExecutionId.split("-")[1])]
                    val = "5" if "obs_principal_operation_daily" in sql else "6"
                    yield {
                        "ResultSet": {"Rows": [{"Data": [{}]}, {"Data": [{"VarCharValue": val}]}]}
                    }

            return Paginator()

    class FakeGlue:
        def get_paginator(self, name):
            assert name == "get_tables"

            class Paginator:
                def paginate(self, DatabaseName):  # noqa: N803
                    yield {
                        "TableList": [
                            {"Name": "v_authentication", "TableType": "VIRTUAL_VIEW"},
                            {"Name": "dim_principal", "TableType": "EXTERNAL_TABLE"},
                        ]
                    }

            return Paginator()

    deleted_keys = []

    class FakeS3:
        def get_paginator(self, name):
            assert name == "list_objects_v2"

            class Paginator:
                def paginate(self, Bucket, Prefix):  # noqa: N803
                    yield {"Contents": [{"Key": f"{Prefix}dim_principal/p.parquet"}]}

            return Paginator()

        def delete_objects(self, Bucket, Delete):  # noqa: N803
            deleted_keys.extend(obj["Key"] for obj in Delete["Objects"])
            return {}

    def fake_dbt(args):
        target = Path(args[args.index("--target-path") + 1])
        target.mkdir(parents=True, exist_ok=True)
        (target / "run_results.json").write_text(
            json.dumps({"results": [{"unique_id": "model.ok", "status": "success"}]})
        )
        return True, None

    out = io.StringIO()
    failures = dbt_ci.run(
        FakeAthena(),
        FakeGlue(),
        FakeS3(),
        "sec-live-ci",
        db,
        dbt_invoke=fake_dbt,
        out=out,
    )
    assert failures == 0, out.getvalue()
    text = out.getvalue()
    assert "seeded 6 source tables" in text
    assert "dbt build: 1 passed, 0 failed" in text
    assert "dbt build (incremental): 1 passed, 0 failed" in text
    assert "dbt build (empty no-op): 1 passed, 0 failed" in text
    assert "dbt build (full rebuild): 1 passed, 0 failed" in text
    assert "dbt-ci: 0 failure(s)" in text
    assert "sec-live-platform-example" not in text

    drop_view_idx = next(i for i, s in enumerate(statements) if s.startswith("DROP VIEW"))
    drop_tbl_idx = next(i for i, s in enumerate(statements) if s.startswith("DROP TABLE"))
    drop_db_idx = next(i for i, s in enumerate(statements) if s.startswith("DROP DATABASE"))
    assert drop_view_idx < drop_tbl_idx < drop_db_idx
    assert deleted_keys == [f"warehouse/{db}/dim_principal/p.parquet"]


def test_dbt_daily_validates_env_and_image_push_command(monkeypatch):
    with pytest.raises(ValueError):
        dbt_daily.terraform_outputs("prod")

    cmds = []
    updated_lambdas = []
    waited = []

    def fake_run(argv, **kwargs):
        cmds.append(argv)
        if argv[:1] == ["terraform"]:
            return SimpleNamespace(
                stdout=json.dumps(
                    {
                        "dbt_ecr_repository_url": {
                            "value": "111111111111.dkr.ecr.us-east-1.amazonaws.com/sec-replay-dbt"
                        },
                        "dbt_function_name": {"value": "sec-replay-daily-dbt"},
                    }
                )
            )
        return SimpleNamespace(stdout="")

    import base64

    token = base64.b64encode(b"AWS:secret-token").decode()
    digest = "sha256:" + "a" * 64

    class FakeSession:
        def __init__(self, **kwargs):
            pass

        def client(self, service, **kwargs):
            if service == "ecr":
                return SimpleNamespace(
                    get_authorization_token=lambda: {
                        "authorizationData": [{"authorizationToken": token}]
                    },
                    describe_images=lambda **kw: {"imageDetails": [{"imageDigest": digest}]},
                )
            assert service == "lambda"
            return SimpleNamespace(
                update_function_code=lambda **kw: updated_lambdas.append(kw),
                get_waiter=lambda name: SimpleNamespace(
                    wait=lambda **kw: waited.append((name, kw))
                ),
            )

    monkeypatch.setattr(dbt_daily.boto3, "Session", FakeSession)
    uri = dbt_daily.push_image("security-replay", tag="latest", run=fake_run)
    expected_uri = f"111111111111.dkr.ecr.us-east-1.amazonaws.com/sec-replay-dbt@{digest}"
    assert uri == expected_uri
    assert cmds[1][:4] == ["docker", "build", "--platform", "linux/amd64"]
    assert updated_lambdas == [{"FunctionName": "sec-replay-daily-dbt", "ImageUri": expected_uri}]
    assert waited == [("function_updated_v2", {"FunctionName": "sec-replay-daily-dbt"})]


def test_dbt_daily_run_local_without_terraform_and_state_dir_handoff(tmp_path, monkeypatch):
    outputs_file = tmp_path / "outputs.json"
    outputs_file.write_text(
        json.dumps(
            {
                "platform": {
                    "value": {
                        "dbt_workgroup": "sec-replay-dbt",
                        "platform_bucket": "sec-replay-platform-example",
                        "run_log_table": "sec_replay_ops.run_log",
                    }
                },
                "landing_database_name": {"value": "sec_replay_landing"},
                "staged_database_name": {"value": "sec_replay_staged"},
            }
        )
    )
    state_dir = tmp_path / "run-state"
    glue, s3, _ = _make_fake_aws(
        "sec-replay-platform-example", "sec_replay_curated", existing_locs={}
    )
    queries: list[str] = []

    class FakeAthenaClient:
        def start_query_execution(self, QueryString, **kw):  # noqa: N803
            queries.append(QueryString)
            return {"QueryExecutionId": f"q-{len(queries)}"}

        def get_query_execution(self, QueryExecutionId):  # noqa: N803
            return {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}

        def get_paginator(self, name):
            assert name == "get_query_results"

            def _paginate(**kw):
                qid = int(kw["QueryExecutionId"].split("-")[1])
                sql = queries[qid - 1]
                val = "0" if "run_log" in sql else "7"
                return [
                    {"ResultSet": {"Rows": [{"Data": [{}]}, {"Data": [{"VarCharValue": val}]}]}}
                ]

            return SimpleNamespace(paginate=_paginate)

    def fake_session_factory(**kw):
        return SimpleNamespace(
            client=lambda service, **ckw: {
                "athena": FakeAthenaClient(),
                "glue": glue,
                "s3": s3,
            }[service]
        )

    def fail_terraform(*args, **kwargs):
        raise AssertionError("terraform must not be invoked when outputs_file is provided")

    def fake_dbt_invoke(args):
        model = args[args.index("--select") + 1]
        dbt_vars = json.loads(args[args.index("--vars") + 1])
        target_dir = Path(args[args.index("--target-path") + 1])
        target_dir.mkdir(parents=True, exist_ok=True)
        if "stage_suffix" in dbt_vars:
            profiles_dir = Path(args[args.index("--profiles-dir") + 1])
            prof = yaml.safe_load((profiles_dir / "profiles.yml").read_text())
            s3_dir = prof["security_event_lake"]["outputs"]["replay"]["s3_data_dir"]
            st = f"{model}{dbt_vars['stage_suffix']}"
            glue.tables[st] = {
                "Name": st,
                "StorageDescriptor": {"Location": f"{s3_dir}/uuid-local", "Columns": []},
                "PartitionKeys": [],
                "TableType": "EXTERNAL_TABLE",
                "Parameters": {},
            }
        (target_dir / "run_results.json").write_text(
            json.dumps(
                {
                    "elapsed_time": 1.0,
                    "results": [
                        {
                            "unique_id": f"model.{model}",
                            "status": "success",
                            "adapter_response": {"data_scanned_in_bytes": 512},
                        }
                    ],
                }
            )
        )
        return True, None

    airflow_run_id = "airflow-" + "scheduled__2026-12-21T05:00:00+00:00".replace("+", "_")
    dbt_daily.run_local(
        "security-replay",
        step="build",
        select=["dim_principal"],
        run_date="2026-12-16",
        run_id=airflow_run_id,
        started_at="2026-12-16T05:00:00Z",
        state_dir=state_dir,
        outputs_file=outputs_file,
        run=fail_terraform,
        session_factory=fake_session_factory,
        dbt_invoke=fake_dbt_invoke,
    )
    dbt_daily.run_local(
        "security-replay",
        step="build",
        select=["v_authentication", "v_api_activity"],
        run_date="2026-12-16",
        run_id=airflow_run_id,
        started_at="2026-12-16T05:00:00Z",
        state_dir=state_dir,
        outputs_file=outputs_file,
        run=fail_terraform,
        session_factory=fake_session_factory,
        dbt_invoke=fake_dbt_invoke,
    )
    monkeypatch.setattr(dbt_daily, "maintain_curated", lambda *args, **kw: {"bytes_scanned": 123})
    dbt_daily.run_local(
        "security-replay",
        step="maintain",
        run_date="2026-12-16",
        run_id=airflow_run_id,
        state_dir=state_dir,
        outputs_file=outputs_file,
        run=fail_terraform,
        session_factory=fake_session_factory,
    )
    assert json.loads((state_dir / "maintain.json").read_text()) == {"bytes_scanned": 123}
    audit_res = dbt_daily.run_local(
        "security-replay",
        step="audit",
        run_date="2026-12-16",
        run_id=airflow_run_id,
        started_at="2026-12-16T05:00:00Z",
        state_dir=state_dir,
        outputs_file=outputs_file,
        run=fail_terraform,
        session_factory=fake_session_factory,
    )
    assert audit_res["audit"]["run_id"] == airflow_run_id
    assert audit_res["audit"]["rows_out"] == 7
    assert audit_res["audit"]["bytes_scanned"] == 1024
    assert not state_dir.exists()


def test_dbt_ci_workflow_scopes_oidc_to_job_and_repo_prs():
    wf = (dbt_ci.ROOT / ".github/workflows/dbt-ci.yml").read_text()
    assert "id-token" not in wf.split("jobs:\n", 1)[0]
    assert "id-token: write" in wf
    assert "github.event.pull_request.head.repo.full_name == github.repository" in wf
    assert "role/sec-ci-rules-security" in wf
    assert "'ingestion/**'" in wf
    assert "'tools/rule_fixtures.py'" in wf
    assert "'tools/rules_athena.py'" in wf
    assert "'pipeline/merge_sql.py'" in wf
    assert 'DBT_SEND_ANONYMOUS_USAGE_STATS: "false"' in wf


def test_ambiguous_glue_update_does_not_delete_promoted_staging_prefix(tmp_path):
    cfg = dbt_handler.Config(
        workgroup="sec-replay-dbt",
        platform_bucket="sec-replay-platform-example",
        landing_db="sec_replay_landing",
        staged_db="sec_replay_staged",
        curated_db="sec_replay_curated",
        run_log_table="sec_replay_ops.run_log",
        env_name="replay",
        profiles_dir=tmp_path / "profiles",
        target_path=tmp_path / "target",
        log_path=tmp_path / "logs",
    )
    bucket, curated = cfg.platform_bucket, cfg.curated_db
    old_geo_loc = f"s3://{bucket}/warehouse/{curated}/geo_ranges/uuid-prev"
    glue, s3, athena = _make_fake_aws(
        bucket, curated, existing_locs={"geo_ranges": (old_geo_loc, "")}
    )

    def ambiguous_update(DatabaseName, TableInput):  # noqa: N803
        # Simulate server-side commit succeeding before transport error hits the client.
        glue.tables[TableInput["Name"]] = TableInput
        raise TimeoutError("simulated read timeout after commit")

    glue.update_table = ambiguous_update

    def make_ok_invoke(target_glue):
        def _invoke(args):
            model = args[args.index("--select") + 1]
            dbt_vars = json.loads(args[args.index("--vars") + 1])
            written_profile = yaml.safe_load((cfg.profiles_dir / "profiles.yml").read_text())
            s3_dir = written_profile["security_event_lake"]["outputs"]["replay"]["s3_data_dir"]
            stage_table = f"{model}{dbt_vars['stage_suffix']}"
            target_glue.tables[stage_table] = {
                "Name": stage_table,
                "StorageDescriptor": {"Location": f"{s3_dir}/uuid-new", "Columns": []},
                "PartitionKeys": [],
                "TableType": "EXTERNAL_TABLE",
                "Parameters": {"table_type": "ICEBERG"},
            }
            (cfg.target_path / "run_results.json").write_text(
                json.dumps({"results": [{"unique_id": f"model.{model}", "status": "success"}]})
            )
            return True, None

        return _invoke

    with pytest.raises(TimeoutError, match="read timeout"):
        dbt_handler.run_dbt_step(
            {"step": "build", "select": ["geo_ranges"]},
            config=cfg,
            invoke=make_ok_invoke(glue),
            glue=glue,
            s3=s3,
            athena=athena,
            now=lambda: datetime(2026, 12, 16, 5, 0, 0, tzinfo=UTC),
        )
    assert s3.deleted_prefixes == []

    # When both update_table and verifying get_table fail, fail safe and retain staging data.
    glue_2, s3_2, athena_2 = _make_fake_aws(
        bucket, curated, existing_locs={"geo_ranges": (old_geo_loc, "")}
    )
    get_calls = {"count": 0}
    real_get = glue_2.get_table

    def flaky_get(DatabaseName, Name):  # noqa: N803
        if Name == "geo_ranges":
            get_calls["count"] += 1
            if get_calls["count"] >= 2:
                raise ConnectionError("cannot verify Glue after timeout")
        return real_get(DatabaseName, Name)

    def fail_update(DatabaseName, TableInput):  # noqa: N803
        raise TimeoutError("simulated read timeout")

    glue_2.get_table = flaky_get
    glue_2.update_table = fail_update
    with pytest.raises(TimeoutError, match="read timeout"):
        dbt_handler.run_dbt_step(
            {"step": "build", "select": ["geo_ranges"]},
            config=cfg,
            invoke=make_ok_invoke(glue_2),
            glue=glue_2,
            s3=s3_2,
            athena=athena_2,
            now=lambda: datetime(2026, 12, 16, 5, 1, 0, tzinfo=UTC),
        )
    assert s3_2.deleted_prefixes == []


def test_lambda_mp_lock_fallback_when_semlock_missing(monkeypatch):
    import multiprocessing.context as mp_context
    import threading

    class BrokenCtx:
        def Lock(self):  # noqa: N802
            raise FileNotFoundError(2, "No such file or directory")

    orig_lock = mp_context.BaseContext.Lock
    orig_rlock = mp_context.BaseContext.RLock
    try:
        monkeypatch.setattr(dbt_handler.multiprocessing, "get_context", lambda *_args: BrokenCtx())
        dbt_handler._ensure_lambda_mp_locks()
        assert callable(mp_context.BaseContext.Lock)
        assert callable(mp_context.BaseContext.RLock)
        assert isinstance(mp_context.BaseContext().Lock(), type(threading.Lock()))
        assert isinstance(mp_context.BaseContext().RLock(), type(threading.RLock()))
    finally:
        mp_context.BaseContext.Lock = orig_lock
        mp_context.BaseContext.RLock = orig_rlock


@pytest.mark.parametrize("shared, expected", [(True, "2026-12-21"), (False, "2026-12-22")])
def test_geoip_resolver_prefers_shared_run_then_newest_nonempty_partition(shared, expected):
    tables = dbt_handler.GEOIP_TABLES
    glue, s3, _ = _make_fake_aws(
        "plat", "curated", existing_locs={name: (f"s3://raw/geoip/{name}", "") for name in tables}
    )

    def paginate(*, Bucket, Prefix, Delimiter=None):  # noqa: N803
        assert Bucket == "raw"
        name = Prefix.split("/")[1]
        if Delimiter:
            assert Delimiter == "/" and Prefix == f"geoip/{name}/"
            for day in (20, 21, 22, 23, 24):
                if day != 24 or name != tables[-1]:
                    yield {"CommonPrefixes": [{"Prefix": f"{Prefix}ingest_date=2026-12-{day}/"}]}
            return
        day = int(Prefix.rstrip("/")[-2:])
        assert day != 24
        yield {"Contents": [{"Key": Prefix + "_SUCCESS"}]}
        if day == 23 and name == tables[-1]:
            return
        run = "shared-run" if shared and day <= 21 else name
        suffix = "-part00" if name == tables[0] else ""
        yield {"Contents": [{"Key": f"{Prefix}{run}{suffix}.jsonl.gz"}]}

    s3.get_paginator = lambda name: SimpleNamespace(paginate=paginate)
    assert dbt_handler._resolve_latest_geoip_ingest_date(glue, s3, "landing") == expected


@pytest.mark.parametrize("source", ["missing", "iceberg", "no-prefix"])
def test_geoip_resolver_ignores_unsupported_sources(source):
    glue, s3, _ = _make_fake_aws("plat", "curated", existing_locs={})
    if source != "missing":
        glue.tables[dbt_handler.GEOIP_TABLES[0]] = {
            "Parameters": {"table_type": source},
            "StorageDescriptor": {
                "Location": "s3://raw/data/" if source == "iceberg" else "s3://raw/"
            },
        }
    assert dbt_handler._resolve_latest_geoip_ingest_date(glue, s3, "landing") is None


def _geoip_aws_with_archived_run():
    glue, s3, athena = _make_fake_aws(
        "plat",
        "curated",
        existing_locs={name: (f"s3://raw/geoip/{name}", "") for name in dbt_handler.GEOIP_TABLES},
    )
    files = {
        "2026-12-21": "254f8abd-478d-4a73-baf2-91b913364015-part00.jsonl.gz",
        "2026-12-22": "seed.synthgeo-abc123.jsonl.gz",
    }

    def paginate(*, Bucket, Prefix, Delimiter=None):  # noqa: N803
        if Delimiter:
            yield {"CommonPrefixes": [{"Prefix": f"{Prefix}ingest_date={day}/"} for day in files]}
        else:
            day = Prefix.rstrip("/").split("=")[-1]
            yield {"Contents": [{"Key": Prefix + files[day]}]}

    s3.get_paginator = lambda name: SimpleNamespace(paginate=paginate)
    return glue, s3, athena


def test_geoip_resolver_prefers_newer_seed_over_archived_run():
    glue, s3, _ = _geoip_aws_with_archived_run()
    assert dbt_handler._resolve_latest_geoip_ingest_date(glue, s3, "landing") == "2026-12-22"
    assert (
        dbt_handler._resolve_latest_geoip_ingest_date(glue, s3, "landing", refresh_run_id="missing")
        is None
    )


@pytest.mark.parametrize(
    "explicit, expected_date",
    [
        ({}, "2026-12-22"),
        ({"ingest_date": "2026-12-16"}, "2026-12-16"),
        ({"refresh_run_id": "254f8abd-478d-4a73-baf2-91b913364015"}, "2026-12-21"),
    ],
)
def test_geo_ranges_staged_build_respects_explicit_vars(tmp_path, explicit, expected_date):
    cfg = dbt_handler.Config(
        workgroup="dbt",
        platform_bucket="plat",
        landing_db="landing",
        staged_db="staged",
        curated_db="curated",
        run_log_table="ops.run_log",
        profiles_dir=tmp_path / "profiles",
        target_path=tmp_path / "target",
        log_path=tmp_path / "logs",
    )
    glue, s3, athena = _geoip_aws_with_archived_run()

    def invoke(args):
        variables = json.loads(args[args.index("--vars") + 1])
        name = "geo_ranges" + variables.pop("stage_suffix")
        assert variables == {**explicit, "ingest_date": expected_date}
        glue.tables[name] = {"Name": name, "StorageDescriptor": {"Location": "s3://plat/data/"}}
        return True, None

    dbt_handler._build_and_promote_dimension(
        "geo_ranges",
        explicit,
        config=cfg,
        runner=invoke,
        glue=glue,
        s3=s3,
        athena=athena,
        now=lambda: datetime.now(UTC),
    )
