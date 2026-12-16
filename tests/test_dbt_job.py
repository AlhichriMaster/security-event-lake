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

    def fake_invoke(args):
        seen_args.append(args)
        (cfg.target_path / "run_results.json").write_text(
            json.dumps(
                {
                    "elapsed_time": 4.25,
                    "results": [
                        {
                            "unique_id": "model.security_event_lake.dim_principal",
                            "status": "success",
                        },
                        {"unique_id": "test.security_event_lake.not_null_x", "status": "pass"},
                    ],
                }
            )
        )
        return True, None

    out = dbt_handler.run_dbt_step(
        {"step": "build", "select": ["dim_principal", "geo_ranges"]},
        config=cfg,
        invoke=fake_invoke,
    )
    assert out["status"] == "succeeded"
    assert out["passed"] == 2
    assert out["failed"] == 0
    written_profile = yaml.safe_load((cfg.profiles_dir / "profiles.yml").read_text())
    replay_out = written_profile["security_event_lake"]["outputs"]["replay"]
    assert replay_out["work_group"] == "sec-replay-dbt"
    assert replay_out["s3_data_naming"] == "schema_table_unique"
    assert "--select" in seen_args[0]

    with pytest.raises(ValueError, match="invalid dbt selector"):
        dbt_handler.validate_select(["--full-refresh"])

    def failing_invoke(args):
        (cfg.target_path / "run_results.json").write_text(
            json.dumps({"results": [{"unique_id": "test.fail", "status": "fail"}]})
        )
        return False, None

    with pytest.raises(dbt_handler.DbtJobError):
        dbt_handler.run_dbt_step(
            {"step": "test", "select": ["geo_ranges"]},
            config=cfg,
            invoke=failing_invoke,
        )

    executed = []

    class FakeAthena:
        def execute(self, statement, **kwargs):
            executed.append((statement, kwargs))

    audit_out = dbt_handler.audit_run(
        {
            "step": "audit",
            "run_date": "2026-12-16",
            "execution_arn": "arn:aws:states:us-east-1:111111111111:execution:sm:daily-20261216",
            "started_at": "2026-12-16T05:00:00Z",
            "dimensions_result": {"passed": 10},
            "views_result": {"passed": 2},
        },
        config=cfg,
        athena=FakeAthena(),
        now=lambda: datetime(2026, 12, 16, 5, 1, 5, tzinfo=UTC),
    )
    assert audit_out["passed"] == 12
    assert audit_out["duration_ms"] == 65_000
    assert "'daily_dbt'" in executed[0][0]
    assert "'daily-20261216'" in executed[0][0]


def test_airflow_dag_defaults_to_replay_and_builds_commands(monkeypatch):
    monkeypatch.delenv("SEC_LAKE_DBT_ENV", raising=False)
    assert daily_dbt.resolve_env() == "security-replay"
    with pytest.raises(ValueError):
        daily_dbt.resolve_env("prod")

    dim_cmd = daily_dbt.build_dbt_command(daily_dbt.DAILY_DBT_STEPS[0], ds="2026-12-16")
    assert dim_cmd[:6] == ["python3", "-m", "tools.dbt_daily", "--env", "security-replay", "--step"]
    assert "dim_principal" in dim_cmd and "geo_ranges" in dim_cmd
    audit_cmd = daily_dbt.build_dbt_command(daily_dbt.DAILY_DBT_STEPS[2], ds="2026-12-16")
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

    def fake_run(argv, **kwargs):
        cmds.append(argv)
        if argv[:1] == ["terraform"]:
            return SimpleNamespace(
                stdout=json.dumps(
                    {
                        "dbt_ecr_repository_url": {
                            "value": "111111111111.dkr.ecr.us-east-1.amazonaws.com/sec-replay-dbt"
                        }
                    }
                )
            )
        return SimpleNamespace(stdout="")

    import base64

    token = base64.b64encode(b"AWS:secret-token").decode()

    class FakeSession:
        def __init__(self, **kwargs):
            pass

        def client(self, service, **kwargs):
            assert service == "ecr"
            return SimpleNamespace(
                get_authorization_token=lambda: {
                    "authorizationData": [{"authorizationToken": token}]
                }
            )

    monkeypatch.setattr(dbt_daily.boto3, "Session", FakeSession)
    uri = dbt_daily.push_image("security-replay", tag="latest", run=fake_run)
    assert uri == "111111111111.dkr.ecr.us-east-1.amazonaws.com/sec-replay-dbt:latest"
    assert cmds[1][:4] == ["docker", "build", "--platform", "linux/amd64"]


def test_dbt_ci_workflow_scopes_oidc_to_job_and_repo_prs():
    wf = (dbt_ci.ROOT / ".github/workflows/dbt-ci.yml").read_text()
    assert "id-token" not in wf.split("jobs:\n", 1)[0]
    assert "id-token: write" in wf
    assert "github.event.pull_request.head.repo.full_name == github.repository" in wf
    assert "role/sec-ci-rules-security" in wf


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
