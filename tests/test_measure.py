"""Offline unit tests for the cost and duration measurement CLI (tools/measure.py)."""

import json
import subprocess
from datetime import UTC, datetime, timedelta

import pytest

from tools import measure

NOW = datetime(2026, 12, 14, 20, 0, 0, tzinfo=UTC)
TF_OUTPUTS = {
    "platform": {
        "value": {
            "run_log_table": "sec_live_ops.run_log",
            "reader_workgroup": "sec-live-reader",
            "writer_workgroup": "sec-live-writer",
        }
    },
    "cycle_state_machine_arn": {
        "value": "arn:aws:states:us-east-1:111111111111:stateMachine:sec-live-cycle"
    },
}


class FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        yield from self._pages


class FakeAthena:
    def __init__(self, *, query_rows, wg_pages, wg_details):
        self.query_rows = query_rows
        self.wg_pages = wg_pages
        self.wg_details = wg_details
        self.queries_started = []

    def start_query_execution(self, *, QueryString, WorkGroup, **kwargs):  # noqa: N803
        self.queries_started.append((WorkGroup, QueryString))
        return {"QueryExecutionId": "q-runlog-1"}

    def get_query_execution(self, *, QueryExecutionId):  # noqa: N803
        return {
            "QueryExecution": {
                "QueryExecutionId": QueryExecutionId,
                "Status": {"State": "SUCCEEDED"},
            }
        }

    def batch_get_query_execution(self, *, QueryExecutionIds):  # noqa: N803
        return {"QueryExecutions": [self.wg_details[qid] for qid in QueryExecutionIds]}

    def get_paginator(self, op):
        if op == "get_query_results":
            header = {
                "Data": [
                    {"VarCharValue": c}
                    for c in [
                        "step",
                        "status",
                        "duration_ms",
                        "bytes_scanned",
                        "rows_in",
                        "rows_out",
                    ]
                ]
            }
            data = [
                {"Data": [{"VarCharValue": None if v is None else str(v)} for v in row]}
                for row in self.query_rows
            ]
            return FakePaginator(
                [{"ResultSet": {"Rows": [header, *data[:2]]}}, {"ResultSet": {"Rows": data[2:]}}]
            )
        if op == "list_query_executions":
            return FakePaginator(self.wg_pages)
        raise AssertionError(op)


class FakeSFN:
    def __init__(self, exec_pages, histories):
        self.exec_pages = exec_pages
        self.histories = histories
        self.history_calls = []

    def get_paginator(self, op):
        if op == "list_executions":
            return FakePaginator(self.exec_pages)
        if op == "get_execution_history":
            outer = self

            class HistoryPaginator:
                def paginate(self, *, executionArn, **kwargs):  # noqa: N803
                    outer.history_calls.append(executionArn)
                    yield {"events": outer.histories[executionArn]}

            return HistoryPaginator()
        raise AssertionError(op)


def _sfn_events(names):
    return [
        {"type": "TaskStateEntered", "stateEnteredEventDetails": {"name": name}} for name in names
    ]


def test_parse_hours_and_max_samples():
    assert measure.parse_hours("24") == 24.0
    assert measure.parse_hours("1.5") == 1.5
    assert measure.parse_max_samples("50") == 50
    for bad in ("0", "-2", "nan", "inf", "abc", None):
        with pytest.raises(ValueError, match="HOURS"):
            measure.parse_hours(bad)
    for bad in ("0", "-1", "abc", None):
        with pytest.raises(ValueError, match="max_samples"):
            measure.parse_max_samples(bad)


def test_load_targets_validates_env_and_outputs():
    with pytest.raises(ValueError, match="ENV"):
        measure.load_targets("prod")

    def fake_run(cmd, **kwargs):
        assert "-chdir=" in cmd[1]
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(TF_OUTPUTS), stderr="")

    targets = measure.load_targets("security-live", run=fake_run)
    assert targets == {
        "run_log_table": "sec_live_ops.run_log",
        "reader_workgroup": "sec-live-reader",
        "writer_workgroup": "sec-live-writer",
        "state_machine_arn": "arn:aws:states:us-east-1:111111111111:stateMachine:sec-live-cycle",
    }

    fallback_outputs = {
        "platform": TF_OUTPUTS["platform"],
        "ops_topic_arn": {"value": "arn:aws:sns:us-east-1:111111111111:sec-live-ops"},
        "cycle_start_function_name": {"value": "sec-live-cycle-start"},
    }
    derived = measure.load_targets(
        "security-live",
        run=lambda cmd, **k: subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps(fallback_outputs), stderr=""
        ),
    )
    assert derived["state_machine_arn"] == targets["state_machine_arn"]

    bad_outputs = {
        "platform": {
            "value": {
                "run_log_table": "INVALID TABLE",
                "reader_workgroup": "r",
                "writer_workgroup": "w",
            }
        },
        "cycle_state_machine_arn": TF_OUTPUTS["cycle_state_machine_arn"],
    }
    with pytest.raises(ValueError, match="run_log_table"):
        measure.load_targets(
            "security-live",
            run=lambda cmd, **k: subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps(bad_outputs), stderr=""
            ),
        )


def test_run_log_sql_and_summarize_run_log():
    since = NOW - timedelta(hours=24)
    sql = measure.run_log_sql("sec_live_ops.run_log", since)
    assert 'FROM "sec_live_ops"."run_log"' in sql
    assert "WHERE started_at >= CAST(TIMESTAMP '2026-12-13 20:00:00.000000' AS timestamp(6))" in sql

    summary = measure.summarize_run_log(
        [
            ["cycle", "succeeded", "1000", "2000000", "50", "5"],
            ["cycle", "succeeded", "3000", "6000000", "100", "10"],
            ["cycle", "failed", "5000", "1000000", "0", "0"],
            ["guard", "skipped", "120", "0", "0", "0"],
            ["cycle_detection_skipped", "succeeded", "200", "0", "0", "0"],
        ]
    )
    assert summary["total_rows"] == 5
    cycle_stats = summary["steps"]["cycle"]
    assert cycle_stats["runs"] == 3
    assert cycle_stats["succeeded"] == 2
    assert cycle_stats["skipped"] == 0
    assert cycle_stats["failed"] == 1
    assert summary["steps"]["guard"]["skipped"] == 1
    assert summary["steps"]["guard"]["failed"] == 0
    assert summary["steps"]["guard"]["by_status"] == {"skipped": 1}

    bounded_sql = measure.run_log_sql("sec_live_ops.run_log", since, until=NOW)
    assert (
        "AND started_at < CAST(TIMESTAMP '2026-12-14 20:00:00.000000' AS timestamp(6))"
        in bounded_sql
    )
    assert cycle_stats["duration_ms"] == {
        "count": 3,
        "total": 9000,
        "mean": 3000.0,
        "p50": 3000,
        "p95": 5000,
        "max": 5000,
    }
    assert cycle_stats["rows_in_total"] == 150
    assert cycle_stats["rows_out_total"] == 15

    empty = measure.summarize_run_log([])
    assert empty == {"total_rows": 0, "steps": {}}


def test_measure_workgroup_pagination_cutoff_and_billing():
    since = NOW - timedelta(hours=12)
    details = {
        # DML SUCCEEDED under 10 MiB -> billed at 10 MiB minimum
        "q1": {
            "QueryExecutionId": "q1",
            "StatementType": "DML",
            "Status": {"State": "SUCCEEDED", "SubmissionDateTime": NOW - timedelta(hours=1)},
            "Statistics": {"DataScannedInBytes": 1_500_000},
        },
        # DML SUCCEEDED over 10 MiB -> billed at scanned
        "q2": {
            "QueryExecutionId": "q2",
            "StatementType": "DML",
            "Status": {"State": "SUCCEEDED", "SubmissionDateTime": NOW - timedelta(hours=2)},
            "Statistics": {"DataScannedInBytes": 20 * 1024 * 1024},
        },
        # DML FAILED -> $0 billed
        "q3": {
            "QueryExecutionId": "q3",
            "StatementType": "DML",
            "Status": {"State": "FAILED", "SubmissionDateTime": NOW - timedelta(hours=3)},
            "Statistics": {"DataScannedInBytes": 5_000_000},
        },
        # DDL SUCCEEDED -> $0 billed
        "q4": {
            "QueryExecutionId": "q4",
            "StatementType": "DDL",
            "Status": {"State": "SUCCEEDED", "SubmissionDateTime": NOW - timedelta(hours=4)},
            "Statistics": {"DataScannedInBytes": 0},
        },
        # CANCELLED with >0 scanned bytes -> billed at 10 MiB minimum
        "q_cancel_billed": {
            "QueryExecutionId": "q_cancel_billed",
            "StatementType": "DML",
            "Status": {"State": "CANCELLED", "SubmissionDateTime": NOW - timedelta(minutes=30)},
            "Statistics": {"DataScannedInBytes": 500_000},
        },
        # CANCELLED with 0 scanned bytes -> $0 billed
        "q_cancel_zero": {
            "QueryExecutionId": "q_cancel_zero",
            "StatementType": "DML",
            "Status": {"State": "CANCELLED", "SubmissionDateTime": NOW - timedelta(minutes=45)},
            "Statistics": {"DataScannedInBytes": 0},
        },
        # At or after until -> skipped cleanly
        "q_after_until": {
            "QueryExecutionId": "q_after_until",
            "StatementType": "DML",
            "Status": {"State": "SUCCEEDED", "SubmissionDateTime": NOW + timedelta(minutes=1)},
            "Statistics": {"DataScannedInBytes": 99_999_999},
        },
        # Older than cutoff -> stops scan before q6
        "q5": {
            "QueryExecutionId": "q5",
            "StatementType": "DML",
            "Status": {"State": "SUCCEEDED", "SubmissionDateTime": NOW - timedelta(hours=13)},
            "Statistics": {"DataScannedInBytes": 99_999_999},
        },
        "q6": {
            "QueryExecutionId": "q6",
            "StatementType": "DML",
            "Status": {"State": "SUCCEEDED", "SubmissionDateTime": NOW - timedelta(hours=14)},
            "Statistics": {"DataScannedInBytes": 99_999_999},
        },
    }
    athena = FakeAthena(
        query_rows=[],
        wg_pages=[
            {
                "QueryExecutionIds": [
                    "q_after_until",
                    "q_cancel_billed",
                    "q_cancel_zero",
                    "q1",
                    "q2",
                ]
            },
            {"QueryExecutionIds": ["q3", "q4", "q5", "q6"]},
        ],
        wg_details=details,
    )
    res = measure.measure_workgroup(athena, "sec-live-writer", since, 12.0, until=NOW)
    assert res["executions_total"] == 6
    assert res["billed_queries"] == 3
    assert res["by_state"] == {"CANCELLED": 2, "FAILED": 1, "SUCCEEDED": 3}
    assert res["raw_bytes_total"] == 1_500_000 + 20 * 1024 * 1024 + 5_000_000 + 500_000
    expected_billed = 40 * 1024 * 1024
    assert res["billed_bytes_total"] == expected_billed
    assert res["statements_per_day"] == 12.0
    assert res["projected_monthly_billed_bytes"] == expected_billed * 60
    assert res["projected_monthly_cost_usd"] == pytest.approx(
        ((expected_billed * 60) / (1024**4)) * 5.0, abs=1e-4
    )


def test_workgroup_unprocessed_ids_and_athena_errors():
    class FlakyBatchAthena(FakeAthena):
        def __init__(self, *, retry_succeeds):
            super().__init__(
                query_rows=[],
                wg_pages=[{"QueryExecutionIds": ["q1"]}],
                wg_details={
                    "q1": {
                        "QueryExecutionId": "q1",
                        "StatementType": "DML",
                        "Status": {
                            "State": "SUCCEEDED",
                            "SubmissionDateTime": NOW - timedelta(minutes=1),
                        },
                        "Statistics": {"DataScannedInBytes": 100},
                    }
                },
            )
            self.calls = 0
            self.retry_succeeds = retry_succeeds

        def batch_get_query_execution(self, *, QueryExecutionIds):  # noqa: N803
            self.calls += 1
            if self.retry_succeeds and self.calls > 1:
                return {"QueryExecutions": [self.wg_details[qid] for qid in QueryExecutionIds]}
            return {
                "QueryExecutions": [],
                "UnprocessedQueryExecutionIds": [
                    {"QueryExecutionId": qid} for qid in QueryExecutionIds
                ],
            }

    ok = measure.measure_workgroup(
        FlakyBatchAthena(retry_succeeds=True), "wg", NOW - timedelta(hours=1), 1.0
    )
    assert ok["executions_total"] == 1

    with pytest.raises(RuntimeError, match="could not inspect"):
        measure.measure_workgroup(
            FlakyBatchAthena(retry_succeeds=False), "wg", NOW - timedelta(hours=1), 1.0
        )

    class ErrorAthena:
        def __init__(self, state):
            self._state = state

        def start_query_execution(self, **kwargs):
            return {"QueryExecutionId": "q-err"}

        def get_query_execution(self, **kwargs):
            return {
                "QueryExecution": {"QueryExecutionId": "q-err", "Status": {"State": self._state}}
            }

    with pytest.raises(RuntimeError, match="failed"):
        measure.query_athena_rows(ErrorAthena("FAILED"), "wg", "SELECT 1", sleep=lambda _: None)

    ticks = iter([0.0, 1.0, 200.0])
    with pytest.raises(TimeoutError, match="timed out"):
        measure.query_athena_rows(
            ErrorAthena("RUNNING"),
            "wg",
            "SELECT 1",
            sleep=lambda _: None,
            clock=lambda: next(ticks),
            timeout_seconds=10,
        )


def test_measure_step_functions_classification_sampling_and_cost():
    since = NOW - timedelta(hours=24)
    execs = [
        {
            "executionArn": f"arn:e{i}",
            "status": "SUCCEEDED",
            "startDate": NOW - timedelta(minutes=10 * i),
        }
        for i in range(1, 5)
    ]
    # Add an old execution that should stop pagination
    execs_with_old = [
        *execs,
        {"executionArn": "arn:old", "status": "SUCCEEDED", "startDate": NOW - timedelta(hours=30)},
    ]
    histories = {
        "arn:e1": _sfn_events(
            [
                "Guard",
                "Proceed?",
                "Merge",
                "Decide",
                "Skip?",
                "Detect",
                "Reconcile",
                "AssignAlerts",
                "Project",
                "Notify",
                "MarkSuccess",
            ]
        ),
        "arn:e2": _sfn_events(
            [
                "Guard",
                "Proceed?",
                "Merge",
                "Decide",
                "Skip?",
                "AssignAlerts",
                "Project",
                "Notify",
                "MarkSuccess",
            ]
        ),
        "arn:e3": _sfn_events(["Guard", "Proceed?", "Busy"]),
        "arn:e4": _sfn_events(
            [
                "Guard",
                "Proceed?",
                "Merge",
                "Decide",
                "Skip?",
                "Detect",
                "Reconcile",
                "AssignAlerts",
                "Project",
                "Notify",
                "MarkSuccess",
            ]
        ),
    }
    sfn = FakeSFN(exec_pages=[{"executions": execs_with_old}], histories=histories)
    stats = measure.measure_step_functions(
        sfn, TF_OUTPUTS["cycle_state_machine_arn"]["value"], since, 24.0, max_history_samples=3
    )
    assert stats["executions_total"] == 4
    assert stats["sampled_executions"] == 3
    assert len(sfn.history_calls) == 3

    full_stats = measure.measure_step_functions(
        sfn, TF_OUTPUTS["cycle_state_machine_arn"]["value"], since, 24.0, max_history_samples=50
    )
    assert full_stats["transitions_by_kind"]["active"]["count"] == 2
    assert full_stats["transitions_by_kind"]["active"]["mean"] == 11.0
    assert full_stats["transitions_by_kind"]["skipped"]["count"] == 1
    assert full_stats["transitions_by_kind"]["skipped"]["mean"] == 9.0
    assert full_stats["transitions_by_kind"]["busy"]["count"] == 1
    assert full_stats["transitions_by_kind"]["busy"]["mean"] == 3.0
    # active (2 * 11) + skipped (1 * 9) => active_share=2/3, steady mean=31/3, ignoring busy=3.
    assert full_stats["active_share"] == pytest.approx(2 / 3, abs=1e-4)
    expected_steady = round((31.0 / 3.0) * 288 * 30)
    assert full_stats["projected_monthly_transitions_steady_288_per_day"] == expected_steady
    assert full_stats["projected_monthly_cost_steady_288_per_day_no_free_tier_usd"] == round(
        (expected_steady / 1000.0) * 0.025, 4
    )
    assert full_stats["projected_monthly_cost_steady_288_per_day_usd"] == round(
        ((expected_steady - 4000) / 1000.0) * 0.025, 4
    )


def test_format_markdown_empty_report():
    empty = measure.collect_measurements(
        env="security-live",
        hours=24.0,
        run_log_table="sec_live_ops.run_log",
        reader_workgroup="sec-live-reader",
        writer_workgroup="sec-live-writer",
        state_machine_arn=TF_OUTPUTS["cycle_state_machine_arn"]["value"],
        athena=FakeAthena(query_rows=[], wg_pages=[], wg_details={}),
        sfn=FakeSFN(exec_pages=[], histories={}),
        now=lambda: NOW,
    )
    md = measure.format_markdown(empty)
    assert "| _(none)_ |" in md
    assert "None" not in md


def test_main_outputs_json_and_markdown(capsys):
    athena = FakeAthena(
        query_rows=[
            ["cycle", "succeeded", "12000", "35000000", "200", "120"],
            ["cycle_detection_skipped", "succeeded", "4000", "1000000", "0", "0"],
        ],
        wg_pages=[{"QueryExecutionIds": ["q1"]}],
        wg_details={
            "q1": {
                "QueryExecutionId": "q1",
                "StatementType": "DML",
                "Status": {"State": "SUCCEEDED", "SubmissionDateTime": NOW - timedelta(minutes=5)},
                "Statistics": {"DataScannedInBytes": 12_000_000},
            }
        },
    )
    sfn = FakeSFN(
        exec_pages=[
            {
                "executions": [
                    {
                        "executionArn": "arn:e1",
                        "status": "SUCCEEDED",
                        "startDate": NOW - timedelta(minutes=5),
                    }
                ]
            }
        ],
        histories={
            "arn:e1": _sfn_events(
                [
                    "Guard",
                    "Proceed?",
                    "Merge",
                    "Decide",
                    "Skip?",
                    "Detect",
                    "Reconcile",
                    "AssignAlerts",
                    "Project",
                    "Notify",
                    "MarkSuccess",
                ]
            )
        },
    )

    rc = measure.main(
        ["--env", "security-live", "--hours", "24"],
        run=lambda cmd, **k: subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps(TF_OUTPUTS), stderr=""
        ),
        clients_factory=lambda profile: (athena, sfn),
        now=lambda: NOW,
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["env"] == "security-live"
    assert payload["athena_writer"]["statements_per_cycle"] == 0.5
    assert payload["step_functions"]["transitions_by_kind"]["active"]["mean"] == 11.0

    rc_md = measure.main(
        ["--env", "security-live", "--hours", "24", "--markdown"],
        run=lambda cmd, **k: subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps(TF_OUTPUTS), stderr=""
        ),
        clients_factory=lambda profile: (athena, sfn),
        now=lambda: NOW,
    )
    assert rc_md == 0
    md = capsys.readouterr().out
    assert "## Measurements (`security-live`" in md
    assert "`cycle_detection_skipped`" in md
    assert "Step Functions transitions" in md

    rc_bad = measure.main(
        ["--env", "bad-env"], run=lambda cmd, **k: None, clients_factory=lambda p: None
    )
    assert rc_bad == 1
