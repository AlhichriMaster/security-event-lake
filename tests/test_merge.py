"""Offline scripted Athena/DynamoDB/SNS proofs; never create AWS clients."""

import json
import re
import sqlite3
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from ingestion.normaliser.handler import SCHEMAS
from pipeline import merge_sql as sql
from pipeline.merge import Athena, Config, MergeFailure, iso, run_merge, window_for

CYCLE = datetime(2026, 12, 13, 1, 23, 45, tzinfo=UTC)
CONFIG = Config(
    "sec-live-writer", "sec_live_landing", "sec_live_staged", "sec_live_ops.run_log", "ops", 360
)
GOLDEN = Path(__file__).parent / "golden/merge"


class FakeAthena:
    def __init__(self, *, fail=None, check_failure=None, empty=False, stats=True, states=None):
        self.requests = []
        self.stopped = []
        self.fail = fail
        self.check_failure = check_failure
        self.empty = empty
        self.stats = stats
        self.states = list(states or [])

    def start_query_execution(self, **request):
        self.requests.append(request)
        return {"QueryExecutionId": str(len(self.requests) - 1)}

    def get_query_execution(self, QueryExecutionId):
        statement = self.requests[int(QueryExecutionId)]["QueryString"]
        state = self.states.pop(0) if self.states else "SUCCEEDED"
        if self.fail and self.fail in statement:
            state = "FAILED"
        return {
            "QueryExecution": {
                "Status": {"State": state, "StateChangeReason": "SECRET_RECORD_CONTENT"},
                "Statistics": {"DataScannedInBytes": 10},
            }
        }

    def stop_query_execution(self, **request):
        self.stopped.append(request)

    def get_paginator(self, name):
        assert name == "get_query_results"
        return self

    def paginate(self, QueryExecutionId):
        statement = self.requests[int(QueryExecutionId)]["QueryString"]
        if statement.startswith("MERGE"):
            yield {"UpdateCount": 2} if self.stats else {}
            return
        if statement.startswith("INSERT"):
            yield {"UpdateCount": 1}
            return
        if "AS rows_in" in statement:
            row = (
                ["0", None, None]
                if self.empty
                else ["3", "2026-12-12 23:00:00.000", "2026-12-13 01:00:00.000"]
            )
        elif "AS rows_out" in statement:
            row = ["2"]
        elif self.check_failure and self.check_failure in statement:
            row = ["1", "3", "2"]
        else:
            row = ["0", "0", "0"]
        # Split header and data across pages to prove header handling.
        yield {"ResultSet": {"Rows": [{"Data": [{"VarCharValue": "header"}]}]}}
        yield {
            "ResultSet": {
                "Rows": [
                    {"Data": [{} if value is None else {"VarCharValue": value} for value in row]}
                ]
            }
        }

    @property
    def statements(self):
        return [r["QueryString"] for r in self.requests]


class ConditionalFailure(Exception):
    pass


class FakeState:
    def __init__(self, marker=None, *, fail=False, read_failure=False):
        self.marker = marker
        self.updates = []
        self.reads = []
        self.fail = fail
        self.read_failure = read_failure
        self.meta = SimpleNamespace(
            client=SimpleNamespace(
                exceptions=SimpleNamespace(
                    ConditionalCheckFailedException=ConditionalFailure,
                )
            )
        )

    def get_item(self, **request):
        self.reads.append(request)
        if self.read_failure:
            raise RuntimeError("SECRET_RECORD_CONTENT")
        return {"Item": {"merged_through": self.marker}} if self.marker else {}

    def update_item(self, **request):
        self.updates.append(request)
        assert request["Key"] == {"PK": "STATE", "SK": "STATE"}
        assert request["UpdateExpression"] == "SET merged_through = :new"
        assert (
            request["ConditionExpression"]
            == "attribute_not_exists(merged_through) OR merged_through < :new"
        )
        new = request["ExpressionAttributeValues"][":new"]
        if self.fail:
            raise RuntimeError("SECRET_RECORD_CONTENT")
        if self.marker and self.marker >= new:
            raise ConditionalFailure()
        self.marker = new


class FakeSNS:
    def __init__(self):
        self.messages = []

    def publish(self, **request):
        self.messages.append(request)


def execute(client=None, state=None, sns=None, event=None, now=None, remaining=None, config=CONFIG):
    client = client or FakeAthena()
    state = state or FakeState()
    sns = sns or FakeSNS()
    runner = Athena(client, CONFIG.workgroup, remaining or (lambda: 300000), sleep=lambda _: None)
    result = run_merge(
        {} if event is None else event,
        config=config,
        athena=runner,
        state=state,
        sns=sns,
        now=now or (lambda: CYCLE),
        run_id="offline-run",
        monotonic=lambda: 1,
    )
    return result, client, state, sns


def test_success_merges_all_tables_then_checks_audit_then_marker():
    result, client, state, sns = execute()
    assert result == {
        "status": "succeeded",
        "window_start": "2026-12-13T00:00:00Z",
        "window_end": iso(CYCLE),
        "rows_in": 9,
        "rows_out": 6,
        "bytes_scanned": 180,
        "duration_ms": 0,
        "marker_updated": True,
    }
    statements = client.statements
    assert sum(s.startswith("MERGE") for s in statements) == 3
    assert max(i for i, s in enumerate(statements) if s.startswith("MERGE")) < min(
        i for i, s in enumerate(statements) if "AS violations" in s
    )
    assert "'succeeded'" in statements[-1]
    assert state.marker == iso(CYCLE)
    assert state.reads == [{"Key": {"PK": "STATE", "SK": "STATE"}, "ConsistentRead": True}]
    assert sns.messages == []
    assert all(r["WorkGroup"] == CONFIG.workgroup for r in client.requests)
    assert all(
        not r["ResultReuseConfiguration"]["ResultReuseByAgeConfiguration"]["Enabled"]
        for r in client.requests
    )


def test_bounded_run_does_not_read_or_write_marker():
    state = FakeState("2026-12-14T00:00:00Z")
    result, _, _, _ = execute(
        state=state, event={"start": "2026-12-01T23:10:00Z", "end": "2026-12-02T01:00:00Z"}
    )
    assert result["window_start"] == "2026-12-01T23:00:00Z"
    assert not result["marker_updated"]
    assert state.reads == state.updates == []
    assert state.marker == "2026-12-14T00:00:00Z"


@pytest.mark.parametrize(
    "end",
    [
        "2026-12-13T01:00:00Z",  # Current hour: still filling.
        "2026-12-13T00:59:59Z",  # Hour 00 ended at 01:00, before the cutoff: allowed.
    ],
)
def test_bounded_run_rejects_unsettled_hours(end):
    settled = CYCLE - timedelta(seconds=CONFIG.read_settle_seconds)
    last_hour_end = datetime.fromisoformat(end).replace(minute=0, second=0) + timedelta(hours=1)
    state = FakeState("2026-12-14T00:00:00Z")
    event = {"start": "2026-12-13T00:00:00Z", "end": end}
    if last_hour_end > settled:
        with pytest.raises(ValueError, match="not settled; retry after"):
            execute(state=state, event=event)
        assert state.reads == state.updates == []
    else:
        result, client, _, _ = execute(state=state, event=event)
        assert result["window_start"] == "2026-12-13T00:00:00Z"
        assert any(statement.startswith("MERGE") for statement in client.statements)


@pytest.mark.parametrize("marker", [iso(CYCLE), iso(CYCLE + timedelta(minutes=5))])
def test_stale_marker_is_successful_noop(marker, caplog):
    result, _, state, _ = execute(state=FakeState(marker))
    assert not result["marker_updated"]
    assert state.marker == marker
    assert "unchanged" in caplog.text


@pytest.mark.parametrize(
    "pattern", ["AND (", "HAVING count(*)", "WITH receipts", "WHERE NOT EXISTS"]
)
def test_quality_failure_leaves_marker_audits_and_alerts_without_record_contents(pattern):
    state, sns = FakeState("2026-12-13T00:00:00Z"), FakeSNS()
    client = FakeAthena(check_failure=pattern)
    with pytest.raises(MergeFailure) as error:
        execute(client, state, sns)
    assert state.marker == "2026-12-13T00:00:00Z"
    assert not state.updates
    assert "'failed'" in client.statements[-1]
    assert error.value.check in client.statements[-1]
    summary = json.loads(sns.messages[0]["Message"])
    assert set(summary) == {"check", "table", "counts", "window_start", "window_end"}
    assert summary["table"] == "api_activity"
    assert summary["counts"]["violations"] == 1
    assert summary["counts"]["bytes_scanned"] == (len(client.statements) - 1) * 10
    assert sql.literal(json.dumps(summary, sort_keys=True)) in client.statements[-1]
    if pattern == "WITH receipts":
        assert summary["counts"]["expected"] == 3
        assert summary["counts"]["actual"] == 2
    assert "SECRET_RECORD_CONTENT" not in str(error.value) + json.dumps(sns.messages)
    assert len([s for s in client.statements if s.startswith("MERGE")]) == 3


@pytest.mark.parametrize("pattern", ["AS rows_in", "MERGE INTO", "'succeeded'"])
def test_athena_failed_state_blocks_marker_and_is_sanitized(pattern):
    client, state, sns = FakeAthena(fail=pattern), FakeState(), FakeSNS()
    with pytest.raises(MergeFailure, match="athena_failed") as error:
        execute(client, state, sns)
    assert state.marker is None and not state.updates
    assert "'failed'" in client.statements[-1]
    assert client.stopped
    assert sns.messages
    assert "SECRET_RECORD_CONTENT" not in str(error.value) + json.dumps(sns.messages)


def test_marker_error_fails_safely():
    client, state, sns = FakeAthena(), FakeState(fail=True), FakeSNS()
    with pytest.raises(MergeFailure, match="marker"):
        execute(client, state, sns)
    assert state.marker is None
    assert "'succeeded'" in client.statements[-2] and "'failed'" in client.statements[-1]
    assert "'offline-run', 'cycle', 'merge', 'succeeded'" in client.statements[-2]
    assert "'offline-run', 'cycle', 'merge_marker', 'failed'" in client.statements[-1]
    assert len([s for s in client.statements if "'cycle', 'merge'," in s]) == 1
    assert sns.messages


@pytest.mark.parametrize(
    ("marker", "read_failure", "check"),
    [
        ("2026-12-13T00:00:00Z", True, "marker_read"),
        ("2026-12-14T00:00:00Z", False, "window"),
        ("SECRET_RECORD_CONTENT", False, "window"),
    ],
)
def test_prelude_failure_is_sanitized_audited_and_alerted(marker, read_failure, check, caplog):
    client, sns = FakeAthena(), FakeSNS()
    state = FakeState(marker, read_failure=read_failure)
    with pytest.raises(MergeFailure) as error:
        execute(client, state, sns)
    assert (error.value.check, error.value.table) == (check, "state")
    assert state.marker == marker and not state.updates
    assert len(client.statements) == 1 and "'failed'" in client.statements[0]
    summary = json.loads(sns.messages[0]["Message"])
    assert summary == {
        "check": check,
        "table": "state",
        "counts": {"rows_in": 0, "rows_out": 0, "bytes_scanned": 0, "duration_ms": 0},
        "window_start": iso(CYCLE),
        "window_end": iso(CYCLE),
    }
    assert sql.literal(json.dumps(summary, sort_keys=True)) in client.statements[0]
    assert "SECRET_RECORD_CONTENT" not in (
        str(error.value) + json.dumps(sns.messages) + client.statements[0] + caplog.text
    )


def test_empty_window_skips_merges_but_checks_receipts():
    result, client, _, _ = execute(FakeAthena(empty=True))
    assert result["rows_in"] == result["rows_out"] == 0
    assert not any(s.startswith("MERGE") for s in client.statements)
    assert sum(s.startswith("WITH receipts") for s in client.statements) == 3


def test_empty_table_with_nonzero_receipt_fails():
    state = FakeState()
    with pytest.raises(MergeFailure, match="receipts"):
        execute(FakeAthena(empty=True, check_failure="WITH receipts"), state)
    assert not state.updates


def test_dml_count_fallback():
    result, client, _, _ = execute(FakeAthena(stats=False))
    assert result["rows_out"] == 6
    assert sum("AS rows_out" in s for s in client.statements) == 3


def test_queries_poll_and_deadline_cancels_before_failure_audit():
    execute(FakeAthena(states=["QUEUED", "RUNNING", "SUCCEEDED"]))
    remaining = iter([300000, 29000, 28000])
    client, state, sns = FakeAthena(states=["RUNNING"]), FakeState(), FakeSNS()
    with pytest.raises(MergeFailure, match="query_timeout"):
        execute(client, state, sns, remaining=lambda: next(remaining))
    assert client.stopped == [{"QueryExecutionId": "0"}]
    assert "'failed'" in client.statements[-1]
    assert state.updates == []


def test_cancelled_state_and_secondary_audit_failure_are_sanitized(caplog):
    client, state, sns = FakeAthena(states=["CANCELLED"], fail="'failed'"), FakeState(), FakeSNS()
    with pytest.raises(MergeFailure, match="athena_cancelled"):
        execute(client, state, sns)
    assert state.updates == [] and sns.messages
    assert "run_log write failed" in caplog.text
    assert "SECRET_RECORD_CONTENT" not in caplog.text


def test_window_overlap_initial_and_month_boundary():
    cycle = datetime(2027, 1, 1, 0, 5, tzinfo=UTC)
    window = window_for({}, "2027-01-01T00:01:00Z", cycle, CONFIG.initial_start)
    assert iso(window.start) == "2026-12-31T22:00:00Z"
    assert sql.window_predicate(window.start, window.end) == (
        "((arrival_date = '2026-12-31' AND arrival_hour BETWEEN '22' AND '23') OR "
        "(arrival_date = '2027-01-01' AND arrival_hour BETWEEN '00' AND '00'))"
    )
    assert iso(window_for({}, None, cycle, CONFIG.initial_start).start) == CONFIG.initial_start
    bounded = window_for(
        {"start": "2026-11-30T23:30:00Z", "end": "2026-12-01T01:15:00+01:00"},
        None,
        cycle,
        CONFIG.initial_start,
    )
    assert iso(bounded.start) == "2026-11-30T23:00:00Z"
    assert iso(bounded.end) == "2026-12-01T00:15:00Z"
    assert "arrival_hour BETWEEN '00' AND '00'" in sql.window_predicate(bounded.start, bounded.end)


@pytest.mark.parametrize(
    "event",
    [
        {"start": "x"},
        {"other": 0},
        {"start": "2026-12-13", "end": iso(CYCLE)},
        {"start": iso(CYCLE), "end": "2026-12-01T00:00:00Z"},
        [],
    ],
)
def test_invalid_windows_rejected(event):
    with pytest.raises(ValueError):
        window_for(event, None, CYCLE, CONFIG.initial_start)
    client, state, sns = FakeAthena(), FakeState(), FakeSNS()
    with pytest.raises(ValueError):
        execute(client, state, sns, event=event)
    assert not (client.requests or state.reads or state.updates or sns.messages)


def rendered(name, cycle=CYCLE):
    window = window_for({}, None, CYCLE, CONFIG.initial_start)
    predicate = sql.window_predicate(window.start, window.end)
    cutoff = cycle - timedelta(seconds=CONFIG.read_settle_seconds)
    return {
        "bounds": sql.bounds_sql(CONFIG.landing_db, name, predicate, cutoff),
        "merge": sql.merge_sql(
            CONFIG.landing_db,
            CONFIG.staged_db,
            name,
            predicate,
            "2026-12-12 23:00:00.000",
            "2026-12-13 01:00:00.000",
            cycle,
            cutoff,
        ),
        **sql.checks_sql(
            CONFIG.landing_db,
            CONFIG.staged_db,
            name,
            predicate,
            "2026-12-12 23:00:00.000",
            "2026-12-13 01:00:00.000",
            cycle,
            cutoff,
        ),
    }


@pytest.mark.parametrize("name", sql.SCHEMAS)
def test_golden_merge_and_every_check(name):
    for kind, statement in rendered(name).items():
        assert statement + "\n" == (GOLDEN / f"{name}.{kind}.sql").read_text()


def test_rerender_and_rerun_sql_idempotence():
    first = execute()[1].statements
    second = execute()[1].statements
    assert [s for s in first if s.startswith("MERGE")] == [
        s for s in second if s.startswith("MERGE")
    ]
    for name in sql.SCHEMAS:
        assert rendered(name)["merge"] == rendered(name)["merge"]
        later = CYCLE + timedelta(minutes=5)
        assert (
            rendered(name, later)["merge"]
            .replace(sql.timestamp(later), sql.timestamp(CYCLE))
            .replace(
                sql.timestamp(later - timedelta(seconds=CONFIG.read_settle_seconds)),
                sql.timestamp(CYCLE - timedelta(seconds=CONFIG.read_settle_seconds)),
            )
            == rendered(name)["merge"]
        )


def test_null_source_times_are_not_skipped():
    statement = sql.merge_sql("landing", "staged", "api_activity", "TRUE", None, None, CYCLE, CYCLE)
    assert "AND FALSE" in statement
    assert "AND (FALSE OR source.event_time IS NULL)" in statement
    assert "WHEN NOT MATCHED THEN INSERT" in statement


@pytest.mark.parametrize(
    "event", [{}, {"start": "2026-12-01T00:00:00Z", "end": "2026-12-02T00:00:00Z"}]
)
@pytest.mark.parametrize("settle_seconds", [360, 720])
def test_source_and_receipt_reads_have_the_same_lagged_cutoff(event, settle_seconds):
    _, client, state, _ = execute(
        event=event,
        now=lambda: CYCLE.replace(microsecond=123456),
        config=replace(CONFIG, read_settle_seconds=settle_seconds),
    )
    cutoff = CYCLE - timedelta(seconds=settle_seconds)
    statements = [s for s in client.statements if CONFIG.landing_db in s]
    assert len(statements) == 18
    for statement in statements:
        # Receipt counts inspect post-cutoff replacements to defer stale receipts.
        extra_generation_read = int(statement.startswith("WITH receipts"))
        assert (
            statement.count(f'"_ingested_at" <= {sql.timestamp(cutoff)}')
            == statement.count(f'FROM "{CONFIG.landing_db}".') - extra_generation_read
        )
        if statement.startswith("MERGE"):
            assert statement.endswith(f", {sql.timestamp(CYCLE)}\n)")
    assert state.marker == (None if event else iso(CYCLE))
    for name in sql.SCHEMAS:
        coverage = next(s for s in statements if "WHERE NOT EXISTS" in s and f'"{name}"' in s)
        assert (
            "target.event_time BETWEEN "
            f"{sql.timestamp('2026-12-12 23:00:00.000')} AND "
            f"{sql.timestamp('2026-12-13 01:00:00.000')}"
        ) in coverage.split("WHERE NOT EXISTS", 1)[1]


def test_cutoff_before_initial_window_still_succeeds_and_advances_to_cycle():
    cycle = datetime(2026, 12, 13, 0, 1, tzinfo=UTC)
    result, client, state, sns = execute(FakeAthena(empty=True), now=lambda: cycle)
    assert result["status"] == "succeeded" and state.marker == iso(cycle)
    assert result["rows_in"] == result["rows_out"] == 0
    assert not sns.messages
    assert "arrival_date = '2026-12-13'" in client.statements[0]
    assert sql.timestamp("2026-12-12 23:55:00.000000") in client.statements[0]


def test_handler_loads_settle_seconds_from_environment(monkeypatch):
    from pipeline import merge

    env = {
        "WORKGROUP": CONFIG.workgroup,
        "LANDING_DB": CONFIG.landing_db,
        "STAGED_DB": CONFIG.staged_db,
        "RUN_LOG_TABLE": CONFIG.run_log_table,
        "OPS_TOPIC_ARN": CONFIG.ops_topic_arn,
        "MERGE_INITIAL_START": CONFIG.initial_start,
        "STATE_TABLE": "offline-state",
        "READ_SETTLE_SECONDS": "721",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setitem(
        sys.modules,
        "boto3",
        SimpleNamespace(
            client=lambda *args, **kwargs: None,
            resource=lambda *args, **kwargs: SimpleNamespace(Table=lambda name: FakeState()),
        ),
    )
    monkeypatch.setitem(sys.modules, "botocore.config", SimpleNamespace(Config=lambda **kw: kw))
    monkeypatch.setattr(merge, "run_merge", lambda event, **kwargs: kwargs["config"])
    config = merge.lambda_handler(
        {}, SimpleNamespace(aws_request_id="offline", get_remaining_time_in_millis=lambda: 300000)
    )
    assert config.read_settle_seconds == 721


def test_empty_bounds_never_allow_an_unpruned_coverage_scan():
    _, client, _, _ = execute(FakeAthena(empty=True))
    coverage = [s for s in client.statements if "WHERE NOT EXISTS" in s]
    assert len(coverage) == 3
    assert all("AND FALSE" in s.split("WHERE NOT EXISTS", 1)[1] for s in coverage)


def sqlite_statement(statement):
    """Adapt timestamp/date syntax only; execute the actual rendered predicates."""
    statement = re.sub(r"CAST\(TIMESTAMP ('[^']*') AS timestamp\(6\)\)", r"\1", statement)
    return statement.replace("CAST(event_time AS date)", "date(event_time)")


def test_merge_source_excludes_late_out_of_bounds_rows_but_retains_null_times():
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute(f"ATTACH DATABASE ':memory:' AS {CONFIG.landing_db}")
        columns = ", ".join(sql.ident(field["name"]) for field in sql.SCHEMAS["api_activity"])
        connection.execute(
            f"CREATE TABLE {CONFIG.landing_db}.api_activity ({columns}, arrival_date, arrival_hour)"
        )
        for key, event_time in [
            ("before", "2026-12-12 22:59:59.999"),
            ("minimum", "2026-12-12 23:00:00.000"),
            ("maximum", "2026-12-13 01:00:00.000"),
            ("after", "2026-12-13 01:00:00.001"),
            ("null-time", None),
        ]:
            connection.execute(
                f"INSERT INTO {CONFIG.landing_db}.api_activity "  # noqa: S608 -- fixed test database
                "(event_uid, event_time, _ingested_at, _source_file, arrival_date, arrival_hour) "
                "VALUES (?, ?, '2026-12-13 00:00:00', 'offline', '2026-12-13', '00')",
                (key, event_time),
            )
        statement = rendered("api_activity")["merge"].split("USING (\n", 1)[1]
        statement = statement.split("\n) AS source\nON", 1)[0]
        cursor = connection.execute(sqlite_statement(statement))
        key_index = [column[0] for column in cursor.description].index("event_uid")
        assert {row[key_index] for row in cursor} == {"minimum", "maximum", "null-time"}
    finally:
        connection.close()


@pytest.mark.parametrize("name", sql.SCHEMAS)
def test_quality_checks_use_literal_day_bounds_and_separate_null_partition(name):
    checks = rendered(name)
    pruning = (
        f"WHERE event_time >= {sql.timestamp('2026-12-12 00:00:00.000000')} "
        f"AND event_time < {sql.timestamp('2026-12-14 00:00:00.000000')}\n    AND "
    )
    assert pruning in checks["null_keys"]
    assert pruning in checks["unique_keys"]
    null_branch = checks["null_keys"].split("UNION ALL", 1)[1]
    assert f'WHERE event_time IS NULL AND "_staged_at" = {sql.timestamp(CYCLE)}' in null_branch
    assert " OR " not in null_branch


@pytest.mark.parametrize(
    ("minimum", "maximum", "expected"),
    [
        (None, None, "FALSE"),
        (
            "2026-12-31 23:59:59.999999",
            "2027-01-01 00:00:00.000001",
            f"event_time >= {sql.timestamp('2026-12-31 00:00:00.000000')} "
            f"AND event_time < {sql.timestamp('2027-01-02 00:00:00.000000')}",
        ),
    ],
)
def test_day_bounds_empty_and_year_boundary(minimum, maximum, expected):
    assert sql.day_bounds(minimum, maximum) == expected


@pytest.mark.parametrize("empty_bounds", [False, True])
def test_null_and_unique_checks_respect_touched_days_and_cycle_nulls(empty_bounds):
    connection = sqlite3.connect(":memory:")
    try:
        for db in (CONFIG.landing_db, CONFIG.staged_db):
            connection.execute(f"ATTACH DATABASE ':memory:' AS {db}")
        connection.execute(
            f"CREATE TABLE {CONFIG.landing_db}.api_activity "
            "(event_time, _ingested_at, arrival_date, arrival_hour)"
        )
        connection.execute(
            f"INSERT INTO {CONFIG.landing_db}.api_activity VALUES "  # noqa: S608 -- fixed test database
            "('2026-12-12 23:00:00', '2026-12-13 00:00:00', '2026-12-13', '00')"
        )
        connection.execute(
            f"CREATE TABLE {CONFIG.staged_db}.api_activity (event_uid, event_time, _staged_at)"
        )
        cycle = CYCLE.strftime("%Y-%m-%d %H:%M:%S.%f")
        rows = [
            ("null-time", None, cycle),  # Current-cycle null partition must still fail.
            ("old-null-time", None, "2026-12-11"),  # Outside this cycle and touched days.
            (None, "2026-12-12 23:00:00", "2026-12-11"),  # Historical invalid key, touched.
            (None, "2026-12-13 00:00:00", cycle),  # Current-cycle invalid key, bounded.
            (None, "2026-12-13 00:00:00", "2026-12-11"),  # Untouched day, older row.
            (None, "2026-12-14 00:00:00", "2026-12-11"),  # Exclusive upper day bound.
            ("duplicate", "2026-12-12 23:00:00", "2026-12-11"),
            ("duplicate", "2026-12-12 23:01:00", "2026-12-11"),
            ("ignored", "2026-12-14 00:00:00", "2026-12-11"),
            ("ignored", "2026-12-14 00:01:00", "2026-12-11"),
        ]
        connection.executemany(
            f"INSERT INTO {CONFIG.staged_db}.api_activity VALUES (?, ?, ?)",  # noqa: S608 -- fixed test database
            rows,
        )
        checks = rendered("api_activity")
        if empty_bounds:
            checks = sql.checks_sql(
                CONFIG.landing_db,
                CONFIG.staged_db,
                "api_activity",
                "TRUE",
                None,
                None,
                CYCLE,
                CYCLE - timedelta(seconds=CONFIG.read_settle_seconds),
            )
        assert connection.execute(sqlite_statement(checks["null_keys"])).fetchone() == (
            1 if empty_bounds else 3,
        )
        assert connection.execute(sqlite_statement(checks["unique_keys"])).fetchone() == (
            0 if empty_bounds else 1,
        )
    finally:
        connection.close()


@pytest.mark.parametrize("first_receipt", [False, True])
@pytest.mark.parametrize("missing_row", [False, True])
def test_receipts_reconcile_retries_per_arrival_partition(first_receipt, missing_row):
    # Execute the rendered receipt SELECT locally, adapting only the timestamp
    # literal and Athena scalar functions. The joins/grouping are unchanged.
    # SQL identifiers below are fixed test configuration; all row values are bound.
    connection = sqlite3.connect(":memory:")
    connection.execute(f"ATTACH DATABASE ':memory:' AS {CONFIG.landing_db}")
    connection.create_function("element_at", 2, lambda value, key: json.loads(value).get(key))
    connection.create_function(
        "regexp_extract", 3, lambda value, pattern, group: re.search(pattern, value)[group]
    )
    connection.execute(
        f"CREATE TABLE {CONFIG.landing_db}.receipts "
        "(arrival_date, arrival_hour, object_hash, source_file, rows_per_table, "
        "_ingested_at, _run_id)"
    )
    object_hash, source_file = "a" * 64, "synthetic-object"
    try:
        for name in sql.SCHEMAS:
            connection.execute(
                f"CREATE TABLE {CONFIG.landing_db}.{name} "
                '(arrival_date, arrival_hour, "$path", _source_file, _ingested_at, _run_id)'
            )
            for hour in ("00", "01"):
                for _ in range(1 if missing_row and hour == "01" else 2):
                    connection.execute(
                        f"INSERT INTO {CONFIG.landing_db}.{name} VALUES (?, ?, ?, ?, ?, ?)",  # noqa: S608
                        (
                            "2026-12-13",
                            hour,
                            f"landing/{name}/arrival_hour={hour}/{object_hash}.parquet",
                            source_file,
                            f"2026-12-13 {hour}:01:00.000000",
                            f"attempt-{hour}",
                        ),
                    )
            # A later object must not reconcile against a different object receipt.
            connection.execute(
                f"INSERT INTO {CONFIG.landing_db}.{name} VALUES (?, ?, ?, ?, ?, ?)",  # noqa: S608
                (
                    "2026-12-13",
                    "01",
                    f"landing/{'b' * 64}.parquet",
                    "later",
                    "2026-12-13 01:24:00",
                    "later-attempt",
                ),
            )
        for hour in ("00", "01") if first_receipt else ("01",):
            connection.execute(
                f"INSERT INTO {CONFIG.landing_db}.receipts VALUES (?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
                (
                    "2026-12-13",
                    hour,
                    object_hash,
                    source_file,
                    json.dumps(dict.fromkeys(sql.SCHEMAS, 2)),
                    f"2026-12-13 {hour}:01:00.000000",
                    f"attempt-{hour}",
                ),
            )
        connection.execute(
            f"INSERT INTO {CONFIG.landing_db}.receipts VALUES (?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                "2026-12-13",
                "01",
                "b" * 64,
                "later",
                json.dumps(dict.fromkeys(sql.SCHEMAS, 99)),
                "2026-12-13 01:24:00",
                "later-attempt",
            ),
        )

        class ReceiptAthena(FakeAthena):
            def paginate(self, QueryExecutionId):
                statement = self.statements[int(QueryExecutionId)]
                if not statement.startswith("WITH receipts"):
                    yield from super().paginate(QueryExecutionId)
                    return
                row = connection.execute(sqlite_statement(statement)).fetchone()
                yield {
                    "ResultSet": {
                        "Rows": [
                            {"Data": [{"VarCharValue": "header"}]},
                            {"Data": [{"VarCharValue": str(value)} for value in row]},
                        ]
                    }
                }

        client, state, sns = ReceiptAthena(), FakeState(), FakeSNS()
        if missing_row:
            with pytest.raises(MergeFailure, match="receipts") as error:
                execute(client, state, sns)
            assert error.value.counts == {"violations": 1, "expected": 2, "actual": 1}
            assert not state.updates
            assert "'failed'" in client.statements[-1] and sns.messages
        else:
            result, _, _, _ = execute(client, state, sns)
            assert result["marker_updated"] and not sns.messages
    finally:
        connection.close()


@pytest.mark.parametrize("name", sql.SCHEMAS)
@pytest.mark.parametrize(
    ("landing_run", "landing_time", "expected"),
    [
        # Same object overwritten after cutoff, while its old receipt remains.
        ("retry", "2026-12-13 01:20:00.000000", (0, 0, 0)),
        # The overwrite can also be before cutoff with its receipt still pending.
        ("retry", "2026-12-13 01:10:00.000000", (0, 0, 0)),
        # Same attempt: one of two promised rows is genuinely missing.
        ("original", "2026-12-13 01:00:00.000000", (1, 2, 1)),
        # An older generation cannot excuse missing rows from a newer receipt.
        ("older", "2026-12-13 00:59:00.000000", (1, 2, 0)),
    ],
)
def test_receipt_overwrite_race_defers_only_newer_attempts(
    name, landing_run, landing_time, expected
):
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute(f"ATTACH DATABASE ':memory:' AS {CONFIG.landing_db}")
        connection.create_function("element_at", 2, lambda value, key: json.loads(value).get(key))
        connection.create_function(
            "regexp_extract", 3, lambda value, pattern, group: re.search(pattern, value)[group]
        )
        connection.execute(
            f"CREATE TABLE {CONFIG.landing_db}.receipts "
            "(arrival_date, arrival_hour, object_hash, source_file, rows_per_table, "
            "_ingested_at, _run_id)"
        )
        connection.execute(
            f"CREATE TABLE {CONFIG.landing_db}.{name} "
            '(arrival_date, arrival_hour, "$path", _source_file, _ingested_at, _run_id)'
        )
        connection.execute(
            f"INSERT INTO {CONFIG.landing_db}.receipts VALUES (?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                "2026-12-13",
                "01",
                "a" * 64,
                "synthetic-object",
                json.dumps({name: 2}),
                "2026-12-13 01:00:00.000000",
                "original",
            ),
        )
        connection.execute(
            f"INSERT INTO {CONFIG.landing_db}.{name} VALUES (?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                "2026-12-13",
                "01",
                f"landing/{'a' * 64}.parquet",
                "synthetic-object",
                landing_time,
                landing_run,
            ),
        )
        assert (
            connection.execute(sqlite_statement(rendered(name)["receipts"])).fetchone() == expected
        )
    finally:
        connection.close()


def test_receipt_matches_attempt_without_exact_ingested_at():
    """JSON and Parquet reads may disagree below the millisecond; run ID decides."""
    name = "api_activity"
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute(f"ATTACH DATABASE ':memory:' AS {CONFIG.landing_db}")
        connection.create_function("element_at", 2, lambda value, key: json.loads(value).get(key))
        connection.create_function(
            "regexp_extract", 3, lambda value, pattern, group: re.search(pattern, value)[group]
        )
        connection.execute(
            f"CREATE TABLE {CONFIG.landing_db}.receipts "
            "(arrival_date, arrival_hour, object_hash, source_file, rows_per_table, "
            "_ingested_at, _run_id)"
        )
        connection.execute(
            f"CREATE TABLE {CONFIG.landing_db}.{name} "
            '(arrival_date, arrival_hour, "$path", _source_file, _ingested_at, _run_id)'
        )
        connection.execute(
            f"INSERT INTO {CONFIG.landing_db}.receipts VALUES (?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                "2026-12-13",
                "01",
                "a" * 64,
                "synthetic-object",
                json.dumps({name: 2}),
                "2026-12-13 01:00:00.123000",
                "attempt",
            ),
        )
        for _ in range(2):
            connection.execute(
                f"INSERT INTO {CONFIG.landing_db}.{name} VALUES (?, ?, ?, ?, ?, ?)",  # noqa: S608
                (
                    "2026-12-13",
                    "01",
                    f"landing/{'a' * 64}.parquet",
                    "synthetic-object",
                    "2026-12-13 01:00:00.124000",
                    "attempt",
                ),
            )
        assert connection.execute(sqlite_statement(rendered(name)["receipts"])).fetchone() == (
            0,
            0,
            0,
        )
    finally:
        connection.close()


def test_schema_types_and_order_match_normaliser():
    arrow_types = {
        "string": "string",
        "boolean": "bool",
        "int": "int32",
        "bigint": "int64",
        "double": "double",
        "timestamp": "timestamp[us, tz=UTC]",
    }
    for name, fields in sql.SCHEMAS.items():
        assert [(f["name"], arrow_types[f["type"]]) for f in fields] == [
            (f.name, str(f.type)) for f in SCHEMAS[name]
        ]
    assert set(sql.KEYS) == set(SCHEMAS)
