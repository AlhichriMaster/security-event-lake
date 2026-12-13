"""Offline scripted Athena/DynamoDB/SNS proofs; never create AWS clients."""

import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from ingestion.normaliser.handler import SCHEMAS
from pipeline import merge_sql as sql
from pipeline.merge import Athena, Config, MergeFailure, iso, run_merge, window_for

CYCLE = datetime(2026, 12, 13, 1, 23, 45, tzinfo=UTC)
CONFIG = Config(
    "sec-live-writer", "sec_live_landing", "sec_live_staged", "sec_live_ops.run_log", "ops"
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


def execute(client=None, state=None, sns=None, event=None, now=None, remaining=None):
    client = client or FakeAthena()
    state = state or FakeState()
    sns = sns or FakeSNS()
    runner = Athena(client, CONFIG.workgroup, remaining or (lambda: 300000), sleep=lambda _: None)
    result = run_merge(
        {} if event is None else event,
        config=CONFIG,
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


@pytest.mark.parametrize("marker", [iso(CYCLE), iso(CYCLE + timedelta(minutes=5))])
def test_stale_marker_is_successful_noop(marker, caplog):
    with caplog.at_level("INFO"):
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
    return {
        "bounds": sql.bounds_sql(CONFIG.landing_db, name, predicate, cycle),
        "merge": sql.merge_sql(
            CONFIG.landing_db,
            CONFIG.staged_db,
            name,
            predicate,
            "2026-12-12 23:00:00.000",
            "2026-12-13 01:00:00.000",
            cycle,
        ),
        **sql.checks_sql(
            CONFIG.landing_db,
            CONFIG.staged_db,
            name,
            predicate,
            "2026-12-12 23:00:00.000",
            "2026-12-13 01:00:00.000",
            cycle,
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
            rendered(name, later)["merge"].replace(sql.timestamp(later), sql.timestamp(CYCLE))
            == rendered(name)["merge"]
        )


def test_null_source_times_are_not_skipped():
    statement = sql.merge_sql("landing", "staged", "api_activity", "TRUE", None, None, CYCLE)
    assert "AND FALSE" in statement
    assert "WHEN NOT MATCHED THEN INSERT" in statement


@pytest.mark.parametrize(
    "event", [{}, {"start": "2026-12-01T00:00:00Z", "end": "2026-12-02T00:00:00Z"}]
)
def test_every_landing_read_has_the_same_cycle_cutoff(event):
    _, client, _, _ = execute(event=event, now=lambda: CYCLE.replace(microsecond=123456))
    statements = [s for s in client.statements if CONFIG.landing_db in s]
    assert len(statements) == 18
    for statement in statements:
        # Receipts read two landing tables; all other statements read one.
        assert statement.count(f'"_ingested_at" <= {sql.timestamp(CYCLE)}') == statement.count(
            f'FROM "{CONFIG.landing_db}".'
        )
    for name in sql.SCHEMAS:
        coverage = next(s for s in statements if "WHERE NOT EXISTS" in s and f'"{name}"' in s)
        assert (
            "target.event_time BETWEEN "
            f"{sql.timestamp('2026-12-12 23:00:00.000')} AND "
            f"{sql.timestamp('2026-12-13 01:00:00.000')}"
        ) in coverage.split("WHERE NOT EXISTS", 1)[1]


def test_empty_bounds_never_allow_an_unpruned_coverage_scan():
    _, client, _, _ = execute(FakeAthena(empty=True))
    coverage = [s for s in client.statements if "WHERE NOT EXISTS" in s]
    assert len(coverage) == 3
    assert all("AND FALSE" in s.split("WHERE NOT EXISTS", 1)[1] for s in coverage)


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
        "(arrival_date, arrival_hour, object_hash, source_file, rows_per_table, _ingested_at)"
    )
    object_hash, source_file = "a" * 64, "synthetic-object"
    try:
        for name in sql.SCHEMAS:
            connection.execute(
                f"CREATE TABLE {CONFIG.landing_db}.{name} "
                '(arrival_date, arrival_hour, "$path", _source_file, _ingested_at)'
            )
            for hour in ("00", "01"):
                for _ in range(1 if missing_row and hour == "01" else 2):
                    connection.execute(
                        f"INSERT INTO {CONFIG.landing_db}.{name} VALUES (?, ?, ?, ?, ?)",  # noqa: S608
                        (
                            "2026-12-13",
                            hour,
                            f"landing/{name}/arrival_hour={hour}/{object_hash}.parquet",
                            source_file,
                            f"2026-12-13 {hour}:01:00.000000",
                        ),
                    )
            # A later object in the current hour must be ignored by both CTEs.
            connection.execute(
                f"INSERT INTO {CONFIG.landing_db}.{name} VALUES (?, ?, ?, ?, ?)",  # noqa: S608
                ("2026-12-13", "01", f"landing/{'b' * 64}.parquet", "later", "2026-12-13 01:24:00"),
            )
        for hour in ("00", "01") if first_receipt else ("01",):
            connection.execute(
                f"INSERT INTO {CONFIG.landing_db}.receipts VALUES (?, ?, ?, ?, ?, ?)",  # noqa: S608
                (
                    "2026-12-13",
                    hour,
                    object_hash,
                    source_file,
                    json.dumps(dict.fromkeys(sql.SCHEMAS, 2)),
                    f"2026-12-13 {hour}:01:00.000000",
                ),
            )
        connection.execute(
            f"INSERT INTO {CONFIG.landing_db}.receipts VALUES (?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                "2026-12-13",
                "01",
                "b" * 64,
                "later",
                json.dumps(dict.fromkeys(sql.SCHEMAS, 99)),
                "2026-12-13 01:24:00",
            ),
        )

        class ReceiptAthena(FakeAthena):
            def paginate(self, QueryExecutionId):
                statement = self.statements[int(QueryExecutionId)]
                if not statement.startswith("WITH receipts"):
                    yield from super().paginate(QueryExecutionId)
                    return
                statement = statement.replace(
                    sql.timestamp(CYCLE), sql.literal(CYCLE.strftime("%Y-%m-%d %H:%M:%S.%f"))
                )
                row = connection.execute(statement).fetchone()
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
