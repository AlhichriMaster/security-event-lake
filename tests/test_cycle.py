"""Offline cycle proofs using stateful service fakes; no AWS SDK required."""

import json
import sys
from datetime import timedelta
from decimal import Decimal
from itertools import product
from types import SimpleNamespace

import pytest

from pipeline import cycle
from pipeline.merge import Athena, parse_time

NOW = parse_time("2026-12-13T14:05:00Z")
CONFIG = cycle.Config(
    "machine", "writer", "ops.run_log", metric_namespace="SecurityEventLake/sec-live"
)
EVENT = {
    "slot": cycle.iso(NOW),
    "execution_arn": "self",
    "started_at": "2026-12-13T14:05:02Z",
}


class Duplicate(Exception):
    pass


class MissingExecution(Exception):
    pass


class Stale(Exception):
    pass


class Pages:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []
        self.visited = 0

    def paginate(self, **kwargs):
        self.calls.append(kwargs)
        for page in self.pages:
            self.visited += 1
            yield page


class States:
    exceptions = SimpleNamespace(
        ExecutionAlreadyExists=Duplicate, ExecutionDoesNotExist=MissingExecution
    )

    def __init__(self, executions=None):
        self.executions = Pages(executions or [{"executions": [{"executionArn": "self"}]}])
        self.calls = []
        self.started = {}
        self.described = []
        self.describe_errors = {}
        self.statuses = {}

    def describe_execution(self, **kwargs):
        self.described.append(kwargs)
        if kwargs["executionArn"] in self.describe_errors:
            raise self.describe_errors[kwargs["executionArn"]]
        return {"status": self.statuses[kwargs["executionArn"]]}

    # Step Functions STANDARD: a repeated name raises, except an identical name and
    # input while that execution still runs, which returns the existing execution.
    running_duplicates = False
    start_date = NOW

    def start_execution(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs["name"] in self.started:
            if self.running_duplicates and self.started[kwargs["name"]]["input"] == kwargs["input"]:
                return {"startDate": self.started[kwargs["name"]]["startDate"]}
            raise Duplicate
        self.started[kwargs["name"]] = kwargs | {"startDate": self.start_date}
        return {"startDate": self.start_date}

    def get_paginator(self, name):
        assert name == "list_executions"
        return self.executions


def as_dynamodb(value):
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int | float):
        return Decimal(str(value))
    if isinstance(value, dict):
        return {key: as_dynamodb(item) for key, item in value.items()}
    if isinstance(value, list):
        return [as_dynamodb(item) for item in value]
    return value


class State:
    meta = SimpleNamespace(
        client=SimpleNamespace(
            exceptions=SimpleNamespace(
                ConditionalCheckFailedException=Stale,
            )
        )
    )

    def __init__(self, **item):
        self.item = item
        self.reads = []
        self.updates = []
        self.receipts = {}

    def get_item(self, **kwargs):
        self.reads.append(kwargs)
        key = kwargs["Key"]
        item = self.item if key["SK"] == "STATE" else self.receipts.get(key["SK"], {})
        # boto3's resource API returns every DynamoDB number as Decimal.
        return {"Item": as_dynamodb(item)}

    def update_item(self, **kwargs):
        self.updates.append(kwargs)
        assert kwargs["Key"]["PK"] == "STATE"
        values = kwargs["ExpressionAttributeValues"]
        expression = kwargs["UpdateExpression"]
        condition = kwargs["ConditionExpression"]
        if kwargs["Key"]["SK"] != "STATE":
            receipt = self.receipts.setdefault(kwargs["Key"]["SK"], {})
            if condition == "attribute_not_exists(audit_reserved)":
                if "audit_reserved" in receipt:
                    raise Stale
                assert expression == "SET audit_reserved = :reserved, guard_result = :result"
                receipt.update(audit_reserved=values[":reserved"], guard_result=values[":result"])
            else:
                assert condition == "audit_reserved = :reserved"
                assert expression == "SET completed_at = :completed"
                assert receipt["audit_reserved"] == values[":reserved"]
                receipt["completed_at"] = values[":completed"]
            return
        if expression.startswith("SET last_started_at = :slot"):
            assert expression == (
                "SET last_started_at = :slot, last_started_by = :owner, "
                "previous_succeeded = :previous, guard_result = :result"
            )
            assert condition == "attribute_not_exists(last_started_at) OR last_started_at < :slot"
            if self.item.get("last_started_at", "") >= values[":slot"]:
                raise Stale
            self.item.update(
                last_started_at=values[":slot"],
                last_started_by=values[":owner"],
                previous_succeeded=values[":previous"],
                guard_result=values[":result"],
            )
            return
        if expression == "SET active_execution = :owner, active_since = :since":
            if ":observed" in values:
                assert condition == "active_execution = :observed"
                if self.item.get("active_execution") != values[":observed"]:
                    raise Stale
            else:
                assert condition == "attribute_not_exists(active_execution)"
                if "active_execution" in self.item:
                    raise Stale
            self.item.update(active_execution=values[":owner"], active_since=values[":since"])
            return
        if expression == "REMOVE active_execution, active_since":
            assert condition == "active_execution = :owner"
            if self.item.get("active_execution") != values[":owner"]:
                raise Stale
            del self.item["active_execution"]
            self.item.pop("active_since", None)
            return
        attribute = kwargs["UpdateExpression"].split()[1]
        assert kwargs["ConditionExpression"] == (
            f"attribute_not_exists({attribute}) OR {attribute} < :new"
        )
        value = kwargs["ExpressionAttributeValues"][":new"]
        if self.item.get(attribute, "") >= value:
            raise Stale
        self.item[attribute] = value


def query(name, age, status="RUNNING"):
    return {
        "QueryExecutionId": name,
        "Status": {
            "State": status,
            "SubmissionDateTime": NOW - timedelta(seconds=age),
        },
    }


class Writer:
    def __init__(self, queries=(), pages=None, poll=("RUNNING", "CANCELLED")):
        self.client = self
        self.queries = {q["QueryExecutionId"]: q for q in queries}
        self.pages = Pages(pages or [{"QueryExecutionIds": list(self.queries)}])
        self.poll = list(poll)
        self.stopped = []
        self.polled = []
        self.batches = []
        self.logs = []
        self.unprocessed = []

    def get_paginator(self, name):
        assert name == "list_query_executions"
        return self.pages

    def batch_get_query_execution(self, **kwargs):
        self.batches.append(kwargs)
        return {
            # Deliberately reverse response order to exercise ordering restoration.
            "QueryExecutions": [self.queries[q] for q in reversed(kwargs["QueryExecutionIds"])],
            "UnprocessedQueryExecutionIds": self.unprocessed,
        }

    def stop_query_execution(self, **kwargs):
        self.stopped.append(kwargs["QueryExecutionId"])

    def get_query_execution(self, **kwargs):
        self.polled.append(kwargs["QueryExecutionId"])
        status = self.poll.pop(0) if len(self.poll) > 1 else self.poll[0]
        return {"QueryExecution": {"Status": {"State": status}}}

    def execute(self, statement, **kwargs):
        assert kwargs == {
            "table": "run_log",
            "check": "run_log",
            "audit": True,
            "fetch_results": False,
        }
        self.logs.append(statement)


class CloudWatch:
    def __init__(self):
        self.calls = []

    def put_metric_data(self, **kwargs):
        self.calls.append(kwargs)


def run_guard(
    *, state=None, writer=None, states=None, remaining_ms=lambda: 300000, config=CONFIG, event=EVENT
):
    result = cycle.guard(
        event,
        config=config,
        states=states or States(),
        athena=writer or Writer(),
        state=state or State(),
        now=lambda: NOW,
        remaining_ms=remaining_ms,
        sleep=lambda _: None,
    )
    json.dumps(result)  # The Lambda runtime must be able to marshal every Guard result.
    return result


@pytest.mark.parametrize(
    "timestamp,slot",
    [
        ("2026-12-13T14:04:59.999Z", "2026-12-13T14:00:00Z"),
        ("2026-12-13T14:05:00Z", "2026-12-13T14:05:00Z"),
        ("2026-12-13T14:59:59Z", "2026-12-13T14:55:00Z"),
        ("2026-12-13T15:00:00Z", "2026-12-13T15:00:00Z"),
        ("2026-12-13T23:59:59Z", "2026-12-13T23:55:00Z"),
        ("2026-12-14T00:00:00Z", "2026-12-14T00:00:00Z"),
        ("2026-12-31T23:59:59Z", "2026-12-31T23:55:00Z"),
        ("2027-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
        ("2026-12-01T00:02:00+01:00", "2026-11-30T23:00:00Z"),
    ],
)
def test_starter_floors_utc_slot_and_names(timestamp, slot):
    states = States()
    result = cycle.start(
        {"scheduled_time": timestamp}, states=states, state_machine_arn="machine", now=lambda: NOW
    )
    name = f"slot-{parse_time(slot):%Y%m%dT%H%MZ}"
    assert result == {"started": True, "name": name}
    assert states.calls == [
        {
            "stateMachineArn": "machine",
            "name": name,
            "input": json.dumps({"slot": slot, "trigger": "schedule"}, sort_keys=True),
        }
    ]


def test_duplicate_is_success_with_only_one_execution():
    states = States()
    args = {"states": states, "state_machine_arn": "machine", "now": lambda: NOW}
    assert cycle.start({"scheduled_time": cycle.iso(NOW)}, **args)["started"]
    assert cycle.start({"scheduled_time": cycle.iso(NOW)}, **args) == {
        "started": False,
        "reason": "duplicate",
        "name": "slot-20261213T1405Z",
    }
    assert len(states.started) == 1
    assert len(states.calls) == 2  # one attempt per delivery, no fallback name/retry
    assert states.calls[0] == states.calls[1]


@pytest.mark.parametrize(
    "later,started", [(timedelta(minutes=3), False), (timedelta(milliseconds=500), True)]
)
def test_running_duplicate_returned_without_error_is_reported_as_duplicate(later, started):
    states = States()
    states.running_duplicates = True
    event = {"scheduled_time": cycle.iso(NOW)}
    first = cycle.start(event, states=states, state_machine_arn="machine", now=lambda: NOW)
    assert first == {"started": True, "name": "slot-20261213T1405Z"}
    # The second delivery gets the running execution back (no error); its
    # startDate is that of the first start, which predates this call.
    second = cycle.start(
        event, states=states, state_machine_arn="machine", now=lambda: NOW + later
    )
    expected = {"started": started, "name": "slot-20261213T1405Z"}
    if not started:
        expected["reason"] = "duplicate"
    assert second == expected
    assert len(states.started) == 1


def test_manual_name_and_trigger():
    states = States()
    states.start_date = NOW.replace(second=37)  # started by this call
    result = cycle.start(
        {"manual": True},
        states=states,
        state_machine_arn="machine",
        now=lambda: NOW.replace(second=37, microsecond=100),
    )
    assert result == {"started": True, "name": "manual-20261213T140537Z"}
    assert json.loads(states.calls[0]["input"]) == {
        "slot": "2026-12-13T14:05:37Z",
        "trigger": "manual",
    }


@pytest.mark.parametrize(
    "event",
    [
        None,
        [],
        {},
        {"manual": False},
        {"manual": 1},
        {"manual": "true"},
        {"scheduled_time": None},
        {"scheduled_time": 1},
        {"scheduled_time": "bad"},
        {"scheduled_time": "2026-12-13T14:05:00"},
        {"manual": True, "scheduled_time": "2026-12-13T14:05:00Z"},
        {"scheduled_time": "2026-12-13T14:05:00Z", "extra": 1},
    ],
)
def test_bad_starter_events_raise_valueerror_before_io(event):
    with pytest.raises(ValueError):
        cycle.start_handler(event, None)


def test_busy_execution_on_later_page_exits_without_state_or_query_io():
    states = States(
        [{"executions": [{"executionArn": "self"}]}, {"executions": [{"executionArn": "other"}]}]
    )
    writer, state = Writer(), State()
    assert run_guard(states=states, writer=writer, state=state) == {
        "proceed": False,
        "reason": "busy_execution",
    }
    assert states.executions.calls == [{"stateMachineArn": "machine", "statusFilter": "RUNNING"}]
    assert not writer.batches
    assert "last_started_at" not in state.item
    assert len(writer.logs) == 1
    assert "'guard', 'skipped'" in writer.logs[0]
    assert '"reason": "busy_execution"' in writer.logs[0]


def test_running_claim_blocks_even_when_list_executions_misses_it():
    states, writer = States(), Writer()
    states.statuses["other"] = "RUNNING"
    state = State(active_execution="other", active_since="2026-12-13T14:00:00Z")
    assert run_guard(states=states, state=state, writer=writer) == {
        "proceed": False,
        "reason": "busy_execution",
    }
    assert states.described == [{"executionArn": "other"}]
    assert not writer.batches
    assert state.item["active_execution"] == "other"
    assert len(writer.logs) == 1 and "'guard', 'skipped'" in writer.logs[0]


@pytest.mark.parametrize("status", ["SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"])
def test_terminal_claim_is_reclaimed(status):
    states = States()
    states.statuses["old"] = status
    state = State(active_execution="old", active_since="2026-12-13T14:00:00Z")
    assert run_guard(states=states, state=state)["proceed"]
    assert state.item["active_execution"] == "self"
    assert state.item["active_since"] == EVENT["slot"]
    assert state.updates[0]["ExpressionAttributeValues"][":observed"] == "old"


def test_missing_execution_claim_is_reclaimed():
    states, writer = States(), Writer()
    states.describe_errors["missing"] = MissingExecution()
    state = State(active_execution="missing", active_since="2026-12-13T14:00:00Z")
    assert run_guard(states=states, state=state, writer=writer)["proceed"]
    assert states.described == [{"executionArn": "missing"}]
    assert state.item["active_execution"] == "self"
    assert state.item["active_since"] == EVENT["slot"]
    assert state.item["last_started_at"] == EVENT["slot"]
    assert state.updates[0]["ConditionExpression"] == "active_execution = :observed"
    assert state.updates[0]["ExpressionAttributeValues"][":observed"] == "missing"
    assert not writer.logs


@pytest.mark.parametrize("prior_owner", [None, "finished", "missing"])
def test_two_guards_racing_on_same_observation_only_one_claims(prior_owner):
    states = States([{"executions": []}])  # eventual list omits both executions
    states.statuses["finished"] = "FAILED"
    states.describe_errors["missing"] = MissingExecution()
    winner_results = []

    class RacingState(State):
        def get_item(self, **kwargs):
            snapshot = super().get_item(**kwargs)
            if len(self.reads) == 3:
                # Both Guards read the same claim; the second Guard wins its CAS
                # before the first Guard attempts to use its earlier observation.
                winner_results.append(
                    run_guard(state=self, states=states, event=EVENT | {"execution_arn": "winner"})
                )
            return snapshot

    state = RacingState(**({"active_execution": prior_owner} if prior_owner else {}))
    writer = Writer()
    assert run_guard(state=state, states=states, writer=writer) == {
        "proceed": False,
        "reason": "busy_execution",
    }
    assert len(winner_results) == 1 and winner_results[0]["proceed"]
    assert state.item["active_execution"] == "winner"
    assert state.item["active_since"] == EVENT["slot"]
    assert not writer.batches and len(writer.logs) == 1


def test_guard_can_reenter_own_claim_without_describing_it():
    state, states = State(active_execution="self"), States()
    assert run_guard(state=state, states=states)["proceed"]
    assert not states.described


@pytest.mark.parametrize("outcome", ["proceed", "fenced", "busy_query", "busy_execution"])
def test_guard_retry_preserves_result_without_repeating_checks_or_audit(outcome):
    state = State(last_full_eval_at="2026-12-13T14:00:00Z")
    states = States()
    writer = Writer(
        [query("q", 361 if outcome == "fenced" else 20)]
        if outcome in {"fenced", "busy_query"}
        else []
    )
    if outcome == "busy_execution":
        states.executions = Pages([{"executions": [{"executionArn": "other"}]}])
    first = run_guard(state=state, states=states, writer=writer)
    calls = (len(states.executions.calls), len(writer.batches), len(writer.stopped))
    assert run_guard(state=state, states=states, writer=writer) == first
    assert (len(states.executions.calls), len(writer.batches), len(writer.stopped)) == calls
    assert len(writer.logs) == (0 if outcome == "proceed" else 1)
    if first["proceed"]:
        assert first["previous_succeeded"] is True
        assert cycle.decide({"slot": EVENT["slot"], "guard": first, "merge": {"rows_out": 0}})[
            "skip"
        ]


def test_guard_retry_after_marker_commit_before_fence_audit():
    class LostResponse(State):
        def update_item(self, **kwargs):
            super().update_item(**kwargs)
            if kwargs["UpdateExpression"].startswith("SET last_started_at"):
                raise TimeoutError("marker committed; response lost")

    state, writer = LostResponse(), Writer([query("old", 361)])
    with pytest.raises(TimeoutError, match="response lost"):
        run_guard(state=state, writer=writer)
    assert not writer.logs
    result = run_guard(state=state, writer=writer)
    assert result["previous_succeeded"] is True and result["fenced"] == 1
    assert writer.stopped == ["old"] and len(writer.logs) == 1


def test_interleaved_busy_executions_keep_independent_audit_receipts():
    state, writer = State(), Writer([query("young", 20)])
    states = States([{"executions": [{"executionArn": "running"}]}])
    for arn in ["first", "second", "first", "second"]:
        assert run_guard(
            state=state, writer=writer, states=states, event=EVENT | {"execution_arn": arn}
        ) == {"proceed": False, "reason": "busy_execution"}
    assert len(writer.logs) == 2


@pytest.mark.parametrize("error", [KeyError, PermissionError, TimeoutError, RuntimeError])
def test_claim_describe_failure_fails_closed(error):
    state = State(active_execution="unknown")
    states, writer = States(), Writer()
    states.describe_errors["unknown"] = error()
    with pytest.raises(error):
        run_guard(state=state, states=states, writer=writer)
    assert not state.updates
    assert state.item == {"active_execution": "unknown"}
    assert not writer.batches and not writer.logs


@pytest.mark.parametrize("terminal", ["SUCCEEDED", "FAILED", "CANCELLED"])
def test_old_orphan_is_stopped_polled_and_logged(terminal):
    writer = Writer([query("old", 361)], poll=("RUNNING", terminal))
    state = State()
    result = run_guard(writer=writer, state=state)
    assert result == {
        "proceed": True,
        "previous_succeeded": True,
        "last_full_eval_at": None,
        "fenced": 1,
    }
    assert writer.stopped == ["old"] and writer.polled == ["old", "old"]
    assert len(writer.logs) == 1
    assert "'guard', 'succeeded'" in writer.logs[0] and '"fenced": 1' in writer.logs[0]
    assert state.item["last_started_at"] == EVENT["slot"]


@pytest.mark.parametrize("age,status", list(product([0, 120, 360], ["QUEUED", "RUNNING"])))
def test_young_query_including_threshold_is_never_cancelled(age, status):
    writer, state = Writer([query("young", age, status)]), State()
    assert run_guard(writer=writer, state=state) == {"proceed": False, "reason": "busy_query"}
    assert not writer.stopped and not writer.polled
    assert state.item == {"active_execution": "self", "active_since": EVENT["slot"]}
    assert len(writer.logs) == 1 and '"reason": "busy_query"' in writer.logs[0]


def test_configured_orphan_threshold():
    writer = Writer([query("q", 361)])
    assert (
        run_guard(writer=writer, config=cycle.Config("machine", "writer", "ops.run_log", 400))[
            "reason"
        ]
        == "busy_query"
    )
    assert not writer.stopped


@pytest.mark.parametrize("lookback", [7200, 3600])
def test_pagination_stops_at_lookback_preserving_list_order_and_skips_terminal(lookback):
    writer = Writer(
        [
            query("recent", 20, "SUCCEEDED"),
            query("edge", lookback, "FAILED"),
            query("expired", lookback + 1),
            query("unvisited", 90000),
        ],
        pages=[
            {"QueryExecutionIds": ["recent"]},
            {"QueryExecutionIds": ["edge", "expired"]},
            {"QueryExecutionIds": ["unvisited"]},
        ],
    )
    config = cycle.Config("machine", "writer", "ops.run_log", fence_lookback_seconds=lookback)
    assert run_guard(writer=writer, config=config)["proceed"]
    assert writer.pages.visited == 2
    assert writer.pages.calls == [{"WorkGroup": "writer", "PaginationConfig": {"PageSize": 50}}]
    assert not writer.stopped and not writer.logs


def test_partial_batch_fails_closed():
    writer, state = Writer([query("old", 400)]), State()
    writer.unprocessed = [{"QueryExecutionId": "old"}]
    with pytest.raises(RuntimeError, match="inspect every"):
        run_guard(writer=writer, state=state)
    assert state.item == {"active_execution": "self", "active_since": EVENT["slot"]}


def test_fence_deadline_never_proceeds_without_terminal_confirmation():
    writer, state = Writer([query("old", 400)], poll=("RUNNING",)), State()
    remaining = iter([300000, 300000, 300000, 300000, 15000])
    with pytest.raises(TimeoutError, match="fence before deadline"):
        run_guard(writer=writer, state=state, remaining_ms=lambda: next(remaining))
    assert writer.stopped == ["old"] and writer.polled == ["old"]
    assert state.item == {"active_execution": "self", "active_since": EVENT["slot"]}
    assert not writer.logs


@pytest.mark.parametrize(
    "started,success,expected",
    [
        (None, None, True),
        (None, "2026-12-13T14:00:00Z", True),
        ("2026-12-13T14:00:00Z", None, False),
        ("2026-12-13T14:00:00Z", "2026-12-13T13:55:00Z", False),
        ("2026-12-13T14:00:00Z", "2026-12-13T14:00:00Z", True),
        ("2026-12-13T14:00:00Z", "2026-12-13T14:05:00Z", True),
    ],
)
def test_previous_success_truth_table_and_ordinary_proceed_has_no_audit(started, success, expected):
    state = State(last_full_eval_at="2026-12-13T13:40:00Z")
    if started:
        state.item["last_started_at"] = started
    if success:
        state.item["last_success_at"] = success
    writer = Writer()
    result = run_guard(state=state, writer=writer)
    assert result["previous_succeeded"] is expected
    assert result["last_full_eval_at"] == "2026-12-13T13:40:00Z"
    assert all(read["ConsistentRead"] for read in state.reads)
    assert state.item["last_started_at"] == EVENT["slot"]
    assert state.item["last_started_by"] == EVENT["execution_arn"]
    assert state.item["previous_succeeded"] is expected
    assert run_guard(state=state, writer=writer) == result
    assert not writer.logs


@pytest.mark.parametrize("started", [EVENT["slot"], "2026-12-13T14:10:00Z"])
def test_guard_stale_marker_is_logged_noop(started, caplog):
    state = State(last_started_at=started)
    assert run_guard(state=state)["proceed"]
    assert state.item["last_started_at"] == started
    assert "unchanged" in caplog.text


def decision_event(rows, previous, last, slot=EVENT["slot"]):
    return {
        "step": "decide",
        "slot": slot,
        "merge": {"rows_out": rows},
        "guard": {"previous_succeeded": previous, "last_full_eval_at": last},
    }


@pytest.mark.parametrize("zero,previous,recent", list(product([False, True], repeat=3)))
def test_decide_full_skip_truth_table(zero, previous, recent):
    event = decision_event(0 if zero else 1, previous, "2026-12-13T14:00:00Z" if recent else None)
    # Dispatching decide must work without boto3/environment/context: pure logic.
    assert cycle.lambda_handler(event, None) == {
        "skip": zero and previous and recent,
        "detection_ran": not (zero and previous and recent),
        "maintain": False,
    }


@pytest.mark.parametrize(
    "last,skip",
    [
        ("2026-12-13T13:05:00Z", False),
        ("2026-12-13T13:05:01Z", True),
        ("2026-12-13T14:05:00Z", True),
        ("2026-12-13T14:05:01Z", False),
        ("2026-12-13T12:05:00Z", False),
    ],
)
def test_full_eval_recency_boundary_and_future(last, skip):
    assert cycle.decide(decision_event(0, True, last))["skip"] is skip


@pytest.mark.parametrize("minute", [0, 1, 5, 55, 59])
def test_maintain_only_at_minute_zero(minute):
    event = decision_event(1, False, None, cycle.iso(NOW.replace(minute=minute, second=42)))
    assert cycle.decide(event)["maintain"] is (minute == 0)


def success_event(ran):
    return EVENT | {
        "decision": {"detection_ran": ran},
        "merge": {
            "rows_in": 12,
            "rows_out": 3,
            "bytes_scanned": 4096,
            "duration_ms": 800,
            "window_start": "2026-12-13T11:00:00Z",
            "window_end": "2026-12-13T14:05:08Z",
        },
    }


@pytest.mark.parametrize("ran", [False, True])
def test_success_markers_and_run_log_content(ran):
    state = State(
        last_full_eval_at="2026-12-13T13:00:00Z",
        active_execution="self",
        active_since=EVENT["slot"],
    )
    writer = Writer()
    result = cycle.mark_success(
        success_event(ran),
        config=CONFIG,
        athena=writer,
        cloudwatch=CloudWatch(),
        state=state,
        now=lambda: NOW + timedelta(seconds=30),
    )
    assert result == {"status": "succeeded"}
    assert state.item == {
        "last_success_at": EVENT["slot"],
        "last_success_staged_at": success_event(ran)["merge"]["window_end"],
        "last_full_eval_at": EVENT["slot"] if ran else "2026-12-13T13:00:00Z",
    }
    assert len(state.updates) == (6 if ran else 5)
    assert len(writer.logs) == 1
    statement = writer.logs[0]
    assert 'INSERT INTO "ops"."run_log"' in statement
    step = "cycle" if ran else "cycle_detection_skipped"
    assert f"'self', 'cycle', '{step}', 'succeeded'" in statement
    assert "TIMESTAMP '2026-12-13 11:00:00.000000'" in statement
    assert "TIMESTAMP '2026-12-13 14:05:08.000000'" in statement
    assert "12, 3, 4096, 28000" in statement
    assert statement.endswith(", NULL)")


@pytest.mark.parametrize(
    "attribute", ["last_success_at", "last_success_staged_at", "last_full_eval_at"]
)
def test_success_each_marker_forward_only_stale_is_noop(attribute, caplog):
    state = State(**{attribute: "2026-12-13T14:10:00Z"})
    writer = Writer()
    cycle.mark_success(
        success_event(True),
        config=CONFIG,
        athena=writer,
        cloudwatch=CloudWatch(),
        state=state,
        now=lambda: NOW + timedelta(seconds=30),
    )
    assert state.item[attribute] == "2026-12-13T14:10:00Z"
    expected = {
        "last_success_at": EVENT["slot"],
        "last_full_eval_at": EVENT["slot"],
        "last_success_staged_at": success_event(True)["merge"]["window_end"],
    }
    expected[attribute] = "2026-12-13T14:10:00Z"
    assert state.item == expected
    assert "unchanged" in caplog.text
    assert len(writer.logs) == 1


def test_skip_does_not_create_full_eval_marker():
    state = State()
    cycle.mark_success(
        success_event(False),
        config=CONFIG,
        athena=Writer(),
        state=state,
        cloudwatch=CloudWatch(),
        now=lambda: NOW,
    )
    assert "last_full_eval_at" not in state.item


def test_mark_success_never_releases_another_executions_claim(caplog):
    state = State(active_execution="newer", active_since="2026-12-13T14:10:00Z")
    cycle.mark_success(
        success_event(True),
        config=CONFIG,
        athena=Writer(),
        state=state,
        cloudwatch=CloudWatch(),
        now=lambda: NOW,
    )
    assert state.item["active_execution"] == "newer"
    assert state.item["active_since"] == "2026-12-13T14:10:00Z"
    assert "claim no longer owned" in caplog.text


@pytest.mark.parametrize("ran", [False, True])
def test_mark_success_retry_audits_once_and_publishes_original_completion_time(ran):
    state, writer = State(active_execution="self"), Writer()

    class CheckedCloudWatch(CloudWatch):
        def put_metric_data(self, **kwargs):
            assert state.item["last_success_at"] == EVENT["slot"]
            assert len(writer.logs) == 1
            assert all(receipt.get("completed_at") for receipt in state.receipts.values())
            super().put_metric_data(**kwargs)

    cloudwatch = CheckedCloudWatch()
    for elapsed in [30, 90]:
        assert cycle.mark_success(
            success_event(ran),
            config=CONFIG,
            athena=writer,
            state=state,
            cloudwatch=cloudwatch,
            now=lambda elapsed=elapsed: NOW + timedelta(seconds=elapsed),
        ) == {"status": "succeeded"}
    assert len(writer.logs) == 1
    assert (
        cloudwatch.calls
        == [
            {
                "Namespace": "SecurityEventLake/sec-live",
                "MetricData": [
                    {
                        "MetricName": "CycleSucceeded",
                        "Value": 1,
                        "Unit": "Count",
                        "Timestamp": NOW + timedelta(seconds=30),
                    }
                ],
            }
        ]
        * 2
    )
    assert "active_execution" not in state.item


@pytest.mark.parametrize("step", ["guard", "mark_success"])
@pytest.mark.parametrize("committed", [False, True])
def test_audit_failure_is_visible_and_retry_never_inserts_again(step, committed, caplog):
    class FailingWriter(Writer):
        attempts = 0

        def execute(self, statement, **kwargs):
            self.attempts += 1
            if committed:
                super().execute(statement, **kwargs)
            raise TimeoutError("INSERT outcome unknown")

    state, writer, cloudwatch = (
        State(active_execution="self"),
        FailingWriter([query("q", 20)]),
        CloudWatch(),
    )

    def invoke():
        if step == "guard":
            return run_guard(state=state, writer=writer)
        return cycle.mark_success(
            success_event(True),
            config=CONFIG,
            athena=writer,
            state=state,
            cloudwatch=cloudwatch,
            now=lambda: NOW,
        )

    with pytest.raises(TimeoutError, match="INSERT outcome unknown"):
        invoke()
    with pytest.raises(RuntimeError, match="audit incomplete"):
        invoke()
    assert writer.attempts == 1 and len(writer.logs) == int(committed)
    assert "audit failed or completion uncertain" in caplog.text
    assert "INSERT will not be repeated" in caplog.text
    assert not cloudwatch.calls
    assert state.item["active_execution"] == "self"


def test_metric_failure_retries_without_repeating_audit():
    state, writer, cloudwatch = State(active_execution="self"), Writer(), CloudWatch()
    failing = SimpleNamespace(
        put_metric_data=lambda **kwargs: (_ for _ in ()).throw(TimeoutError())
    )
    with pytest.raises(TimeoutError):
        cycle.mark_success(
            success_event(True),
            config=CONFIG,
            athena=writer,
            state=state,
            cloudwatch=failing,
            now=lambda: NOW,
        )
    assert state.item["active_execution"] == "self"
    cycle.mark_success(
        success_event(True),
        config=CONFIG,
        athena=writer,
        state=state,
        cloudwatch=cloudwatch,
        now=lambda: NOW + timedelta(seconds=60),
    )
    assert len(writer.logs) == len(cloudwatch.calls) == 1
    assert cloudwatch.calls[0]["MetricData"][0]["Timestamp"] == NOW
    assert "active_execution" not in state.item


def test_success_handler_wires_cloudwatch_and_namespace(monkeypatch):
    clients = {}

    def client(service, *, config):
        clients[service] = SimpleNamespace(config=config)
        return clients[service]

    monkeypatch.setitem(sys.modules, "botocore.config", SimpleNamespace(Config=SimpleNamespace))
    monkeypatch.setitem(
        sys.modules,
        "boto3",
        SimpleNamespace(
            client=client,
            resource=lambda *args, **kwargs: SimpleNamespace(Table=lambda name: State()),
        ),
    )
    for name in ["STATE_MACHINE_ARN", "WORKGROUP", "RUN_LOG_TABLE", "STATE_TABLE"]:
        monkeypatch.setenv(name, "offline")
    monkeypatch.setenv("METRIC_NAMESPACE", CONFIG.metric_namespace)
    monkeypatch.setattr(cycle, "mark_success", lambda event, **kwargs: kwargs)
    args = cycle.lambda_handler(
        success_event(True) | {"step": "mark_success"},
        SimpleNamespace(get_remaining_time_in_millis=lambda: 300000),
    )
    assert args["cloudwatch"] is clients["cloudwatch"]
    assert args["config"].metric_namespace == CONFIG.metric_namespace


@pytest.mark.parametrize("lookback", [None, "3600"])
def test_guard_handler_uses_adaptive_athena_retries_and_lookback(monkeypatch, lookback):
    clients = {}

    def client(service, *, config):
        clients[service] = config
        return SimpleNamespace()

    monkeypatch.setitem(sys.modules, "botocore.config", SimpleNamespace(Config=SimpleNamespace))
    monkeypatch.setitem(
        sys.modules,
        "boto3",
        SimpleNamespace(
            client=client,
            resource=lambda *args, **kwargs: SimpleNamespace(Table=lambda name: State()),
        ),
    )
    for name in [
        "STATE_MACHINE_ARN",
        "WORKGROUP",
        "RUN_LOG_TABLE",
        "STATE_TABLE",
        "METRIC_NAMESPACE",
    ]:
        monkeypatch.setenv(name, "offline")
    if lookback is None:
        monkeypatch.delenv("FENCE_LOOKBACK_SECONDS", raising=False)
    else:
        monkeypatch.setenv("FENCE_LOOKBACK_SECONDS", lookback)
    monkeypatch.setattr(cycle, "guard", lambda event, **kwargs: kwargs["config"])
    config = cycle.lambda_handler(
        EVENT | {"step": "guard"}, SimpleNamespace(get_remaining_time_in_millis=lambda: 300000)
    )
    assert config.fence_lookback_seconds == int(lookback or "7200")
    assert clients["athena"].retries == {"total_max_attempts": 10, "mode": "adaptive"}
    assert clients["athena"].connect_timeout == 2 and clients["athena"].read_timeout == 5
    assert clients["stepfunctions"].retries == {"total_max_attempts": 2, "mode": "standard"}
    assert "cloudwatch" not in clients


def test_shared_athena_completion_only_does_not_read_results():
    calls = []
    client = SimpleNamespace(
        start_query_execution=lambda **kw: calls.append(kw) or {"QueryExecutionId": "audit"},
        get_query_execution=lambda **kw: {
            "QueryExecution": {
                "Status": {"State": "SUCCEEDED"},
                "Statistics": {"DataScannedInBytes": 7},
            }
        },
    )
    runner = Athena(client, "writer", lambda: 300000)
    result = runner.execute(
        "INSERT audit", table="run_log", check="run_log", audit=True, fetch_results=False
    )
    assert result.rows == [] and result.updated is None and runner.bytes_scanned == 7
    assert calls[0]["WorkGroup"] == "writer"


@pytest.mark.parametrize("event", [None, {}, {"step": "unknown"}])
def test_dispatch_rejects_unknown_step(event):
    with pytest.raises(ValueError, match="step must"):
        cycle.lambda_handler(event, None)
