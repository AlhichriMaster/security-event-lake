"""Generic crash-and-recovery tests over real moto + DuckDB (Issue #23)."""

import copy
from datetime import UTC, datetime

import pytest

from tests.crash_harness import (
    STEPS,
    CrashInjected,
    CrashWorld,
    assert_converged,
    fault_after_project_merge,
    fault_after_sns_publish,
)

BASE_TIME = datetime(2026, 12, 14, 20, 0, 0, tzinfo=UTC)


def make_event(
    *,
    event_id,
    event_time,
    event_name,
    role_name="example-admin",
    error_code=None,
):
    event = {
        "eventVersion": "1.11",
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": f"AROAEXAMPLEEXAMPLE:{role_name}",
            "arn": f"arn:aws:sts::111111111111:assumed-role/{role_name}/session",
            "accountId": "111111111111",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": "AROAEXAMPLEEXAMPLE",
                    "arn": f"arn:aws:iam::111111111111:role/{role_name}",
                    "accountId": "111111111111",
                    "userName": role_name,
                }
            },
        },
        "eventTime": event_time,
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": event_name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": "192.0.2.10",
        "userAgent": "aws-cli/2.0 crash-harness",
        "requestParameters": {"name": "sec-org-trail"},
        "responseElements": None,
        "eventID": event_id,
        "readOnly": False,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "111111111111",
    }
    if error_code is not None:
        event["errorCode"] = error_code
        event["errorMessage"] = "Access denied"
    return event


def single_cycle_records():
    return [
        make_event(
            event_id="00000000-0000-4000-8000-000000000101",
            event_time="2026-12-14T19:55:00Z",
            event_name="StopLogging",
            role_name="operator-a",
        ),
        make_event(
            event_id="00000000-0000-4000-8000-000000000102",
            event_time="2026-12-14T19:56:00Z",
            event_name="DeleteTrail",
            role_name="operator-a",
        ),
        make_event(
            event_id="00000000-0000-4000-8000-000000000103",
            event_time="2026-12-14T19:57:00Z",
            event_name="StopLogging",
            role_name="operator-b",
            error_code="AccessDenied",
        ),
    ]


def run_single_cycle_baseline():
    with CrashWorld(BASE_TIME) as world:
        world.ingest_records(single_cycle_records(), arrival_time=BASE_TIME)
        world.advance(120)
        world.run_cycle()
        world.run_until_settled()
        return world.snapshot(), world.drain_notifications()


@pytest.mark.parametrize("kill_after", STEPS)
def test_single_cycle_kill_after_every_step_converges(kill_after):
    baseline_snap, baseline_notes = run_single_cycle_baseline()
    assert len(baseline_snap["occurrences"]) == 3
    assert len(baseline_snap["alerts"]) == 2
    assert len(baseline_snap["curated_detections"]) == 3
    assert len(baseline_snap["curated_alerts"]) == 2
    assert len(baseline_notes) == 2

    with CrashWorld(BASE_TIME) as world:
        world.ingest_records(single_cycle_records(), arrival_time=BASE_TIME)
        world.advance(120)
        with pytest.raises(CrashInjected, match=f"killed after {kill_after}"):
            world.run_cycle(kill_after=kill_after)
        world.run_until_settled()
        recovered_snap = world.snapshot()
        recovered_notes = world.drain_notifications()

    assert_converged(baseline_snap, baseline_notes, recovered_snap, recovered_notes)


def run_escalation_baseline():
    with CrashWorld(BASE_TIME) as world:
        world.ingest_records(
            [
                make_event(
                    event_id="00000000-0000-4000-8000-000000000201",
                    event_time="2026-12-14T19:55:00Z",
                    event_name="StopLogging",
                    role_name="escalate-role",
                    error_code="AccessDenied",
                )
            ],
            arrival_time=BASE_TIME,
            key_suffix="cycle1",
        )
        world.advance(120)
        world.run_cycle()
        world.run_until_settled()

        arrival_2 = world.now()
        world.ingest_records(
            [
                make_event(
                    event_id="00000000-0000-4000-8000-000000000202",
                    event_time="2026-12-14T20:03:00Z",
                    event_name="StopLogging",
                    role_name="escalate-role",
                )
            ],
            arrival_time=arrival_2,
            key_suffix="cycle2",
        )
        world.advance(120)
        world.run_cycle()
        world.run_until_settled()
        return world.snapshot(), world.drain_notifications()


@pytest.mark.parametrize("kill_after", STEPS)
def test_escalation_cycle_kill_after_every_step_converges(kill_after):
    baseline_snap, baseline_notes = run_escalation_baseline()
    assert len(baseline_snap["occurrences"]) == 2
    assert len(baseline_snap["alerts"]) == 1
    alert = next(iter(baseline_snap["alerts"].values()))
    assert alert["max_severity"] == "critical"
    assert alert["notified_severity"] == "critical"
    assert alert["event_count"] == 2
    assert {(n["alert_id"], n["severity"]) for n in baseline_notes} == {
        (alert["alert_id"], "high"),
        (alert["alert_id"], "critical"),
    }

    with CrashWorld(BASE_TIME) as world:
        world.ingest_records(
            [
                make_event(
                    event_id="00000000-0000-4000-8000-000000000201",
                    event_time="2026-12-14T19:55:00Z",
                    event_name="StopLogging",
                    role_name="escalate-role",
                    error_code="AccessDenied",
                )
            ],
            arrival_time=BASE_TIME,
            key_suffix="cycle1",
        )
        world.advance(120)
        world.run_cycle()
        world.run_until_settled()

        arrival_2 = world.now()
        world.ingest_records(
            [
                make_event(
                    event_id="00000000-0000-4000-8000-000000000202",
                    event_time="2026-12-14T20:03:00Z",
                    event_name="StopLogging",
                    role_name="escalate-role",
                )
            ],
            arrival_time=arrival_2,
            key_suffix="cycle2",
        )
        world.advance(120)
        with pytest.raises(CrashInjected, match=f"killed after {kill_after}"):
            world.run_cycle(kill_after=kill_after)
        world.run_until_settled()
        recovered_snap = world.snapshot()
        recovered_notes = world.drain_notifications()

    assert_converged(baseline_snap, baseline_notes, recovered_snap, recovered_notes)


def test_crash_inside_notify_after_publish_duplicates_at_most_never_misses():
    event = [
        make_event(
            event_id="00000000-0000-4000-8000-000000000301",
            event_time="2026-12-14T19:55:00Z",
            event_name="StopLogging",
            role_name="notify-crash",
        )
    ]
    with CrashWorld(BASE_TIME) as base:
        base.ingest_records(event, arrival_time=BASE_TIME)
        base.advance(120)
        base.run_cycle()
        base.run_until_settled()
        base_snap, base_notes = base.snapshot(), base.drain_notifications()

    with CrashWorld(BASE_TIME) as world:
        world.ingest_records(event, arrival_time=BASE_TIME)
        world.advance(120)
        with fault_after_sns_publish(world), pytest.raises(CrashInjected, match="SNS publish"):
            world.run_cycle()
        world.run_until_settled()
        rec_snap, rec_notes = world.snapshot(), world.drain_notifications()

    assert_converged(base_snap, base_notes, rec_snap, rec_notes, allowed_duplicates=1)
    # Exactly one extra copy of the single in-flight alert is produced here.
    assert len(rec_notes) == 2


def test_crash_inside_project_after_merge_is_idempotent():
    with CrashWorld(BASE_TIME) as base:
        base.ingest_records(single_cycle_records(), arrival_time=BASE_TIME)
        base.advance(120)
        base.run_cycle()
        base.run_until_settled()
        base_snap, base_notes = base.snapshot(), base.drain_notifications()

    with CrashWorld(BASE_TIME) as world:
        world.ingest_records(single_cycle_records(), arrival_time=BASE_TIME)
        world.advance(120)
        with fault_after_project_merge(world), pytest.raises(CrashInjected, match="Project MERGE"):
            world.run_cycle()
        world.run_until_settled()
        rec_snap, rec_notes = world.snapshot(), world.drain_notifications()

    assert_converged(base_snap, base_notes, rec_snap, rec_notes)


def test_guard_fences_orphaned_athena_query_after_crash():
    baseline_snap, baseline_notes = run_single_cycle_baseline()

    with CrashWorld(BASE_TIME) as world:
        world.ingest_records(single_cycle_records(), arrival_time=BASE_TIME)
        world.advance(120)
        with pytest.raises(CrashInjected, match="killed after merge"):
            world.run_cycle(kill_after="merge")

        # Simulate an orphaned writer query left RUNNING 400s before recovery.
        orphan_id = world.athena_client.inject_orphan(world.now())
        world.advance(400)
        res = world.run_cycle()
        assert res["status"] == "succeeded"
        assert world.athena_client.queries[orphan_id]["state"] == "CANCELLED"
        world.run_until_settled()
        rec_snap, rec_notes = world.snapshot(), world.drain_notifications()

    assert_converged(baseline_snap, baseline_notes, rec_snap, rec_notes)


def test_assert_converged_detects_missing_notification_and_aggregate_drift():
    snap, notes = run_single_cycle_baseline()

    # Missing notification.
    with pytest.raises(AssertionError):
        assert_converged(snap, notes, snap, notes[:-1])

    # Unexpected duplicate notification when allowed_duplicates=0.
    with pytest.raises(AssertionError):
        assert_converged(snap, notes, snap, [*notes, notes[0]])

    # Stale or mutated notification payload.
    bad_note = copy.deepcopy(notes)
    bad_note[0]["event_count"] = 999
    with pytest.raises(AssertionError):
        assert_converged(snap, notes, snap, bad_note)

    # Missing alert in DynamoDB.
    missing_alert_snap = copy.deepcopy(snap)
    missing_alert_snap["alerts"].pop(next(iter(missing_alert_snap["alerts"])))
    with pytest.raises(AssertionError):
        assert_converged(snap, notes, missing_alert_snap, notes)

    # Missing curated alert row in DuckDB.
    missing_curated_alert_snap = copy.deepcopy(snap)
    missing_curated_alert_snap["curated_alerts"].pop()
    with pytest.raises(AssertionError):
        assert_converged(snap, notes, missing_curated_alert_snap, notes)

    # Alert aggregate mismatch in DynamoDB.
    bad_alert_snap = copy.deepcopy(snap)
    first_pk = next(iter(bad_alert_snap["alerts"]))
    bad_alert_snap["alerts"][first_pk]["event_count"] = 999
    with pytest.raises(AssertionError):
        assert_converged(snap, notes, bad_alert_snap, notes)

    # Missing occurrence.
    missing_occ_snap = copy.deepcopy(snap)
    missing_occ_snap["occurrences"].pop(next(iter(missing_occ_snap["occurrences"])))
    with pytest.raises(AssertionError):
        assert_converged(snap, notes, missing_occ_snap, notes)

    # Unreleased claim in STATE.
    unreleased_claim_snap = copy.deepcopy(snap)
    unreleased_claim_snap["state"]["claim_released"] = False
    with pytest.raises(AssertionError):
        assert_converged(snap, notes, unreleased_claim_snap, notes)
