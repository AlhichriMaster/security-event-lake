"""Offline unit tests for tools.capture.capture and tools.replay.replay."""

import gzip
import hashlib
import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tools.capture import capture as cap
from tools.replay import replay as rep


def sample_records():
    return [
        {
            "eventVersion": "1.09",
            "eventID": "orig-event-1",
            "eventTime": "2026-12-14T19:35:17Z",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "awsRegion": "us-east-1",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::111111111111:assumed-role/r/s",
            },
        },
        {
            "eventVersion": "1.09",
            "eventID": "orig-event-2",
            "eventTime": "2026-12-14T19:45:12Z",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "DeleteTrail",
            "awsRegion": "us-east-1",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::111111111111:assumed-role/r/s",
            },
        },
    ]


# ---------------------------------------------------------------- capture tests


@pytest.mark.parametrize("slug", ["cloudtrail-stop", "tamper_01.a"])
def test_validate_slug_accepts_valid_names(slug):
    assert cap.validate_slug(slug) == slug


@pytest.mark.parametrize("slug", ["", "../escape", "a/b", ".hidden", "UpperCase", "a" * 65])
def test_validate_slug_rejects_invalid_names(slug):
    with pytest.raises(ValueError):
        cap.validate_slug(slug)


def test_parse_expected_normalises_and_validates():
    assert cap.parse_expected("") == []
    assert cap.parse_expected(" logging_tampering , brute_force , logging_tampering ") == [
        "brute_force",
        "logging_tampering",
    ]
    with pytest.raises(ValueError, match="Invalid rule id"):
        cap.parse_expected("logging_tampering,BadRule")


def test_capture_resolves_defaults_and_writes_manifest(tmp_path, capsys):
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if args[0] == "terraform" and args[-1] == "raw_bucket":
            return subprocess.CompletedProcess(args, 0, "sec-live-raw-8b41e614\n", "")
        if args[0] == "terraform" and args[-1] == "stratus_runner_role_arn":
            return subprocess.CompletedProcess(
                args, 0, "arn:aws:iam::111111111111:role/sec-stratus-runner\n", ""
            )
        if args[0] == "aws" and "list-objects-v2" in args:
            body = json.dumps({"CommonPrefixes": [{"Prefix": "cloudtrail/AWSLogs/o-exampleorg1/"}]})
            return subprocess.CompletedProcess(args, 0, body, "")
        pytest.fail(f"unexpected command: {args}")

    collected = {}

    def fake_collect(args):
        collected["args"] = args
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "records.json").write_text(json.dumps(sample_records()))
        return 2

    rc = cap.capture(
        name="cloudtrail-stop",
        start="2026-12-14T19:30:00Z",
        end="2026-12-14T19:50:00Z",
        technique="aws.defense-evasion.cloudtrail-stop",
        expected="logging_tampering",
        captures_root=tmp_path,
        run=run,
        collect_fn=fake_collect,
        now=lambda: datetime(2026, 12, 14, 20, 0, 0, tzinfo=UTC),
    )
    assert rc == 0
    assert collected["args"].bucket == "sec-live-raw-8b41e614"
    assert collected["args"].organization_id == "o-exampleorg1"
    assert collected["args"].account_id == "111111111111"
    manifest = json.loads((tmp_path / "cloudtrail-stop/manifest.json").read_text())
    assert manifest == {
        "name": "cloudtrail-stop",
        "technique": "aws.defense-evasion.cloudtrail-stop",
        "expected_rules": ["logging_tampering"],
        "start": "2026-12-14T19:30:00Z",
        "end": "2026-12-14T19:50:00Z",
        "record_count": 2,
        "role_name": "sec-stratus-runner",
        "session_prefix": "stratus-",
        "captured_at": "2026-12-14T20:00:00Z",
    }
    assert json.loads(capsys.readouterr().out) == manifest


def test_capture_refuses_overwrite_without_force(tmp_path):
    existing = tmp_path / "cloudtrail-stop"
    existing.mkdir(parents=True)
    (existing / "manifest.json").write_text('{"name":"cloudtrail-stop"}')

    def forbidden(*args, **kwargs):
        pytest.fail("existing capture must fail before calling Terraform, AWS, or collect")

    with pytest.raises(ValueError, match="already exists"):
        cap.capture(
            name="cloudtrail-stop",
            start="2026-12-14T19:30:00Z",
            end="2026-12-14T19:50:00Z",
            captures_root=tmp_path,
            run=forbidden,
            collect_fn=forbidden,
        )

    rc = cap.capture(
        name="cloudtrail-stop",
        start="2026-12-14T19:30:00Z",
        end="2026-12-14T19:50:00Z",
        bucket="sec-live-raw-8b41e614",
        organization_id="o-exampleorg1",
        account_id="111111111111",
        force=True,
        captures_root=tmp_path,
        run=forbidden,
        collect_fn=lambda args: 1,
        now=lambda: datetime(2026, 12, 14, 20, 0, 0, tzinfo=UTC),
    )
    assert rc == 0


@pytest.mark.parametrize("exc_type", [KeyError, TypeError, EOFError])
def test_capture_main_catches_collect_errors_without_traceback(monkeypatch, capsys, exc_type):
    def boom(**kwargs):
        raise exc_type("bad archive")

    monkeypatch.setattr(cap, "capture", boom)
    monkeypatch.setenv("NAME", "cloudtrail-stop")
    monkeypatch.setenv("START", "2026-12-14T19:30:00Z")
    monkeypatch.setenv("END", "2026-12-14T19:50:00Z")
    assert cap.main([]) == 1
    err = capsys.readouterr().err
    assert "capture failed:" in err and "Traceback" not in err


def test_capture_uses_role_name_from_sandbox_arn_unless_overridden(tmp_path):
    def run(args, **kwargs):
        if args[0] == "terraform" and args[-1] == "raw_bucket":
            return subprocess.CompletedProcess(args, 0, "sec-live-raw-8b41e614\n", "")
        if args[0] == "terraform" and args[-1] == "stratus_runner_role_arn":
            return subprocess.CompletedProcess(
                args, 0, "arn:aws:iam::111111111111:role/custom-stratus-role\n", ""
            )
        if args[0] == "aws" and "list-objects-v2" in args:
            body = json.dumps({"CommonPrefixes": [{"Prefix": "cloudtrail/AWSLogs/o-exampleorg1/"}]})
            return subprocess.CompletedProcess(args, 0, body, "")
        pytest.fail(f"unexpected command: {args}")

    seen_roles = []

    def fake_collect(args):
        seen_roles.append(args.role_name)
        return 1

    assert (
        cap.capture(
            name="custom-role-auto",
            start="2026-12-14T19:30:00Z",
            end="2026-12-14T19:50:00Z",
            captures_root=tmp_path,
            run=run,
            collect_fn=fake_collect,
            now=lambda: datetime(2026, 12, 14, 20, 0, 0, tzinfo=UTC),
        )
        == 0
    )
    assert (
        cap.capture(
            name="custom-role-override",
            start="2026-12-14T19:30:00Z",
            end="2026-12-14T19:50:00Z",
            role_name="explicit-role",
            captures_root=tmp_path,
            run=run,
            collect_fn=fake_collect,
            now=lambda: datetime(2026, 12, 14, 20, 0, 0, tzinfo=UTC),
        )
        == 0
    )
    assert seen_roles == ["custom-stratus-role", "explicit-role"]
    assert (
        json.loads((tmp_path / "custom-role-auto/manifest.json").read_text())["role_name"]
        == "custom-stratus-role"
    )
    assert (
        json.loads((tmp_path / "custom-role-override/manifest.json").read_text())["role_name"]
        == "explicit-role"
    )


def test_capture_main_reports_errors_without_traceback(monkeypatch, capsys):
    monkeypatch.setenv("NAME", "")
    assert cap.main([]) == 1
    assert "capture failed:" in capsys.readouterr().err


# ---------------------------------------------------------------- replay tests


def test_prepare_records_shifts_timestamps_and_remaps_event_ids():
    records = sample_records()
    snapshot = json.dumps(records)
    now = datetime(2026, 12, 15, 12, 0, 30, 500000, tzinfo=UTC)

    shifted_a, min_a, max_a = rep.prepare_records(records, now=now, run_id="run-a")
    shifted_b, _, _ = rep.prepare_records(records, now=now, run_id="run-b")

    # Input records are never mutated.
    assert json.dumps(records) == snapshot
    assert max_a == datetime(2026, 12, 15, 11, 58, 30, tzinfo=UTC)
    assert min_a == max_a - (
        datetime(2026, 12, 14, 19, 45, 12, tzinfo=UTC)
        - datetime(2026, 12, 14, 19, 35, 17, tzinfo=UTC)
    )
    assert shifted_a[1]["eventTime"] == "2026-12-15T11:58:30Z"
    assert shifted_a[0]["eventTime"] == min_a.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert shifted_a[0]["eventID"] != "orig-event-1"
    assert shifted_a[0]["eventID"] != shifted_a[1]["eventID"]
    assert shifted_a[0]["eventID"] != shifted_b[0]["eventID"]
    assert rep.prepare_records(records, now=now, run_id="run-a")[0] == shifted_a


def test_prepare_records_rejects_span_exceeding_horizon():
    records = [
        {"eventID": "e1", "eventTime": "2026-12-14T00:00:00Z"},
        {"eventID": "e2", "eventTime": "2026-12-14T23:00:00Z"},
    ]
    with pytest.raises(ValueError, match="exceeds replay horizon"):
        rep.prepare_records(records, now=datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC), run_id="r1")


@pytest.mark.parametrize("env", ["", "security-live", "sandbox", "../security-replay"])
def test_replay_refuses_non_replay_environment(env):
    def forbidden(*args, **kwargs):
        pytest.fail("non-replay env must never invoke Terraform or AWS")

    with pytest.raises(ValueError, match="security-replay"):
        rep.replay("cloudtrail-stop", env=env, run=forbidden)


def test_terraform_outputs_rejects_live_resources():
    live_outputs = {
        "raw_bucket": {"value": "sec-live-raw-8b41e614"},
        "landing_bucket": {"value": "sec-replay-landing-1111"},
        "raw_queue_url": {
            "value": "https://sqs.us-east-1.amazonaws.com/111111111111/sec-replay-raw-objects"
        },
        "raw_dlq_url": {
            "value": "https://sqs.us-east-1.amazonaws.com/111111111111/sec-replay-raw-objects-dlq"
        },
        "state_table_name": {"value": "sec-replay-state"},
        "cycle_start_function_name": {"value": "sec-replay-cycle-start"},
        "cycle_state_machine_arn": {
            "value": "arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-cycle"
        },
        "merge_read_settle_seconds": {"value": 120},
    }

    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, 0, json.dumps(live_outputs), "")

    with pytest.raises(ValueError, match="Refusing non-replay resource"):
        rep.terraform_outputs("security-replay", run=run)


def make_replay_outputs():
    return {
        "raw_bucket": {"value": "sec-replay-raw-11112222"},
        "landing_bucket": {"value": "sec-replay-landing-11112222"},
        "raw_queue_url": {
            "value": "https://sqs.us-east-1.amazonaws.com/111111111111/sec-replay-raw-objects"
        },
        "raw_dlq_url": {
            "value": "https://sqs.us-east-1.amazonaws.com/111111111111/sec-replay-raw-objects-dlq"
        },
        "state_table_name": {"value": "sec-replay-state"},
        "cycle_start_function_name": {"value": "sec-replay-cycle-start"},
        "cycle_state_machine_arn": {
            "value": "arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-cycle"
        },
        "merge_read_settle_seconds": {"value": 120},
    }


def write_capture(root, name="cloudtrail-stop", expected_rules=None):
    cdir = root / name
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "records.json").write_text(json.dumps(sample_records()), encoding="utf-8")
    (cdir / "manifest.json").write_text(
        json.dumps(
            {
                "name": name,
                "technique": "aws.defense-evasion.cloudtrail-stop",
                "expected_rules": ["logging_tampering"]
                if expected_rules is None
                else expected_rules,
            }
        ),
        encoding="utf-8",
    )
    return cdir


def test_verify_replay_results_checks_rules_and_alerts():
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
    min_s = now - timedelta(minutes=12)
    max_s = now - timedelta(minutes=2)
    remapped = {"remapped-uid-1"}
    items = [
        {
            "PK": {"S": "OCC#logging_tampering"},
            "SK": {"S": "2026-12-15T11:58:00.000000Z#abc"},
            "rule_id": {"S": "logging_tampering"},
            "status": {"S": "active"},
            "anchor_time": {"S": "2026-12-15T11:58:00.000000Z"},
            "updated_at": {"S": "2026-12-15T12:00:10.000000Z"},
            "evidence_event_uids": {"L": [{"S": "remapped-uid-1"}]},
            "alert_id": {"S": "a" * 64},
        },
        {
            "PK": {"S": "ALERT#" + "a" * 64},
            "SK": {"S": "ALERT"},
            "alert_id": {"S": "a" * 64},
            "rule_id": {"S": "logging_tampering"},
            "status": {"S": "open"},
        },
        # Recent occurrence from another run without overlapping evidence must be ignored (F2).
        {
            "PK": {"S": "OCC#brute_force"},
            "SK": {"S": "2026-12-15T11:55:00.000000Z#other"},
            "rule_id": {"S": "brute_force"},
            "status": {"S": "active"},
            "anchor_time": {"S": "2026-12-15T11:55:00.000000Z"},
            "updated_at": {"S": "2026-12-15T12:00:05.000000Z"},
            "evidence_event_uids": {"L": [{"S": "other-run-uid"}]},
            "alert_id": {"S": "b" * 64},
        },
    ]

    ok = rep.verify_replay_results(
        items,
        expected_rules=["logging_tampering"],
        min_shifted=min_s,
        max_shifted=max_s,
        remapped_event_ids=remapped,
    )
    assert ok["passed"] is True
    assert ok["actual_rules"] == ["logging_tampering"]
    assert ok["alert_ids"] == ["a" * 64]

    missing_expected = rep.verify_replay_results(
        items,
        expected_rules=["logging_tampering", "root_activity"],
        min_shifted=min_s,
        max_shifted=max_s,
        remapped_event_ids=remapped,
    )
    assert missing_expected["passed"] is False
    assert missing_expected["missing_rules"] == ["root_activity"]

    unexpected = rep.verify_replay_results(
        items,
        expected_rules=[],
        min_shifted=min_s,
        max_shifted=max_s,
        remapped_event_ids=remapped,
    )
    assert unexpected["passed"] is False
    assert unexpected["unexpected_rules"] == ["logging_tampering"]


def test_end_to_end_replay_orchestration_waits_for_merge_settle_and_retries_busy(tmp_path, capsys):
    write_capture(tmp_path)
    clock_state = {"now": datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC), "mono": 0.0}
    run_id = "20261215t120000z-deadbeef"
    shifted, _, _ = rep.prepare_records(sample_records(), now=clock_state["now"], run_id=run_id)
    expected_uids = [r["eventID"] for r in shifted]
    ingested_at = datetime(2026, 12, 15, 12, 0, 10, tzinfo=UTC)
    settle_deadline = ingested_at + timedelta(seconds=125)

    uploaded = {}
    describe_calls = {"n": 0}
    list_prefixes = []
    start_calls = {"n": 0}
    cycle_started_at = []

    def now_fn():
        return clock_state["now"]

    def clock():
        return clock_state["mono"]

    def sleep(secs):
        clock_state["mono"] += secs
        clock_state["now"] += timedelta(seconds=secs)

    def run(args, **kwargs):
        if args[0] == "terraform":
            return subprocess.CompletedProcess(args, 0, json.dumps(make_replay_outputs()), "")
        if args[0] != "aws":
            pytest.fail(f"unexpected command: {args}")
        if args[4:6] == ["s3api", "put-object"]:
            bucket = args[args.index("--bucket") + 1]
            key = args[args.index("--key") + 1]
            body = Path(args[args.index("--body") + 1]).read_bytes()
            assert bucket == "sec-replay-raw-11112222"
            assert (
                key.startswith("cloudtrail/AWSLogs/")
                and "/CloudTrail/" in key
                and key.endswith(".json.gz")
            )
            payload = json.loads(gzip.decompress(body))
            assert payload["Records"] == shifted
            uploaded["key"] = key
            uploaded["etag"] = "abc123etag"
            uploaded["hash"] = hashlib.sha256((key + "abc123etag").encode()).hexdigest()
            return subprocess.CompletedProcess(args, 0, json.dumps({"ETag": '"abc123etag"'}), "")
        if args[4:6] == ["s3api", "list-objects-v2"]:
            prefix = args[args.index("--prefix") + 1]
            list_prefixes.append(prefix)
            assert prefix == "landing/_receipts/arrival_date=2026-12-15/"
            if len(list_prefixes) == 1:
                return subprocess.CompletedProcess(args, 0, json.dumps({"IsTruncated": False}), "")
            clock_state["now"] = ingested_at
            receipt_key = (
                f"landing/_receipts/arrival_date=2026-12-15/arrival_hour=12/{uploaded['hash']}.json"
            )
            return subprocess.CompletedProcess(
                args, 0, json.dumps({"Contents": [{"Key": receipt_key}], "IsTruncated": False}), ""
            )
        if args[4:6] == ["s3", "cp"]:
            receipt = {
                "rejected_count": 0,
                "rows_per_table": {"api_activity": 2},
                "_ingested_at": "2026-12-15T12:00:10Z",
            }
            return subprocess.CompletedProcess(args, 0, json.dumps(receipt), "")
        if args[4:6] == ["lambda", "invoke"]:
            cycle_started_at.append(clock_state["now"])
            assert clock_state["now"] >= settle_deadline
            start_calls["n"] += 1
            out_file = Path(args[-1])
            exec_name = f"manual-20261215T12021{start_calls['n']}Z"
            out_file.write_text(json.dumps({"started": True, "name": exec_name}))
            return subprocess.CompletedProcess(args, 0, json.dumps({"StatusCode": 200}), "")
        if args[4:6] == ["stepfunctions", "describe-execution"]:
            describe_calls["n"] += 1
            if describe_calls["n"] == 1:
                return subprocess.CompletedProcess(
                    args,
                    0,
                    json.dumps(
                        {
                            "status": "SUCCEEDED",
                            "output": json.dumps({"guard_result": {"value": {"proceed": False}}}),
                        }
                    ),
                    "",
                )
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps(
                    {
                        "status": "SUCCEEDED",
                        "output": json.dumps(
                            {
                                "guard_result": {"value": {"proceed": True}},
                                "merge_result": {"value": {"rows_out": 2}},
                                "decision_result": {"value": {"detection_ran": True}},
                                "success": {"value": {"status": "succeeded"}},
                            }
                        ),
                    }
                ),
                "",
            )
        if args[4:6] == ["dynamodb", "scan"]:
            table = args[args.index("--table-name") + 1]
            assert table == "sec-replay-state"
            items = [
                {
                    "PK": {"S": "OCC#logging_tampering"},
                    "SK": {"S": "2026-12-15T11:58:00.000000Z#occ1"},
                    "rule_id": {"S": "logging_tampering"},
                    "status": {"S": "active"},
                    "anchor_time": {"S": "2026-12-15T11:58:00.000000Z"},
                    "updated_at": {"S": "2026-12-15T12:02:25.000000Z"},
                    "evidence_event_uids": {"L": [{"S": expected_uids[1]}]},
                    "alert_id": {"S": "c" * 64},
                },
                {
                    "PK": {"S": "ALERT#" + "c" * 64},
                    "SK": {"S": "ALERT"},
                    "alert_id": {"S": "c" * 64},
                    "rule_id": {"S": "logging_tampering"},
                    "status": {"S": "open"},
                },
            ]
            return subprocess.CompletedProcess(args, 0, json.dumps({"Items": items}), "")
        pytest.fail(f"unexpected aws command: {args}")

    rc = rep.replay(
        "cloudtrail-stop",
        captures_root=tmp_path,
        run_id=run_id,
        run=run,
        now=now_fn,
        sleep=sleep,
        clock=clock,
    )
    assert rc == 0
    assert start_calls["n"] == 2
    assert cycle_started_at[0] >= settle_deadline
    summary = json.loads(capsys.readouterr().out)
    assert summary["passed"] is True
    assert summary["expected_rules"] == ["logging_tampering"]
    assert summary["actual_rules"] == ["logging_tampering"]
    assert summary["alert_ids"] == ["c" * 64]
    assert summary["object_hash"] == uploaded["hash"]


def test_run_cycle_fails_when_merge_outputs_zero_rows():
    def run(args, **kwargs):
        if args[4:6] == ["lambda", "invoke"]:
            Path(args[-1]).write_text('{"started":true,"name":"manual-20261215T120000Z"}')
            return subprocess.CompletedProcess(args, 0, '{"StatusCode":200}', "")
        if args[4:6] == ["stepfunctions", "describe-execution"]:
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps(
                    {
                        "status": "SUCCEEDED",
                        "output": json.dumps(
                            {
                                "guard_result": {"value": {"proceed": True}},
                                "merge_result": {"value": {"rows_out": 0}},
                                "decision_result": {"value": {"detection_ran": False}},
                                "success": {"value": {"status": "succeeded"}},
                            }
                        ),
                    }
                ),
                "",
            )
        pytest.fail(f"unexpected command: {args}")

    with pytest.raises(RuntimeError, match="merged zero rows"):
        rep.run_cycle(
            function_name="sec-replay-cycle-start",
            state_machine_arn="arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-cycle",
            run=run,
            sleep=lambda _: None,
        )


def test_wait_for_receipt_spans_utc_midnight_and_reports_queues():
    seen_prefixes = []
    clock_state = {"t": 0.0, "now": datetime(2026, 12, 15, 23, 59, 58, tzinfo=UTC)}

    def run(args, **kwargs):
        if args[4:6] == ["s3api", "list-objects-v2"]:
            seen_prefixes.append(args[args.index("--prefix") + 1])
            clock_state["now"] = datetime(2026, 12, 16, 0, 0, 2, tzinfo=UTC)
            return subprocess.CompletedProcess(args, 0, json.dumps({"IsTruncated": False}), "")
        if args[4:6] == ["sqs", "get-queue-attributes"]:
            queue_url = args[args.index("--queue-url") + 1]
            attrs = (
                {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "1"}
                if queue_url.endswith("raw-objects")
                else {
                    "ApproximateNumberOfMessages": "0",
                    "ApproximateNumberOfMessagesNotVisible": "0",
                }
            )
            return subprocess.CompletedProcess(args, 0, json.dumps({"Attributes": attrs}), "")
        pytest.fail(f"unexpected command: {args}")

    def clock():
        clock_state["t"] += 2.0
        return clock_state["t"]

    with pytest.raises(
        RuntimeError,
        match=r"raw queue visible=0, in_flight=1; replay DLQ depth=0, may include earlier runs",
    ):
        rep.wait_for_receipt(
            "sec-replay-landing-1111",
            "https://sqs.us-east-1.amazonaws.com/111111111111/sec-replay-raw-objects-dlq",
            "0" * 64,
            upload_time=datetime(2026, 12, 15, 23, 59, 58, tzinfo=UTC),
            raw_queue_url="https://sqs.us-east-1.amazonaws.com/111111111111/sec-replay-raw-objects",
            timeout_seconds=3,
            run=run,
            now=lambda: clock_state["now"],
            sleep=lambda _: None,
            clock=clock,
        )
    assert "landing/_receipts/arrival_date=2026-12-15/" in seen_prefixes
    assert "landing/_receipts/arrival_date=2026-12-16/" in seen_prefixes


def test_replay_default_run_id_and_alert_gsi_lag_retry(tmp_path, capsys):
    write_capture(tmp_path)
    clock_state = {"now": datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC), "mono": 0.0}
    state = {"uploaded_key": "", "uploaded_hash": "", "uids": [], "cycles": 0, "scans": 0}

    def now_fn():
        return clock_state["now"]

    def clock():
        return clock_state["mono"]

    def sleep(secs):
        clock_state["mono"] += secs
        clock_state["now"] += timedelta(seconds=secs)

    def run(args, **kwargs):
        if args[0] == "terraform":
            return subprocess.CompletedProcess(args, 0, json.dumps(make_replay_outputs()), "")
        if args[4:6] == ["s3api", "put-object"]:
            key = args[args.index("--key") + 1]
            payload = json.loads(gzip.decompress(Path(args[args.index("--body") + 1]).read_bytes()))
            state["uploaded_key"] = key
            state["uploaded_hash"] = hashlib.sha256((key + "etag1").encode()).hexdigest()
            state["uids"] = [r["eventID"] for r in payload["Records"]]
            return subprocess.CompletedProcess(args, 0, json.dumps({"ETag": '"etag1"'}), "")
        if args[4:6] == ["s3api", "list-objects-v2"]:
            receipt_key = (
                "landing/_receipts/arrival_date=2026-12-15/arrival_hour=12/"
                f"{state['uploaded_hash']}.json"
            )
            return subprocess.CompletedProcess(
                args, 0, json.dumps({"Contents": [{"Key": receipt_key}], "IsTruncated": False}), ""
            )
        if args[4:6] == ["s3", "cp"]:
            receipt = {
                "rejected_count": 0,
                "rows_per_table": {"api_activity": 2},
                "_ingested_at": "2026-12-15T12:00:00Z",
            }
            return subprocess.CompletedProcess(args, 0, json.dumps(receipt), "")
        if args[4:6] == ["lambda", "invoke"]:
            state["cycles"] += 1
            Path(args[-1]).write_text(
                json.dumps({"started": True, "name": f"manual-20261215T12020{state['cycles']}Z"})
            )
            return subprocess.CompletedProcess(args, 0, json.dumps({"StatusCode": 200}), "")
        if args[4:6] == ["stepfunctions", "describe-execution"]:
            # Cycle 2 skips Detect (rows_out=0) while assigning lagged alerts.
            out = (
                {
                    "guard_result": {"value": {"proceed": True}},
                    "merge_result": {"value": {"rows_out": 2}},
                    "decision_result": {"value": {"detection_ran": True}},
                    "success": {"value": {"status": "succeeded"}},
                }
                if state["cycles"] == 1
                else {
                    "guard_result": {"value": {"proceed": True}},
                    "merge_result": {"value": {"rows_out": 0}},
                    "decision_result": {"value": {"detection_ran": False}},
                    "success": {"value": {"status": "succeeded"}},
                }
            )
            return subprocess.CompletedProcess(
                args, 0, json.dumps({"status": "SUCCEEDED", "output": json.dumps(out)}), ""
            )
        if args[4:6] == ["dynamodb", "scan"]:
            state["scans"] += 1
            occ = {
                "PK": {"S": "OCC#logging_tampering"},
                "SK": {"S": "2026-12-15T11:58:00.000000Z#occ1"},
                "rule_id": {"S": "logging_tampering"},
                "status": {"S": "active"},
                "anchor_time": {"S": "2026-12-15T11:58:00.000000Z"},
                "evidence_event_uids": {"L": [{"S": state["uids"][0]}]},
            }
            if state["scans"] == 1:
                # Simulate assign_pending GSI lag on first cycle: no alert_id yet.
                return subprocess.CompletedProcess(args, 0, json.dumps({"Items": [occ]}), "")
            occ["alert_id"] = {"S": "d" * 64}
            alert = {
                "PK": {"S": "ALERT#" + "d" * 64},
                "SK": {"S": "ALERT"},
                "alert_id": {"S": "d" * 64},
                "rule_id": {"S": "logging_tampering"},
                "status": {"S": "open"},
            }
            return subprocess.CompletedProcess(args, 0, json.dumps({"Items": [occ, alert]}), "")
        pytest.fail(f"unexpected command: {args}")

    rc = rep.replay(
        "cloudtrail-stop",
        captures_root=tmp_path,
        run=run,
        now=now_fn,
        sleep=sleep,
        clock=clock,
    )
    assert rc == 0
    assert state["cycles"] == 2
    assert state["scans"] == 2
    summary = json.loads(capsys.readouterr().out)
    assert rep.RUN_ID_RE.fullmatch(summary["run_id"])
    assert summary["run_id"].startswith("20261215t120000z-")
    assert summary["run_id"] in state["uploaded_key"]
    assert summary["alert_ids"] == ["d" * 64]
