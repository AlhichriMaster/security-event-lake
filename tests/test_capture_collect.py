"""Offline raw-bucket collection proof; every AWS subprocess is mocked."""

import gzip
import json
from datetime import timedelta
from types import SimpleNamespace

import pytest

from tools.capture import collect

ACCOUNT = "333333333333"
ROLE = "sec-stratus-runner"
SESSION = "stratus-aws.defense-evasion.cloudtrail-stop"
ROOT = f"cloudtrail/AWSLogs/o-exampleorg1/{ACCOUNT}/CloudTrail/us-east-1/"
START = "2026-01-01T23:59:00Z"
END = "2026-01-02T00:01:00Z"


def event(uid="event-a", time=START, session=SESSION):
    return {
        "eventID": uid,
        "eventName": "StopLogging",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventTime": time,
        "userIdentity": {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/{session}",
        },
        "requestParameters": None,
        "errorCode": "AccessDenied",
        "errorMessage": "Synthetic denied attempt",
    }


def assume_event():
    record = event("assume")
    record.update(
        eventName="AssumeRole",
        eventSource="sts.amazonaws.com",
        userIdentity={"type": "AssumedRole", "arn": "synthetic-admin"},
        requestParameters={
            "roleArn": f"arn:aws:iam::{ACCOUNT}:role/{ROLE}",
            "roleSessionName": SESSION,
        },
    )
    return record


def arguments(out):
    return [
        "--bucket",
        "example-raw-bucket",
        "--organization-id",
        "o-exampleorg1",
        "--account-id",
        ACCOUNT,
        "--start",
        START,
        "--end",
        END,
        "--out",
        str(out),
    ]


def test_role_and_session_matching():
    assert collect.matches(event(), ACCOUNT, ROLE, "stratus-")
    assert collect.matches(event(session="stratus-denied-org-trail"), ACCOUNT, ROLE, "stratus-")
    assert collect.matches(assume_event(), ACCOUNT, ROLE, "stratus-")
    for record in (
        event(session="ordinary-session"),
        event(session=""),
        event(session="stratus-x/extra"),
        event() | {"userIdentity": {"type": "IAMUser", "arn": event()["userIdentity"]["arn"]}},
        event() | {"userIdentity": None},
        assume_event() | {"eventSource": "example.amazonaws.com"},
        assume_event() | {"eventName": "Other"},
        assume_event() | {"requestParameters": None},
    ):
        assert not collect.matches(record, ACCOUNT, ROLE, "stratus-")
    for params in (
        {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/another-role"},
        {"roleSessionName": "ordinary-session"},
        {"roleSessionName": None},
    ):
        record = assume_event()
        record["requestParameters"].update(params)
        assert not collect.matches(record, ACCOUNT, ROLE, "stratus-")
    assert not collect.matches(event(), "222222222222", ROLE, "stratus-")
    assert not collect.matches(assume_event(), "222222222222", ROLE, "stratus-")
    assert not collect.matches(event(), ACCOUNT, ROLE + "-other", "stratus-")
    assert collect.matches(event(session="custom-run"), ACCOUNT, ROLE, "custom-")


def test_paginated_multiday_collection_and_delivery(tmp_path, monkeypatch):
    calls = []
    first = ROOT + "2026/01/01/first.json.gz"
    second = ROOT + "2026/01/02/second.json.gz"
    payloads = {
        first: [
            event("b"),
            event("a"),
            assume_event(),
            event("before", "2026-01-01T23:58:59Z"),
            event(session="other"),
        ],
        second: [event("end", END), event("after", "2026-01-02T00:01:00.000001Z")],
    }

    def fake(command, **kwargs):
        calls.append(command)
        assert command[:4] == ["aws", "--region", "us-east-1", "--no-cli-pager"]
        assert "env" not in kwargs and not kwargs.get("shell")
        if command[4:6] == ["s3api", "list-objects-v2"]:
            assert "--no-paginate" in command
            prefix = command[command.index("--prefix") + 1]
            if prefix.endswith("2026/01/01/"):
                if "--continuation-token" not in command:
                    response = {
                        "Contents": [
                            {"Key": first.replace("CloudTrail/", "CloudTrail-Digest/")},
                            {"Key": prefix + "not-a-log.txt"},
                        ],
                        "IsTruncated": True,
                        "NextContinuationToken": "next-page",
                    }
                else:
                    assert command[command.index("--continuation-token") + 1] == "next-page"
                    response = {"Contents": [{"Key": first, "LastModified": END}]}
            else:
                assert prefix == ROOT + "2026/01/02/"
                response = {
                    "Contents": [
                        {
                            "Key": second,
                            "LastModified": "2026-01-02T00:06:00+00:00",
                        }
                    ]
                }
            stdout = json.dumps(response).encode()
        else:
            assert command[4:6] == ["s3", "cp"]
            assert command[-1] == "-"
            key = command[6].removeprefix("s3://example-raw-bucket/")
            stdout = gzip.compress(json.dumps({"Records": payloads[key]}).encode())
        return SimpleNamespace(returncode=0, stdout=stdout, stderr=b"")

    monkeypatch.setattr(collect.subprocess, "run", fake)
    out = tmp_path / "private"
    assert collect.main(arguments(out)) == 0
    records = json.loads((out / "records.json").read_text())
    assert [record["eventID"] for record in records] == ["a", "assume", "b", "end"]
    assert records[0] == event("a")  # Records remain unmodified, including denied errors.
    report = json.loads((out / "delivery.json").read_text())
    assert report["delaySeconds"] == {"min": 120, "median": 120, "max": 300}
    assert report["records"][0] == {
        "eventID": "a",
        "eventName": "StopLogging",
        "eventTime": START,
        "objectKey": first,
        "LastModified": END,
        "delaySeconds": 120,
    }
    assert len(calls) == 5


@pytest.mark.parametrize(
    "start,end,slack,dates",
    [
        (
            "2026-01-01T23:50:00Z",
            "2026-01-01T23:55:00Z",
            None,
            ["2026/01/01/", "2026/01/02/"],
        ),
        (
            "2026-01-02T00:05:00Z",
            "2026-01-02T00:10:00Z",
            None,
            ["2026/01/01/", "2026/01/02/"],
        ),
        ("2026-01-01T23:50:00Z", "2026-01-01T23:55:00Z", 0, ["2026/01/01/"]),
        (
            "2026-01-01T22:00:00Z",
            "2026-01-01T22:05:00Z",
            120,
            ["2026/01/01/", "2026/01/02/"],
        ),
    ],
)
def test_listing_slack_expands_prefixes_only(tmp_path, monkeypatch, start, end, slack, dates):
    prefixes = []
    key = ROOT + dates[-1] + "delivered.json.gz"
    records = [
        event("start", start),
        event("end", end),
        event("before", (collect.utc_time(start) - timedelta(seconds=1)).isoformat()),
        event("after", (collect.utc_time(end) + timedelta(seconds=1)).isoformat()),
    ]

    def fake(command, **kwargs):
        if command[4:6] == ["s3api", "list-objects-v2"]:
            prefix = command[command.index("--prefix") + 1]
            prefixes.append(prefix)
            contents = [{"Key": key, "LastModified": end}] if key.startswith(prefix) else []
            stdout = json.dumps({"Contents": contents}).encode()
        else:
            assert command[4:] == ["s3", "cp", f"s3://example-raw-bucket/{key}", "-"]
            stdout = gzip.compress(json.dumps({"Records": records}).encode())
        return SimpleNamespace(returncode=0, stdout=stdout, stderr=b"")

    monkeypatch.setattr(collect.subprocess, "run", fake)
    out = tmp_path / "private"
    args = arguments(out)
    args[args.index("--start") + 1] = start
    args[args.index("--end") + 1] = end
    if slack is not None:
        args += ["--listing-slack-minutes", str(slack)]
    assert collect.main(args) == 0
    assert prefixes == [ROOT + date for date in dates]
    assert [record["eventID"] for record in json.loads((out / "records.json").read_text())] == [
        "start",
        "end",
    ]


def test_negative_listing_slack_never_calls_aws(tmp_path, monkeypatch, capsys):
    def unexpected(*args, **kwargs):
        pytest.fail("Invalid listing slack must fail before any subprocess")

    monkeypatch.setattr(collect.subprocess, "run", unexpected)
    out = tmp_path / "out"
    assert collect.main(arguments(out) + ["--listing-slack-minutes", "-1"]) == 1
    assert "nonnegative" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize("response", [{}, {"Contents": []}])
def test_empty_collection_fails_without_output(tmp_path, monkeypatch, capsys, response):
    monkeypatch.setattr(
        collect.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0, stdout=json.dumps(response).encode(), stderr=b""
        ),
    )
    out = tmp_path / "missing"
    assert collect.main(arguments(out)) == 1
    assert "No matching CloudTrail records" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize(
    "value", ["2026-01-01", "2026-01-01T00:00:00", "2026-01-01T01:00:00+01:00"]
)
def test_invalid_utc_time(value):
    with pytest.raises(ValueError, match="UTC"):
        collect.utc_time(value)


def test_reversed_window_never_calls_aws(tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("Invalid window must fail before any subprocess")

    monkeypatch.setattr(collect.subprocess, "run", unexpected)
    args = arguments(tmp_path / "out")
    args[args.index("--end") + 1] = "2025-12-31T00:00:00Z"
    assert collect.main(args) == 1


def test_cli_failure_and_bad_pagination(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        collect.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=1, stdout=b"", stderr=b"mock denial"),
    )
    out = tmp_path / "out"
    assert collect.main(arguments(out)) == 1
    assert "mock denial" in capsys.readouterr().err
    monkeypatch.setattr(
        collect.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=b'{"IsTruncated": true}', stderr=b""),
    )
    assert collect.main(arguments(out)) == 1
    assert "continuation token" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize("follow", [True, False])
def test_follow_direct_child_once_even_when_delivered_first(tmp_path, monkeypatch, follow):
    child = f"arn:aws:sts::{ACCOUNT}:assumed-role/child/test"

    def call(uid, arn, error=None):
        return event(uid) | {
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "errorCode": error,
            "responseElements": {"assumedRoleUser": {"arn": arn}},
        }

    def activity(uid, arn):
        return event(uid) | {"userIdentity": {"type": "AssumedRole", "arn": arn}}

    foreign = child.replace(ACCOUNT, "222222222222")
    payloads = {
        "first": [
            activity("child", child),
            activity("other", child + "-other"),
            activity("foreign", foreign),
            activity("failed", child + "-failed"),
        ],
        "second": [
            call("assume", child),
            call("again", child),
            call("cross", foreign),
            call("denied", child + "-failed", "Denied"),
            call("self", event()["userIdentity"]["arn"]),
        ],
    }
    monkeypatch.setattr(
        collect, "objects", lambda *args: [{"Key": key, "LastModified": END} for key in payloads]
    )
    fetched = []

    def fetch(service, action, url, dest, *, binary):
        key = url.split("/")[-1]
        fetched.append(key)
        return gzip.compress(json.dumps({"Records": payloads[key]}).encode())

    monkeypatch.setattr(collect, "cli", fetch)
    flags = [] if follow else ["--no-follow-assumed-roles"]
    assert collect.main(arguments(tmp_path) + flags) == 0
    assert fetched == ["first", "second"]
    records = json.loads((tmp_path / "records.json").read_text())
    deliveries = json.loads((tmp_path / "delivery.json").read_text())["records"]
    expected = [r["eventID"] for r in payloads["second"]] + (["child"] if follow else [])
    assert [r["eventID"] for r in records] == sorted(expected)
    assert [r["eventID"] for r in deliveries] == sorted(expected)
