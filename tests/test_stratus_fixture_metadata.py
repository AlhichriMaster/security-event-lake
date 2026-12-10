"""Keep the host capture's metadata consistent with its sanitised records."""

import json
from collections import Counter
from datetime import datetime
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures" / "cloudtrail" / "stratus"
EVENT_FIELDS = ("eventName", "errorCode", "eventTime")


@pytest.mark.parametrize(
    "case,count,session,key_event_count",
    [
        ("cloudtrail-stop", 66, "stratus-aws.defense-evasion.cloudtrail-stop", 7),
        ("org-trail-stop-denied", 3, "stratus-denied-org-trail", 1),
    ],
)
def test_metadata_matches_records(case, count, session, key_event_count):
    directory = FIXTURES / case
    metadata = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
    records = json.loads((directory / "records.json").read_text(encoding="utf-8"))

    assert metadata["recordCount"] == len(records) == count
    assert metadata["role"] == "sec-stratus-runner"
    assert metadata["session"] == session
    assert metadata["rules"] == [{"name": "Logging tampering", "planSection": "7.4"}]
    assert metadata["window"] == {
        "start": "2026-12-10T22:25:00Z",
        "end": "2026-12-10T22:26:00Z",
    }
    start, end = (datetime.fromisoformat(metadata["window"][edge]) for edge in ("start", "end"))
    for record in records:
        assert start <= datetime.fromisoformat(record["eventTime"]) <= end
        if record["eventName"] == "AssumeRole":
            assert record["eventSource"] == "sts.amazonaws.com"
            assert record["requestParameters"]["roleArn"] == (
                f"arn:aws:iam::333333333333:role/{metadata['role']}"
            )
            assert record["requestParameters"]["roleSessionName"] == session
        else:
            assert record["userIdentity"]["type"] == "AssumedRole"
            assert record["userIdentity"]["arn"] == (
                f"arn:aws:sts::333333333333:assumed-role/{metadata['role']}/{session}"
            )

    expected = metadata["expectedEvents"]
    assert len(expected) == key_event_count
    actual_counts = Counter(
        tuple(record.get(field) for field in EVENT_FIELDS) for record in records
    )
    expected_counts = Counter(tuple(event[field] for field in EVENT_FIELDS) for event in expected)
    assert not (expected_counts - actual_counts)
    # Require the full lifecycle, including both starts and the failed destroy retry.
    key_names = {"CreateTrail", "StartLogging", "StopLogging", "DeleteTrail", "DeleteBucket"}
    assert expected_counts == Counter(
        tuple(record.get(field) for field in EVENT_FIELDS)
        for record in records
        if record["eventName"] in key_names
    )

    if case == "cloudtrail-stop":
        assert metadata["technique"] == "aws.defense-evasion.cloudtrail-stop"
        assert metadata["version"] == "v2.38.2"
    else:
        assert metadata["technique"] == "manual denied attempt"
        assert metadata["version"] is None
        denied = next(record for record in records if record["eventName"] == "StopLogging")
        assert denied["errorCode"] == "AccessDenied"
        assert denied["requestParameters"] is None
        assert denied["errorMessage"] == (
            "Access Denied: You do not have permission to operate on this resource"
        )
