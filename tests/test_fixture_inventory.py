"""Offline inventory proofs using generated synthetic records only."""

import hashlib
import json
import random
import re
import sys
from datetime import UTC, datetime, timedelta

import pytest

from tools.capture.sanitize import check_privacy
from tools.fixtures import inventory

START = datetime(2026, 1, 1, tzinfo=UTC)
COMMIT = "a" * 40


def event(seconds=0, operation="ConsoleLogin", outcome="Failure", user="alice", **fields):
    result = {
        "eventTime": inventory.utc(START + timedelta(seconds=seconds)),
        "eventName": operation,
        "eventSource": "signin.amazonaws.com",
        "sourceIPAddress": "192.0.2.1",
        "userIdentity": {
            "type": "IAMUser",
            "userName": user,
            "accountId": "111111111111",
            "arn": "arn:aws:iam::" + "1" * 12 + f":user/{user}",
        },
        "responseElements": {"ConsoleLogin": outcome},
    }
    result.update(fields)
    return result


def analyse(tmp_path, records):
    path = tmp_path / "events.json"
    path.write_text(json.dumps(records))
    return inventory.analyse(path)


def rule(tmp_path, records, name):
    return analyse(tmp_path, records)["rules"][name]


@pytest.mark.parametrize("last,expected", [(300, 10), (300.000001, 9)])
def test_five_minute_inclusive_boundary(tmp_path, last, expected):
    records = [event(0)] + [event(1) for _ in range(8)] + [event(last)]
    facts = rule(tmp_path, records[::-1], "brute_force_burst")
    for group in ("by_ip", "by_user"):
        result = facts[group][0]
        assert result["max_count"] == expected
        assert result["meets_threshold"] == (expected == 10)
        assert result["inclusive_boundary_times"] == (
            [inventory.utc(START + timedelta(seconds=300))] if expected == 10 else []
        )


def test_brute_crossings_and_later_success(tmp_path):
    records = [event(i) for i in range(11)]
    records += [event(1809, outcome="Success")]
    records += [event(3600 + i) for i in range(10)]
    records += [event(5410, outcome="Success")]
    facts = rule(tmp_path, records, "brute_force_burst")
    for group in ("by_ip", "by_user"):
        result = facts[group][0]
        assert result["max_count"] == 11
        assert result["crossings"] == [
            {
                "time": "2026-01-01T00:00:09Z",
                "count": 10,
                "success_within_30_minutes": True,
                "success_time": "2026-01-01T00:30:09Z",
                "success_same_timestamp_count": 0,
            },
            {
                "time": "2026-01-01T01:00:09Z",
                "count": 10,
                "success_within_30_minutes": False,
                "success_time": None,
                "success_same_timestamp_count": 0,
            },
        ]
        assert not result["success_same_timestamp"]
        assert result["success_same_timestamp_count"] == 0
        assert [entry["window_count"] for entry in result["threshold_counts"].values()] == [2, 2, 1]


def test_success_matching_is_independent_by_ip_and_account_user(tmp_path):
    records = [event(i) for i in range(10)]
    records += [event(10, outcome="Success", user="bob")]
    records += [event(11, outcome="Success", sourceIPAddress="192.0.2.2")]
    facts = rule(tmp_path, records, "brute_force_burst")
    assert facts["by_ip"][0]["crossings"][0]["success_time"] == "2026-01-01T00:00:10Z"
    assert facts["by_user"][0]["crossings"][0]["success_time"] == "2026-01-01T00:00:11Z"
    records[-1]["userIdentity"]["accountId"] = "222222222222"
    facts = rule(tmp_path, records, "brute_force_burst")
    assert not facts["by_user"][0]["crossings"][0]["success_within_30_minutes"]


def test_hidden_users_and_additional_event_data(tmp_path):
    records = [event(i, user=inventory.HIDDEN) for i in range(10)]
    records += [event(11, user="", additionalEventData={"UserName": "bob"})]
    facts = rule(tmp_path, records, "brute_force_burst")
    assert facts["hidden_user_login_count"] == facts["hidden_user_failure_count"] == 10
    assert facts["by_ip"][0]["max_count"] == 11
    assert len(facts["by_user"]) == 1
    assert facts["by_user"][0]["max_count"] == 1
    assert not facts["by_user"][0]["meets_threshold"]


def test_range_peers_do_not_manufacture_intermediate_counts(tmp_path):
    records = [event(0) for _ in range(11)] + [event(0, outcome="Success")]
    result = rule(tmp_path, records, "brute_force_burst")["by_ip"][0]
    assert len(result["crossings"]) == 1
    assert result["crossings"][0]["count"] == 11
    assert not result["crossings"][0]["success_within_30_minutes"]
    assert result["success_same_timestamp"]
    assert result["success_same_timestamp_count"] == 1
    assert result["crossings"][0]["success_same_timestamp_count"] == 1
    assert result["threshold_counts"]["threshold_exact"]["window_count"] == 0
    assert result["threshold_counts"]["threshold_plus_1"]["window_count"] == 1


def test_brute_same_timestamp_successes_are_separate_from_later_success(tmp_path):
    records = [event(i) for i in range(10)]
    records += [event(9, outcome="Success") for _ in range(2)]
    records += [event(9, outcome="Success", user="bob", sourceIPAddress="192.0.2.2")]
    records += [event(10, outcome="Success")]
    facts = rule(tmp_path, records, "brute_force_burst")
    for group in ("by_ip", "by_user"):
        result = facts[group][0]
        crossing = result["crossings"][0]
        assert result["success_same_timestamp"]
        assert result["success_same_timestamp_count"] == 2
        assert crossing["success_same_timestamp_count"] == 2
        assert crossing["success_within_30_minutes"]
        assert crossing["success_time"] == "2026-01-01T00:00:10Z"
        assert not facts[group][1]["success_same_timestamp"]


@pytest.mark.parametrize("with_issuer", [False, True])
def test_role_sessions_share_one_principal_across_rules(tmp_path, with_issuer):
    records = []
    for session in range(2):
        identity = {
            "type": "AssumedRole",
            "arn": "arn:aws:sts::" + "1" * 12 + f":assumed-role/example/session{session}",
            "principalId": f"role:session{session}",
        }
        if with_issuer:
            identity["sessionContext"] = {
                "sessionIssuer": {"arn": "arn:aws:iam::" + "1" * 12 + ":role/example"}
            }
        records += [
            event(session * 15 + i, f"ListThing{session * 15 + i}", userIdentity=identity)
            for i in range(15)
        ]
        records.append(event(30 + session, outcome="Success", userIdentity=identity))
    facts = analyse(tmp_path, records)["rules"]
    discovery = facts["discovery_burst"]
    assert len(discovery["principals"]) == 1
    assert discovery["principals"][0]["label"] == "AssumedRole:1"
    assert discovery["principals"][0]["distinct_operations"]["max_count"] == 30
    assert discovery["principals"][0]["distinct_operations"]["meets_threshold"]
    assert discovery["meets_threshold"]
    unusual = facts["unusual_api_call"]["principals"]
    assert len(unusual) == 1
    assert unusual[0]["label"] == "AssumedRole:1"
    assert unusual[0]["distinct_operation_count"] == 31
    travel = facts["impossible_travel"]["principals"]
    assert len(travel) == 1
    assert travel[0]["label"] == "AssumedRole:1"
    assert travel[0]["successful_logins"] == 2


def test_principal_key_precedence_and_missing_identity():
    assert (
        inventory.principal_key(
            {
                "type": "AssumedRole",
                "arn": "fallback/session",
                "sessionContext": {"sessionIssuer": {"arn": "issuer"}},
            },
            "account",
        )
        == "issuer"
    )
    assert inventory.principal_key({"type": "AssumedRole", "arn": "role/session"}, "") == "role"
    for kind in ("IAMUser", "FederatedUser", "AWSService"):
        assert (
            inventory.principal_key(
                {"type": kind, "arn": "identity", "principalId": "other"}, "account"
            )
            == "identity"
        )
    assert inventory.principal_key({"type": "AWSService", "principalId": "service"}, "") == (
        "service"
    )
    for kind in ("IAMUser", "AssumedRole", "Unknown"):
        assert (
            inventory.principal_key(
                {"type": kind, "userName": "user", "accessKeyId": "key"}, "account"
            )
            is None
        )
    assert inventory.principal_key({"type": "Root", "arn": "ignored"}, "account") == (
        "root",
        "account",
    )
    assert inventory.principal_key({"type": "Root", "arn": "ignored"}, "") is None


def test_root_principals_use_account_instead_of_arn(tmp_path):
    records = [
        event(
            i,
            "GetItem",
            userIdentity={"type": "Root", "accountId": account, "arn": arn},
        )
        for i, (account, arn) in enumerate(
            [("1" * 12, "first"), ("1" * 12, "second"), ("2" * 12, "first")]
        )
    ]
    facts = analyse(tmp_path, records)["rules"]
    assert [p["label"] for p in facts["discovery_burst"]["principals"]] == ["Root:1", "Root:2"]
    assert facts["root_account_use"] == {"count": 3, "by_event_name": {"GetItem": 3}}


def test_tied_logins_are_ordered_by_event_id_before_labelling(tmp_path):
    records = [
        event(0, outcome="Success", eventID="private-event-a"),
        event(0, outcome="Success", eventID="private-event-b", sourceIPAddress="192.0.2.2"),
        event(0, outcome="Success", eventID="private-event-c"),
        event(0, outcome="Success", eventID="private-event-d", user="bob"),
        event(1, outcome="Success", eventID="private-event-e"),
    ]
    expected = analyse(tmp_path, records)
    assert analyse(tmp_path, [records[i] for i in (3, 1, 4, 2, 0)]) == expected
    pairs = expected["rules"]["impossible_travel"]["principals"][0]["pairs"]
    assert [(p["first_ip"], p["last_ip"]) for p in pairs] == [
        ("ip:1", "ip:2"),
        ("ip:2", "ip:1"),
        ("ip:1", "ip:1"),
    ]
    assert "private-event" not in json.dumps(expected)


@pytest.mark.parametrize("last,expected", [(600, 30), (600.000001, 29)])
def test_discovery_distinct_operations_inclusive_boundary(tmp_path, last, expected):
    records = [event(0, "ListFirst")]
    records += [event(1, f"DescribeThing{i}") for i in range(28)]
    records += [event(last, "GetLast"), event(last, "GetLast"), event(last, "PutIgnored")]
    facts = rule(tmp_path, records, "discovery_burst")["principals"][0]["distinct_operations"]
    assert facts["max_count"] == expected
    assert facts["meets_threshold"] == (expected == 30)
    assert len(facts["crossings"]) == (expected == 30)


def test_discovery_service_is_part_of_operation_and_principals_are_separate(tmp_path):
    records = [event(i, "GetItem", eventSource=f"service{i}.amazonaws.com") for i in range(31)]
    records += [event(31, "GetItem", user="bob")]
    facts = rule(tmp_path, records, "discovery_burst")["principals"]
    assert facts[0]["distinct_operations"]["max_count"] == 31
    assert facts[1]["distinct_operations"]["max_count"] == 1
    assert [
        e["window_count"] for e in facts[0]["distinct_operations"]["threshold_counts"].values()
    ] == [1, 1, 1]


@pytest.mark.parametrize("last,expected", [(600, 20), (600.000001, 19)])
def test_denied_error_variants_and_inclusive_boundary(tmp_path, last, expected):
    codes = sorted(inventory.DENIED)
    records = [event(0, "PutItem", errorCode=codes[0])]
    records += [event(1, "PutItem", errorCode=codes[i % 4]) for i in range(18)]
    records += [event(last, "PutItem", errorCode=codes[1])]
    records += [event(last, "PutItem", errorCode="OtherError")]
    facts = rule(tmp_path, records, "discovery_burst")["principals"][0]
    assert facts["access_denied"]["max_count"] == expected
    assert facts["access_denied"]["meets_threshold"] == (expected == 20)
    assert facts["distinct_operations"]["max_count"] == 0


@pytest.mark.parametrize("distinct", [False, True])
def test_window_sweep_matches_naive_reference(distinct):
    rng = random.Random(17)  # noqa: S311 -- repeatable synthetic window inputs
    events = [
        (START + timedelta(seconds=rng.randrange(1200)), rng.randrange(35)) for _ in range(500)
    ]
    expected = []
    for time in sorted({time for time, _ in events}):
        values = [value for t, value in events if time - timedelta(seconds=600) <= t <= time]
        expected.append((time, len(set(values)) if distinct else len(values)))
    result = inventory.window_facts(events, 600, 30, distinct=distinct)
    assert result["max_count"] == max(count for _, count in expected)
    previous = 0
    crossings = []
    for time, count in expected:
        if count >= 30 > previous:
            crossings.append({"time": inventory.utc(time), "count": count})
        previous = count
    assert result["crossings"] == crossings
    for evidence in result["threshold_counts"].values():
        assert evidence["times"] == [
            inventory.utc(t) for t, n in expected if n == evidence["count"]
        ]


def test_root_and_tampering_success_error_split(tmp_path):
    records = []
    for name in inventory.TAMPERING:
        records += [event(operation=name), event(operation=name, errorCode="AccessDenied")]
    records += [
        event(operation="GetItem", userIdentity={"type": "Root", "accountId": "111111111111"})
    ]
    records += [
        event(
            operation="StopLogging",
            errorCode="OtherError",
            userIdentity={"type": "Root", "accountId": "111111111111"},
        )
    ]
    rules = analyse(tmp_path, records)["rules"]
    assert rules["root_account_use"] == {
        "count": 2,
        "by_event_name": {"GetItem": 1, "StopLogging": 1},
    }
    for name, facts in rules["logging_tampering"]["operations"].items():
        assert facts["success"] == 1
        assert facts["errors"] == (
            {"AccessDenied": 1, "OtherError": 1} if name == "StopLogging" else {"AccessDenied": 1}
        )


def test_travel_consecutive_pairs_and_unknown_ips(tmp_path):
    records = [
        event(0, outcome="Success"),
        event(0, outcome="Success", sourceIPAddress="192.0.2.2"),
        event(86400, outcome="Success"),
        event(172801, outcome="Success"),
        event(172802, outcome="Success", sourceIPAddress="AWS Internal"),
        event(172803, outcome="Failure"),
    ]
    facts = rule(tmp_path, records, "impossible_travel")
    principal = facts["principals"][0]
    assert principal["successful_logins"] == 5
    assert principal["distinct_ips"] == 2
    assert facts["principals_with_multiple_logins_and_ips"] == 1
    assert [pair["gap_seconds"] for pair in principal["pairs"]] == [0, 86400, 1]
    assert [pair["different_ips"] for pair in principal["pairs"]] == [True, True, None]


def test_travel_excludes_untimed_successful_logins(tmp_path):
    records = [
        event(0, outcome="Success"),
        event(outcome="Success", eventTime="bad", sourceIPAddress="192.0.2.2"),
        event(outcome="Success", eventTime=None, user="bob"),
        event(outcome="Failure", eventTime=None),
    ]
    facts = rule(tmp_path, records, "impossible_travel")
    assert facts["untimed_successful_logins"] == 2
    assert facts["principals_with_multiple_logins_and_ips"] == 0
    assert facts["principals"] == [
        {"label": "IAMUser:1", "successful_logins": 1, "distinct_ips": 1, "pairs": []}
    ]


def test_unusual_api_skips_empty_names_and_deduplicates_redacted_pairs(tmp_path):
    records = [
        event(operation="", eventSource="", eventTime=None),
        event(operation=None, eventTime="bad"),
        event(operation="GetItem"),
        event(operation="private:first"),
        event(operation="private:second"),
        event(operation="private:first"),
        event(operation="GetItem", eventSource="private:first"),
        event(operation="GetItem", eventSource="private:second"),
    ]
    facts = rule(tmp_path, records, "unusual_api_call")["principals"][0]
    assert facts["operations"] == [
        {"service": "redacted", "operation": "GetItem"},
        {"service": "signin.amazonaws.com", "operation": "GetItem"},
        {"service": "signin.amazonaws.com", "operation": "redacted"},
    ]
    assert facts["distinct_operation_count"] == len(facts["operations"]) == 3
    assert facts["redacted_operation_count"] == 4
    assert "private:" not in json.dumps(facts)
    empty = rule(tmp_path, records[:2], "unusual_api_call")["principals"][0]
    assert empty["distinct_operation_count"] == empty["redacted_operation_count"] == 0
    assert empty["operations"] == []


def test_unusual_api_missing_service_is_not_redacted(tmp_path):
    facts = rule(tmp_path, [event(operation="GetItem", eventSource="")], "unusual_api_call")
    principal = facts["principals"][0]
    assert principal["operations"] == [{"service": "unknown", "operation": "GetItem"}]
    assert principal["distinct_operation_count"] == 1
    assert principal["redacted_operation_count"] == 0


@pytest.mark.parametrize("seconds,baseline", [(2591999, False), (2592000, True)])
def test_baseline_span_and_sensitive_operations(tmp_path, seconds, baseline):
    records = [event(0, "ListThings"), event(seconds, "CreateAccessKey")]
    records += [event(seconds, "CreateAccessKey")]
    facts = rule(tmp_path, records, "unusual_api_call")
    assert facts["has_30_day_baseline"] == baseline
    assert facts["has_sensitive_operation"]
    assert facts["sensitive_operations"] == {"CreateAccessKey": 2}
    assert facts["principals"][0]["distinct_operation_count"] == 2
    assert facts["time_span"]["days"] == round(seconds / 86400, 9)


def test_key_selection_and_guardduty_findings(tmp_path):
    temporary = "ASIA" + "B" * 16
    permanent = "AKIA" + "C" * 16
    records = [
        event(0, "GetSecretValue", userIdentity={"type": "IAMUser", "accessKeyId": temporary}),
        event(
            86400,
            "GetSecretValue",
            sourceIPAddress="192.0.2.2",
            userIdentity={"type": "IAMUser", "accessKeyId": temporary},
        ),
    ]
    facts = rule(tmp_path, records, "key_used_from_new_place")
    assert facts["selection"] == "temporary_fallback"
    assert facts["keys"][0]["distinct_ips"] == 2
    assert facts["keys"][0]["time_span"]["days"] == 1
    records += [
        event(1, "PutBucketPolicy", userIdentity={"type": "IAMUser", "accessKeyId": permanent})
    ]
    finding = {
        "schemaVersion": "2.0",
        "type": "UnauthorizedAccess:IAMUser/Example",
        "resource": {"resourceType": "AccessKey"},
        "service": {"serviceName": "guardduty"},
    }
    records += [{"Findings": [finding]}, {"source": "aws.guardduty", "detail": finding}]
    records += [
        event(2, "CreateAccessKey"),
        event(3, "GetFindings", eventSource="guardduty.amazonaws.com"),
    ]
    rules = analyse(tmp_path, records)["rules"]
    assert rules["key_used_from_new_place"]["selection"] == "non_temporary"
    assert rules["key_used_from_new_place"]["excluded_temporary_keys"] == 1
    assert rules["key_used_from_new_place"]["keys"][0]["label"] == "key:2"
    assert len(rules["key_used_from_new_place"]["keys"]) == 1
    assert rules["guardduty_correlation"] == {
        "has_findings": True,
        "finding_count": 2,
        "sensitive_calls_with_access_key": 3,
    }


@pytest.mark.parametrize("format_name", ["jsonl", "wrapper", "array"])
def test_input_formats(tmp_path, format_name):
    records = [event(i) for i in range(10)]
    path = tmp_path / "events.json"
    if format_name == "jsonl":
        content = "\n\n" + "\n\n".join(json.dumps(e) for e in records) + "\n"
    else:
        content = json.dumps(
            {"Records": records} if format_name == "wrapper" else records, indent=2
        )
    path.write_text(content)
    facts = inventory.analyse(path)
    assert facts["record_count"] == 10
    assert facts["unparseable_lines"] == 0
    assert facts["rules"]["brute_force_burst"]["meets_threshold"]


def test_malformed_lines_and_invalid_times_are_reported(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        "{bad\n\n"
        + json.dumps(event())
        + "\nnope\nnull\n"
        + json.dumps(event(eventTime="bad"))
        + "\n"
        + json.dumps(event(eventTime="2026-01-01T00:00:00"))
    )
    facts = inventory.analyse(path)
    assert facts["unparseable_lines"] == 2
    assert facts["invalid_records"] == 1
    assert facts["record_count"] == 3
    assert facts["invalid_event_times"] == 2
    assert facts["rules"]["brute_force_burst"]["by_ip"][0]["max_count"] == 1


@pytest.mark.parametrize("deep_line_first", [False, True])
def test_deeply_nested_line_is_counted_and_recovery_continues(tmp_path, deep_line_first):
    depth = 10000  # Exceed the JSON C decoder's limit, independent of Python's limit.
    deep_line = "[" * depth + "{}" + "]" * depth
    lines = [deep_line, json.dumps(event())]
    if not deep_line_first:
        lines.reverse()
    path = tmp_path / "events.jsonl"
    path.write_text("\n".join(lines))
    facts = inventory.analyse(path)
    assert facts["unparseable_lines"] == 1
    assert facts["invalid_records"] == 0
    assert facts["record_count"] == 1


def test_objects_iteratively_flattens_deep_wrappers_in_order():
    records = [event(0), event(1)]
    value = records[0]
    for _ in range(sys.getrecursionlimit() + 100):
        value = {"Records": [value]}
    stats = {"invalid_records": 0}
    assert list(inventory.objects([value, None, {"findings": [records[1]]}], stats)) == records
    assert stats["invalid_records"] == 1


@pytest.mark.parametrize("as_jsonl", [False, True])
def test_deep_guardduty_envelopes_count_as_one_finding(tmp_path, monkeypatch, as_jsonl):
    depth = sys.getrecursionlimit() + 100
    finding = {"type": "Example", "resource": {}, "schemaVersion": "2.0"}
    path = tmp_path / "events.jsonl"
    if as_jsonl:
        line = '{"source":"aws.guardduty","detail":' * depth + json.dumps(finding) + "}" * depth
        path.write_text(line + "\n")
    else:
        record = finding
        for _ in range(depth):
            record = {"source": "aws.guardduty", "detail": record}
        assert inventory.is_finding(record)
        monkeypatch.setattr(inventory, "read_records", lambda content, stats: iter([record]))
        path.write_bytes(b"")
    facts = inventory.analyse(path)
    assert facts["record_count"] == 1
    assert facts["unparseable_lines"] == 0
    assert facts["rules"]["guardduty_correlation"] == {
        "has_findings": True,
        "finding_count": 1,
        "sensitive_calls_with_access_key": 0,
    }


def make_manifest(tmp_path, records):
    data = tmp_path / "inputs"
    data.mkdir()
    path = data / "sample.json"
    path.write_text(json.dumps(records))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = tmp_path / "manifest.sha256"
    manifest.write_text(f"{digest}  sample.json\n")
    return data, manifest


def test_manifest_and_cli_include_synthetic_stratus_and_are_deterministic(tmp_path, monkeypatch):
    monkeypatch.setattr(inventory, "ROOT", tmp_path)
    fixture = tmp_path / "tests/fixtures/cloudtrail/stratus/synthetic/records.json"
    fixture.parent.mkdir(parents=True)
    fixture.write_text(json.dumps([event(operation="StopLogging")]))
    data, manifest = make_manifest(tmp_path, [event()])
    out = tmp_path / "report.json"
    argv = ["--data", str(data), "--manifest", str(manifest), "--commit", COMMIT, "--out", str(out)]
    assert inventory.main(argv) == 0
    before = out.read_bytes()
    assert inventory.main(argv) == 0
    assert out.read_bytes() == before
    report = json.loads(before)
    assert [s["source_type"] for s in report["sources"]] == [
        "splunk-attack-data",
        "stratus-capture",
    ]
    assert report["sources"][0]["path"] == "sample.json"
    assert report["sources"][0]["commit"] == COMMIT
    assert report["sources"][1]["commit"] == "repo"
    assert report["sources"][1]["sha256"] == inventory.digest(fixture)
    assert report["sources"][1]["record_count"] == 1


def test_manifest_mismatch_verifies_all_before_analysis_and_preserves_output(
    tmp_path, monkeypatch, capsys
):
    data, manifest = make_manifest(tmp_path, [event()])
    (data / "second.json").write_text("[]")
    manifest.write_text(manifest.read_text() + "0" * 64 + "  second.json\n")

    def forbidden_analysis(path):
        pytest.fail("Analysed before verifying every checksum")

    monkeypatch.setattr(inventory, "analyse", forbidden_analysis)
    with pytest.raises(inventory.InventoryError, match="SHA256 mismatch at manifest line 2"):
        inventory.build_report(data, manifest, COMMIT)
    out = tmp_path / "report.json"
    out.write_text("previous report")
    assert (
        inventory.main(
            [
                "--data",
                str(data),
                "--manifest",
                str(manifest),
                "--commit",
                COMMIT,
                "--out",
                str(out),
            ]
        )
        == 1
    )
    assert out.read_text() == "previous report"
    assert capsys.readouterr().err == "SHA256 mismatch at manifest line 2\n"


@pytest.mark.parametrize("error_type", [OSError, ValueError])
def test_cli_unexpected_error_keeps_private_values_out_of_message(
    tmp_path, monkeypatch, capsys, error_type
):
    def fail(*args):
        raise error_type("private-source-path")

    monkeypatch.setattr(inventory, "build_report", fail)
    assert (
        inventory.main(
            [
                "--data",
                str(tmp_path),
                "--manifest",
                str(tmp_path / "manifest.sha256"),
                "--commit",
                COMMIT,
                "--out",
                str(tmp_path / "report.json"),
            ]
        )
        == 1
    )
    assert capsys.readouterr().err == (
        "Inventory failed: check manifest paths, SHA256 hashes, commit and output access.\n"
    )


def test_cli_non_utf8_manifest_uses_generic_message(tmp_path, capsys):
    data, manifest = make_manifest(tmp_path, [event()])
    manifest.write_bytes(b"\xffprivate-manifest-content")
    out = tmp_path / "report.json"
    assert (
        inventory.main(
            [
                "--data",
                str(data),
                "--manifest",
                str(manifest),
                "--commit",
                COMMIT,
                "--out",
                str(out),
            ]
        )
        == 1
    )
    assert not out.exists()
    assert capsys.readouterr().err == (
        "Inventory failed: check manifest paths, SHA256 hashes, commit and output access.\n"
    )


@pytest.mark.parametrize("source_type", ["splunk-attack-data", "stratus-capture"])
def test_report_analyses_the_bytes_hashed_even_if_file_changes(tmp_path, monkeypatch, source_type):
    monkeypatch.setattr(inventory, "ROOT", tmp_path)
    data, manifest = make_manifest(tmp_path, [event()])
    path = data / "sample.json"
    if source_type == "stratus-capture":
        path = tmp_path / "tests/fixtures/cloudtrail/stratus/synthetic/records.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps([event()]))
    expected_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    read_bytes = type(path).read_bytes
    reads = 0

    def replace_after_read(source):
        nonlocal reads
        content = read_bytes(source)
        if source == path:
            reads += 1
            source.write_text("[]")
        return content

    monkeypatch.setattr(type(path), "read_bytes", replace_after_read)
    report = inventory.build_report(data, manifest, COMMIT)
    result = next(source for source in report["sources"] if source["source_type"] == source_type)
    assert reads == 1
    assert result["sha256"] == expected_sha
    assert result["record_count"] == 1
    assert path.read_text() == "[]"


@pytest.mark.parametrize("name", ["../outside.json", "/outside.json", "nested/../../outside.json"])
def test_manifest_cannot_escape_data(tmp_path, name):
    manifest = tmp_path / "manifest.sha256"
    manifest.write_text("a" * 64 + f"  {name}\n")
    with pytest.raises(inventory.InventoryError, match="escapes"):
        inventory.manifest_sources(tmp_path, manifest)


def test_labels_and_report_never_expose_raw_identifiers(tmp_path, monkeypatch):
    monkeypatch.setattr(inventory, "ROOT", tmp_path)
    account, key = "9" * 12, "AKIA" + "A" * 16
    address = ".".join(["10", "20", "30", "40"])
    arn = "arn:aws:iam::" + account + ":user/private-user"
    identity = {
        "type": "IAMUser",
        "arn": arn,
        "accountId": account,
        "userName": "private-user",
        "accessKeyId": key,
    }
    records = [event(i, userIdentity=identity, sourceIPAddress=address) for i in range(10)]
    records += [event(11, outcome="Success", userIdentity=identity, sourceIPAddress="2001:db8::1")]
    records += [event(12, "CreateAccessKey", userIdentity=identity, sourceIPAddress=address)]
    records += [event(13, arn, errorCode=account, eventSource=address, userIdentity={"type": arn})]
    data, manifest = make_manifest(tmp_path, records)
    report = inventory.build_report(data, manifest, COMMIT)
    text = json.dumps(report)
    assert all(
        value not in text for value in (account, key, address, arn, "private-user", "2001:db8::1")
    )
    assert not re.search(r"\d{12}|(?:\d{1,3}\.){3}\d{1,3}|AKIA|ASIA|arn:", text)
    check_privacy(report)
    assert "IAMUser:1" in text and "key:1" in text and "ip:1" in text and "user:1" in text


def test_empty_file_and_offset_times(tmp_path):
    facts = analyse(tmp_path, [])
    assert facts["time_span"] == {"first": None, "last": None, "days": 0}
    assert len(facts["rules"]) == 8
    facts = analyse(tmp_path, [event(eventTime="2025-12-31T19:00:00-05:00")])
    assert facts["time_span"]["first"] == "2026-01-01T00:00:00Z"
