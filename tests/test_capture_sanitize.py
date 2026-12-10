"""Sanitiser tests use invented inputs only; no host mapping or capture is read."""

import json

import pytest

from tools.capture import sanitize


def mapping():
    return {"salt": "synthetic-test-salt", "replace": {"synthetic-user": "example-user"}}


def test_exact_nested_replacements_and_event_semantics():
    private = mapping()
    private["replace"].update(
        {
            "synthetic-user-long": "example-long",
            "synthetic-account": "333333333333",
            "synthetic-org": "o-exampleorg1",
            "synthetic-address": "203.0.113.10",
            "synthetic-sso-suffix": "example-suffix",
        }
    )
    record = {
        "eventName": "StopLogging",
        "eventTime": "2026-01-01T00:00:00Z",
        "errorCode": "AccessDenied",
        "errorMessage": "User synthetic-user denied StopLogging",
        "synthetic-user-long": [{"synthetic-user": "synthetic-account/synthetic-org"}, None, 42],
        "sourceIPAddress": "synthetic-address",
        "role": "SSO_synthetic-sso-suffix",
    }
    result = sanitize.sanitise(record, private)
    assert result == {
        "eventName": "StopLogging",
        "eventTime": "2026-01-01T00:00:00Z",
        "errorCode": "AccessDenied",
        "errorMessage": "User example-user denied StopLogging",
        "example-long": [{"example-user": "333333333333/o-exampleorg1"}, None, 42],
        "sourceIPAddress": "203.0.113.10",
        "role": "SSO_example-suffix",
    }
    sanitize.check_privacy(result, private["replace"])


def test_single_pass_replacement_uses_leftmost_match():
    private = {"salt": "test", "replace": {"ab": "short", "bcd": "long"}}
    assert sanitize.sanitise("abcd", private) == "shortcd"


def test_exact_replacements_do_not_rewrite_inserted_fakes():
    private = {"salt": "test", "replace": {"synthetic-user": "fake-user", "user": "person"}}
    assert sanitize.sanitise({"synthetic-user": ["synthetic-user/user"]}, private) == {
        "fake-user": ["fake-user/person"]
    }


def test_exact_replacements_escape_regex_metacharacters():
    private = {"salt": "test", "replace": {"a.b": "example"}}
    assert sanitize.sanitise("a.b axb", private) == "example axb"


@pytest.mark.parametrize(
    "prefix,length",
    [
        ("AKIA", 16),
        ("ASIA", 16),
        ("AROA", 17),
        ("AIDA", 21),
        ("AGPA", 19),
        ("ANPA", 17),
    ],
)
def test_generic_ids_and_principal_id_are_stable(prefix, length):
    identifier = prefix + "X" * length
    record = {identifier: {"id": identifier, "principalId": identifier + ":synthetic-user"}}
    result = sanitize.sanitise(record, mapping())
    assert result == sanitize.sanitise(record, mapping())
    fake = next(iter(result))
    assert fake != identifier and fake.startswith(prefix) and len(fake) == len(identifier)
    assert result[fake] == {"id": fake, "principalId": fake + ":example-user"}
    assert identifier not in json.dumps(result)
    assert result != sanitize.sanitise(record, mapping() | {"salt": "another-salt"})


def test_session_tokens_replaced_consistently_everywhere():
    token = "synthetic/session+credential=" * 4
    record = {
        "responseElements": {"credentials": {"sessionToken": token}},
        "nested": [{"aws_session_token": token}, {"securityToken": token}],
        token: "Token echoed here: " + token,
    }
    result = sanitize.sanitise(record, mapping())
    fake = result["responseElements"]["credentials"]["sessionToken"]
    assert len(fake) == len(token)
    assert result["nested"] == [{"aws_session_token": fake}, {"securityToken": fake}]
    assert result[fake] == "Token echoed here: " + fake
    assert token not in json.dumps(result)
    assert result == sanitize.sanitise(record, mapping())


@pytest.mark.parametrize(
    "value",
    [True, False, None, 42, "short", "x" * 15, "not a token!" * 3, ["short"], {"short": True}],
)
def test_non_token_values_do_not_rewrite_other_strings(value):
    record = {
        "sessionToken": value,
        "securityToken": value,
        "echo": json.dumps(value),
        "True False None 42 short": "No substitutions: " + json.dumps(value),
    }
    assert sanitize.sanitise(record, mapping()) == record


def test_token_exact_replacement_with_short_fake_does_not_rewrite_other_strings():
    token = "syntheticTokenValue"  # noqa: S105 - invented regression-test input
    private = {"salt": "test", "replace": {token: "short"}}
    record = {"sessionToken": token, "short": "short text"}
    assert sanitize.sanitise(record, private) == {"sessionToken": "short", "short": "short text"}


def run_sanitizer(tmp_path, record, private):
    source, mapping_file, output = (
        tmp_path / name for name in ("input.json", "map.json", "out.json")
    )
    source.write_text(json.dumps(record))
    mapping_file.write_text(json.dumps(private))
    code = sanitize.main(
        [
            "--mapping",
            str(mapping_file),
            "--in",
            str(source),
            "--out",
            str(output),
        ]
    )
    return code, output


def test_cli_sorted_pretty_output(tmp_path):
    code, output = run_sanitizer(tmp_path, {"z": "synthetic-user", "a": [True, None]}, mapping())
    assert code == 0
    assert (
        output.read_text() == '{\n  "a": [\n    true,\n    null\n  ],\n  "z": "example-user"\n}\n'
    )
    first = output.read_bytes()
    assert run_sanitizer(tmp_path, {"z": "synthetic-user", "a": [True, None]}, mapping())[0] == 0
    assert output.read_bytes() == first


@pytest.mark.parametrize(
    "record,private",
    [
        (
            {"value": "synthetic-user"},
            {"salt": "test", "replace": {"synthetic-user": "synthetic-user"}},
        ),
        (
            {"value": "synthetic-user"},
            {"salt": "test", "replace": {"synthetic-user": "x-synthetic-user"}},
        ),
        ({"value": "SYNTHETIC-USER"}, mapping()),
        ({"SYNTHETIC-USER": "value"}, mapping()),
        (
            {"value": "synthetic-user"},
            {"salt": "test", "replace": {"synthetic-user": "SYNTHETIC-USER"}},
        ),
        ({"value": "STRASSE"}, {"salt": "test", "replace": {"straße": "example"}}),
        ({"value": int("9" * 12)}, {"salt": "test", "replace": {"9" * 12: "333333333333"}}),
        ({"value": "o-" + "z" * 10}, mapping()),
        ({"value": ".".join(["10", "0", "0", "1"])}, mapping()),
        ({"value": "from " + ".".join(["10", "0", "0", "1"]) + "."}, mapping()),
        ({".".join(["10", "0", "0", "1"]) + ".": None}, mapping()),
        ({"value": "2001:" + "db9::1"}, mapping()),
        ({"value": "source:2001:" + "db9::1"}, mapping()),
        ({"value": "IP:fe80" + "::1"}, mapping()),
        ({"value": "b" + "123456789012"}, mapping()),
        ({"value": "synthetic@" + "invalid.test"}, mapping()),
    ],
)
def test_cli_refuses_surviving_private_values_and_guard_failures(tmp_path, capsys, record, private):
    code, output = run_sanitizer(tmp_path, record, private)
    assert code == 1
    assert not output.exists()
    assert "Sanitisation refused" in capsys.readouterr().err


@pytest.mark.parametrize(
    "field",
    [
        "eventName",
        "eventSource",
        "eventType",
        "errorCode",
        "eventTime",
        "eventID",
        "sharedEventID",
        "requestID",
        "eventVersion",
    ],
)
def test_cli_refuses_protected_event_value_changes(tmp_path, capsys, field):
    record = [{"nested": {field: "StopLogging"}}]
    private = {"salt": "test", "replace": {"Logging": "Example"}}
    code, output = run_sanitizer(tmp_path, record, private)
    assert code == 1
    assert not output.exists()
    assert "protected event field" in capsys.readouterr().err


def test_cli_refuses_mapping_overlapping_event_time(tmp_path, capsys):
    record = [{"eventTime": "2026-01-01T00:00:00Z"}]
    private = {"salt": "test", "replace": {"2026": "2025"}}
    code, output = run_sanitizer(tmp_path, record, private)
    assert code == 1
    assert not output.exists()
    assert "protected event field" in capsys.readouterr().err


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00.123456+00:00",
        "2026-01-01T00:00:00-05:00",
        "2026-01-01 00:00:00",
        "20260101T000000Z",
        "2026-W01-1T00:00:00Z",
    ],
)
@pytest.mark.parametrize("location", ["root", "field", "list"])
def test_cli_refuses_changes_to_any_iso_timestamp(tmp_path, capsys, timestamp, location):
    record = {
        "root": timestamp,
        "field": {"nested": {"creationDate": timestamp}},
        "list": [{"nested": [None, timestamp]}],
    }[location]
    private = {"salt": "test", "replace": {"2026": "2025"}}
    code, output = run_sanitizer(tmp_path, record, private)
    assert code == 1
    assert not output.exists()
    assert "ISO timestamp" in capsys.readouterr().err


def test_cli_allows_put_bucket_policy_with_resource_arns(tmp_path):
    record = [
        {
            "eventVersion": "1.11",
            "eventTime": "2026-01-01T00:00:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutBucketPolicy",
            "eventType": "AwsApiCall",
            "eventID": "abcdefab-abcd-4abc-8abc-abcdefabcdef",
            "requestID": "EXAMPLE123",
            "userIdentity": {
                "type": "AssumedRole",
                "accountId": "333333333333",
                "arn": "arn:aws:sts::333333333333:assumed-role/example-role/example-session",
            },
            "sourceIPAddress": "203.0.113.10",
            "requestParameters": {
                "bucketName": "example-bucket",
                "bucketPolicy": json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::333333333333:root"},
                                "Action": ["s3:ListBucket", "s3:GetObject"],
                                "Resource": ["arn:aws:s3:::example-bucket", "arn:aws:s3:::abc/key"],
                            }
                        ],
                    }
                ),
            },
            "resources": [{"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::example-bucket"}],
            "responseElements": None,
        }
    ]
    code, output = run_sanitizer(tmp_path, record, mapping())
    assert code == 0
    assert json.loads(output.read_text()) == record


@pytest.mark.parametrize(
    "record,private",
    [
        ([{"nested": {"synthetic-user": "value"}}], mapping()),
        ({"AROA" + "X" * 17: "value"}, mapping()),
        (
            {"sessionToken": "syntheticTokenValue", "syntheticTokenValue": "value"},
            mapping(),
        ),
        (
            {"first": {"leaf": 1}, "second": {}},
            {"salt": "test", "replace": {"first": "second", "second": "first"}},
        ),
    ],
)
def test_cli_refuses_changed_key_paths(tmp_path, capsys, record, private):
    code, output = run_sanitizer(tmp_path, record, private)
    assert code == 1
    assert not output.exists()
    assert "changes key paths" in capsys.readouterr().err


def test_cli_preserves_event_fields_with_sensitive_value_replacements(tmp_path):
    record = [
        {
            "eventName": "StopLogging",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventType": "AwsApiCall",
            "errorCode": "AccessDenied",
            "errorMessage": "User synthetic-user denied StopLogging",
            "eventTime": "2026-01-01T00:00:00Z",
            "nested": [{"user": "synthetic-user"}],
        }
    ]
    code, output = run_sanitizer(tmp_path, record, mapping())
    assert code == 0
    expected = record[0] | {
        "errorMessage": "User example-user denied StopLogging",
        "nested": [{"user": "example-user"}],
    }
    assert json.loads(output.read_text()) == [expected]


@pytest.mark.parametrize("existing", [False, True])
def test_refusal_does_not_touch_output_filesystem(tmp_path, monkeypatch, existing):
    output = tmp_path / "out.json"
    if existing:
        output.write_text('{"preserved": true}\n')

    def unexpected_write(*args, **kwargs):
        pytest.fail("Refused output must be checked before creating directories or files")

    monkeypatch.setattr(sanitize.Path, "mkdir", unexpected_write)
    monkeypatch.setattr(sanitize.tempfile, "NamedTemporaryFile", unexpected_write)
    code, _ = run_sanitizer(tmp_path, {"value": "9" * 12}, mapping())
    assert code == 1
    if existing:
        assert output.read_text() == '{"preserved": true}\n'
    else:
        assert not output.exists()


def test_checks_result_and_reparsed_json_before_creating_temp_file(tmp_path, monkeypatch):
    checked = []
    original_check = sanitize.check_privacy
    original_temporary_file = sanitize.tempfile.NamedTemporaryFile

    def check(value, real_values):
        original_check(value, real_values)
        checked.append(value)

    def temporary_file(*args, **kwargs):
        assert len(checked) == 2
        assert checked[0] == checked[1] == {"user": "example-user"}
        assert checked[0] is not checked[1]
        assert kwargs["dir"] == tmp_path
        return original_temporary_file(*args, **kwargs)

    monkeypatch.setattr(sanitize, "check_privacy", check)
    monkeypatch.setattr(sanitize.tempfile, "NamedTemporaryFile", temporary_file)
    assert run_sanitizer(tmp_path, {"user": "synthetic-user"}, mapping())[0] == 0
    assert not list(tmp_path.glob(".sanitize-*"))


def test_replace_failure_preserves_existing_fixture_and_cleans_temp(tmp_path, monkeypatch):
    output = tmp_path / "out.json"
    output.write_text('{"preserved": true}\n')

    def refuse_replace(source, destination):
        assert source.parent == destination.parent == tmp_path
        assert json.loads(source.read_text()) == {"user": "example-user"}
        raise OSError("Synthetic replacement failure")

    monkeypatch.setattr(sanitize.os, "replace", refuse_replace)
    assert run_sanitizer(tmp_path, {"user": "synthetic-user"}, mapping())[0] == 1
    assert output.read_text() == '{"preserved": true}\n'
    assert not list(tmp_path.glob(".sanitize-*"))


def test_key_collision_refused():
    with pytest.raises(ValueError, match="collide"):
        sanitize.sanitise({"synthetic-user": 1, "example-user": 2}, mapping())


@pytest.mark.parametrize(
    "private", [{}, {"salt": "", "replace": {}}, {"salt": "x", "replace": {"": "x"}}]
)
def test_invalid_mapping_refused(private):
    with pytest.raises(ValueError, match="Mapping"):
        sanitize.sanitise({}, private)


def test_output_cannot_overwrite_input_or_mapping(tmp_path):
    source = tmp_path / "input.json"
    source.write_text("[]")
    assert (
        sanitize.main(
            [
                "--mapping",
                str(tmp_path / "map.json"),
                "--in",
                str(source),
                "--out",
                str(source),
            ]
        )
        == 1
    )
    assert source.read_text() == "[]"
