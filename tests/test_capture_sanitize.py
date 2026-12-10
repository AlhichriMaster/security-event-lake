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


def test_longest_replacement_wins_even_when_shorter_match_starts_earlier():
    private = {"salt": "test", "replace": {"ab": "short", "bcd": "long"}}
    assert sanitize.sanitise("abcd", private) == "along"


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
        ({"value": int("9" * 12)}, {"salt": "test", "replace": {"9" * 12: "333333333333"}}),
        ({"value": "o-" + "z" * 10}, mapping()),
        ({"value": ".".join(["10", "0", "0", "1"])}, mapping()),
    ],
)
def test_cli_refuses_surviving_private_values_and_guard_failures(tmp_path, capsys, record, private):
    code, output = run_sanitizer(tmp_path, record, private)
    assert code == 1
    assert not output.exists()
    assert "Sanitisation refused" in capsys.readouterr().err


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
