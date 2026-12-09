"""Public summaries must never include attribute values or other plan sections."""

import io
import json

import pytest

from tools.plan_summary import main, summarize


def change(address, actions):
    return {
        "address": address,
        "change": {
            "actions": actions,
            "before": {"password": "PRIVATE_BEFORE"},
            "after": {"password": "PRIVATE_AFTER"},
            "after_sensitive": {"password": True},
        },
    }


def test_counts_addresses_and_nothing_else():
    plan = {
        "resource_changes": [
            change("aws_test.new", ["create"]),
            change("aws_test.edit", ["update"]),
            change("aws_test.old", ["delete"]),
            change("aws_test.replace", ["delete", "create"]),
            change("aws_test.replace_first", ["create", "delete"]),
            change("aws_test.unchanged", ["no-op"]),
            change("data.aws_test.lookup", ["read"]),
        ],
        "output_changes": {"password": {"after": "PRIVATE_OUTPUT"}},
        "resource_drift": [change("PRIVATE_DRIFT", ["delete"])],
        "planned_values": {"PRIVATE_VALUES": "hidden"},
        "configuration": {"PRIVATE_CONFIG": "hidden"},
    }
    assert summarize(plan) == (
        "create: 1, update: 1, replace: 2, delete: 1, forget: 0\n"
        "- aws_test.new: create\n"
        "- aws_test.edit: update\n"
        "- aws_test.old: delete\n"
        "- aws_test.replace: delete, create\n"
        "- aws_test.replace_first: create, delete"
    )


@pytest.mark.parametrize(
    "plan",
    [
        {},
        {"resource_changes": []},
        {"resource_changes": [change("hidden", ["no-op"]), change("hidden", ["read"])]},
    ],
)
def test_empty_summary(plan):
    assert summarize(plan) == "create: 0, update: 0, replace: 0, delete: 0, forget: 0"


def test_stdin_entrypoint(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(json.dumps({"resource_changes": [change('aws_test.item["key"]', ["create"])]})),
    )
    assert main() == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == (
        "create: 1, update: 0, replace: 0, delete: 0, forget: 0\n"
        '- aws_test.item["<redacted>"]: create\n'
    )


@pytest.mark.parametrize(
    ("actions", "counts"),
    [
        (["forget"], "create: 0, update: 0, replace: 0, delete: 0, forget: 1"),
        (["create", "forget"], "create: 0, update: 0, replace: 1, delete: 0, forget: 0"),
    ],
)
def test_forget_actions_succeed_without_exposing_values(monkeypatch, capsys, actions, counts):
    plan = {"resource_changes": [change("aws_test.removed", actions)]}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(plan)))
    assert main() == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == f"{counts}\n- aws_test.removed: {', '.join(actions)}\n"


def test_string_keys_redacted_without_merging_resources():
    addresses = [
        'module.sec_lake.aws_sns_topic_subscription.ops_email["person@example.com"]',
        'module.sec_lake.aws_sns_topic_subscription.ops_email["other@example.com"]',
        'module.group["private"].aws_test.item[3]',
        r'aws_test.item["escaped\"quote\\and[email@example.com]"]',
    ]
    summary = summarize({"resource_changes": [change(a, ["create"]) for a in addresses]})
    assert summary == (
        "create: 4, update: 0, replace: 0, delete: 0, forget: 0\n"
        '- module.sec_lake.aws_sns_topic_subscription.ops_email["<redacted>"]: create\n'
        '- module.sec_lake.aws_sns_topic_subscription.ops_email["<redacted>"]: create\n'
        '- module.group["<redacted>"].aws_test.item[3]: create\n'
        '- aws_test.item["<redacted>"]: create'
    )
    assert "@" not in summary


def test_address_control_characters_cannot_inject_log_commands():
    summary = summarize({"resource_changes": [change("aws_test.a\n::warning::oops", ["create"])]})
    assert len(summary.splitlines()) == 2
    assert "\\n::warning::oops" in summary


@pytest.mark.parametrize(
    "payload",
    [
        "PRIVATE_INVALID_JSON",
        json.dumps({"resource_changes": [change("PRIVATE_ADDRESS", ["PRIVATE_UNKNOWN_ACTION"])]}),
    ],
)
def test_errors_do_not_echo_plan(monkeypatch, capsys, payload):
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    assert main() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "Cannot summarize Terraform plan: invalid JSON or unsupported resource actions.\n"
    )
