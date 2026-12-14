"""tools/alerts.py: conditional close/ack through the AWS CLI (no AWS calls)."""

import json
import subprocess

import pytest

from tools import alerts

ALERT = "a" * 64
NOW = "2026-12-14T05:00:00.000000Z"


class Runner:
    def __init__(self, returncode=0, stderr="", item=None, table="sec-live-state"):
        self.calls = []
        self.returncode, self.stderr = returncode, stderr
        self.item = (
            {"dedup_key": {"S": "d" * 64}, "status": {"S": "open"}} if item is None else item
        )
        self.table = table

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if args[0] == "terraform":
            return subprocess.CompletedProcess(args, 0, self.table + "\n", "")
        if args[2] == "get-item":
            body = json.dumps({"Item": self.item} if self.item else {})
            return subprocess.CompletedProcess(args, 0, body, "")
        return subprocess.CompletedProcess(args, self.returncode, "{}", self.stderr)


def options(args):
    return {args[index]: args[index + 1] for index in range(3, len(args) - 1, 2)}


@pytest.mark.parametrize("reason,status", [("fp", "false_positive"), ("resolved", "closed")])
def test_close_changes_status_and_registry_in_one_transaction(reason, status, capsys):
    run = Runner()
    assert alerts.update("security-live", "close", ALERT, reason, run=run, now=NOW) == 0
    (terraform, _), (get, _), (write, kwargs) = run.calls
    assert terraform[-3:] == ["output", "-raw", "state_table_name"]
    assert get[:3] == ["aws", "dynamodb", "get-item"] and "--consistent-read" in get
    assert write[:3] == ["aws", "dynamodb", "transact-write-items"]
    assert kwargs["check"] is False and "shell" not in kwargs
    update, delete = json.loads(options(write)["--transact-items"])
    body = update["Update"]
    assert body["TableName"] == "sec-live-state"
    assert body["Key"] == {"PK": {"S": f"ALERT#{ALERT}"}, "SK": {"S": "ALERT"}}
    assert body["ConditionExpression"] == "#status IN (:open, :acknowledged) AND dedup_key = :dedup"
    assert body["ExpressionAttributeValues"][":new"] == {"S": status}
    assert body["ExpressionAttributeValues"][":dedup"] == {"S": "d" * 64}
    assert "REMOVE notify_pending, notify_since" in body["UpdateExpression"]
    assert delete == {
        "Delete": {
            "TableName": "sec-live-state",
            "Key": {"PK": {"S": "DEDUP#" + "d" * 64}, "SK": {"S": f"OPEN#{ALERT}"}},
        }
    }
    assert json.loads(capsys.readouterr().out) == {"alert_id": ALERT, "status": status}


def test_ack_only_moves_an_open_alert_and_keeps_the_registry():
    run = Runner()
    alerts.update("security-live", "ack", ALERT, run=run, now=NOW)
    (_, _), (write, _) = run.calls
    assert write[2] == "update-item"
    sent = options(write)
    assert sent["--condition-expression"] == "#status = :open"
    assert sent["--update-expression"] == "SET #status = :new, updated_at = :now"


def test_a_status_changed_meanwhile_is_refused():
    run = Runner(
        returncode=254, stderr="TransactionCanceledException ... [ConditionalCheckFailed, None]"
    )
    with pytest.raises(ValueError, match="not open or acknowledged; nothing changed"):
        alerts.update("security-live", "close", ALERT, "fp", run=run, now=NOW)


def test_a_missing_alert_is_refused_before_writing():
    run = Runner(item={})
    with pytest.raises(ValueError, match="missing"):
        alerts.update("security-live", "close", ALERT, "fp", run=run, now=NOW)
    assert all(args[:3] != ["aws", "dynamodb", "transact-write-items"] for args, _ in run.calls)


@pytest.mark.parametrize(
    "env,action,alert_id,reason,message",
    [
        ("security-replay", "close", ALERT, "fp", "ENV=security-live"),
        ("security-live", "close", "short", "fp", "64-character"),
        ("security-live", "close", ALERT, "", "REASON is required"),
        ("security-live", "close", ALERT, "Not Valid", "REASON is required"),
        ("security-live", "delete", ALERT, "fp", "close or ack"),
    ],
)
def test_bad_input_never_reaches_aws(env, action, alert_id, reason, message):
    run = Runner()
    with pytest.raises(ValueError, match=message):
        alerts.update(env, action, alert_id, reason, run=run, now=NOW)
    assert all(args[0] != "aws" for args, _ in run.calls)


def test_main_reports_failures_without_a_traceback(monkeypatch, capsys):
    monkeypatch.setenv("ENV", "security-live")
    monkeypatch.setenv("ID", "nope")
    assert alerts.main(["close"]) == 1
    assert "alert update failed" in capsys.readouterr().err
