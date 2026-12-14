"""tools/alerts.py: conditional close/ack through the AWS CLI (no AWS calls)."""

import json
import subprocess

import pytest

from tools import alerts

ALERT = "a" * 64
NOW = "2026-12-14T05:00:00.000000Z"


class Runner:
    def __init__(self, stdout=None, returncode=0, stderr="", table="sec-live-state"):
        self.calls = []
        self.result = subprocess.CompletedProcess([], returncode, stdout or "", stderr)
        self.table = table

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if args[0] == "terraform":
            return subprocess.CompletedProcess(args, 0, self.table + "\n", "")
        return self.result


def updated(status):
    return json.dumps({"Attributes": {"status": {"S": status}}})


def options(args):
    return {args[index]: args[index + 1] for index in range(3, len(args) - 1, 2)}


@pytest.mark.parametrize("reason,status", [("fp", "false_positive"), ("resolved", "closed")])
def test_close_is_one_conditional_update(reason, status, capsys):
    run = Runner(updated(status))
    assert alerts.update("security-live", "close", ALERT, reason, run=run, now=NOW) == 0
    (terraform, _), (aws, kwargs) = run.calls
    assert terraform[-3:] == ["output", "-raw", "state_table_name"]
    assert aws[:3] == ["aws", "dynamodb", "update-item"]
    assert kwargs["check"] is False and "shell" not in kwargs
    sent = options(aws)
    assert sent["--table-name"] == "sec-live-state"
    assert json.loads(sent["--key"]) == {"PK": {"S": f"ALERT#{ALERT}"}, "SK": {"S": "ALERT"}}
    assert sent["--condition-expression"] == "#status IN (:open, :acknowledged)"
    assert "REMOVE open_dedup_key, notify_pending, notify_since" in sent["--update-expression"]
    values = json.loads(sent["--expression-attribute-values"])
    assert values[":new"] == {"S": status} and values[":now"] == {"S": NOW}
    assert json.loads(sent["--expression-attribute-names"]) == {"#status": "status"}
    assert json.loads(capsys.readouterr().out) == {"alert_id": ALERT, "status": status}


def test_ack_only_moves_an_open_alert():
    run = Runner(updated("acknowledged"))
    alerts.update("security-live", "ack", ALERT, run=run, now=NOW)
    sent = options(run.calls[1][0])
    assert sent["--condition-expression"] == "#status = :open"
    assert sent["--update-expression"] == "SET #status = :new, updated_at = :now"


def test_a_status_changed_meanwhile_is_refused():
    run = Runner(returncode=254, stderr="An error occurred (ConditionalCheckFailedException)")
    with pytest.raises(ValueError, match="not open or acknowledged; nothing changed"):
        alerts.update("security-live", "close", ALERT, "fp", run=run, now=NOW)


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
    run = Runner(updated("closed"))
    with pytest.raises(ValueError, match=message):
        alerts.update(env, action, alert_id, reason, run=run, now=NOW)
    assert all(args[0] != "aws" for args, _ in run.calls)


def test_main_reports_failures_without_a_traceback(monkeypatch, capsys):
    monkeypatch.setenv("ENV", "security-live")
    monkeypatch.setenv("ID", "nope")
    assert alerts.main(["close"]) == 1
    assert "alert update failed" in capsys.readouterr().err
