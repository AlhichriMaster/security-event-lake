"""tools/project.py: requeue occurrences and alerts for projection (no AWS calls)."""

import json
import subprocess

import pytest

from tools import project

OCC = {"PK": {"S": "OCC#r1"}, "SK": {"S": "2026-12-14T04:00:00.000000Z#" + "c" * 64}}
ANCHOR = {"PK": {"S": "OCC#r1#ID"}, "SK": {"S": "c" * 64}}
ALERT = {"PK": {"S": "ALERT#" + "a" * 64}, "SK": {"S": "ALERT"}}
MEMBER = {"PK": {"S": "ALERT#" + "a" * 64}, "SK": {"S": "MEMBER#OCC#r1#x"}}


class Runner:
    def __init__(self, items, update_code=0, update_stderr=""):
        self.items, self.calls = items, []
        self.update_code, self.update_stderr = update_code, update_stderr

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if args[0] == "terraform":
            return subprocess.CompletedProcess(args, 0, "sec-live-state\n", "")
        if args[2] == "scan":
            return subprocess.CompletedProcess(args, 0, json.dumps({"Items": self.items}), "")
        return subprocess.CompletedProcess(args, self.update_code, "{}", self.update_stderr)


def options(args):
    return {args[index]: args[index + 1] for index in range(3, len(args) - 1, 2)}


def updated(run):
    return [
        json.loads(options(args)["--key"]) for args, _ in run.calls if args[2:3] == ["update-item"]
    ]


@pytest.mark.parametrize(
    "kind,expected",
    [("", [ALERT, OCC]), ("alerts", [ALERT]), ("detections", [OCC])],
)
def test_requeues_only_occurrences_and_alerts(kind, expected, capsys):
    run = Runner([OCC, ANCHOR, ALERT, MEMBER])
    assert project.requeue("security-live", kind, run=run) == 0
    assert updated(run) == expected
    scan = options(run.calls[1][0])
    assert scan["--projection-expression"] == "PK, SK"  # keys only
    for args, kwargs in run.calls[2:]:
        sent = options(args)
        assert sent["--update-expression"] == "SET project_pending = :one"
        assert sent["--condition-expression"] == "attribute_exists(PK)"  # never creates
        assert "updated_at" not in sent["--update-expression"]
        assert kwargs["check"] is False and "shell" not in kwargs
    printed = json.loads(capsys.readouterr().out)
    assert printed["queued"] == len(expected) and printed["gone"] == 0


def test_an_item_deleted_meanwhile_is_counted_not_created(capsys):
    run = Runner([ALERT], update_code=254, update_stderr="ConditionalCheckFailedException")
    project.requeue("security-live", run=run)
    assert json.loads(capsys.readouterr().out)["gone"] == 1


def test_other_update_failures_stop_without_values():
    run = Runner([ALERT, OCC], update_code=255, update_stderr="AccessDenied for " + "a" * 64)
    with pytest.raises(ValueError, match="failed after 0 items") as raised:
        project.requeue("security-live", run=run)
    assert "a" * 64 not in str(raised.value)


@pytest.mark.parametrize(
    "env,kind,message",
    [
        ("sandbox", "", "ENV=security-live or ENV=security-replay"),
        ("security-live", "occurrences", "KIND must be"),
    ],
)
def test_bad_input_never_reaches_aws(env, kind, message):
    run = Runner([])
    with pytest.raises(ValueError, match=message):
        project.requeue(env, kind, run=run)
    assert run.calls == []


def test_accepts_security_replay(capsys):
    run = Runner([ALERT])
    assert project.requeue("security-replay", "alerts", run=run) == 0
    assert json.loads(capsys.readouterr().out) == {"gone": 0, "kinds": ["alerts"], "queued": 1}
    assert any("security-replay" in args[1] for args, _ in run.calls if args[0] == "terraform")


def test_main_reports_failures_without_a_traceback(monkeypatch, capsys):
    monkeypatch.setenv("ENV", "sandbox")
    assert project.main([]) == 1
    assert "project requeue failed" in capsys.readouterr().err
