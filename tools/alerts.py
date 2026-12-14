"""Host-only alert status CLI (docs/plan.md 7.3). Offline tests substitute the runner.

`close` moves an open or acknowledged alert to `closed` (or `false_positive`
when REASON=fp); `ack` moves an open alert to `acknowledged`. Both read the
alert first and write conditionally on the `updated_at` they read, so a change
made meanwhile is refused, never overwritten, and the new `updated_at` is always
later than the old one whatever this host's clock says (#20). A cycle that read
the alert before the change fails its conditional write and repeats on the next
cycle.
"""

import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from pipeline.detect import later

ROOT = Path(__file__).resolve().parents[1]
ALERT_ID = re.compile(r"[0-9a-f]{64}")
REASON = re.compile(r"[a-z][a-z0-9_-]{0,31}")


def string(value):
    return {"S": value}


def key(alert_id):
    return {"PK": string(f"ALERT#{alert_id}"), "SK": string("ALERT")}


def check(action, alert_id, reason):
    if action not in {"close", "ack"}:
        raise ValueError("action must be close or ack")
    if not ALERT_ID.fullmatch(alert_id):
        raise ValueError("ID must be a 64-character alert id")
    if action == "close" and not REASON.fullmatch(reason):
        raise ValueError("REASON is required: fp, or a short lower-case word")


def close_items(table, alert_id, dedup_key, read_at, reason, now):
    """Status change and open-alert registry removal in one transaction, so the
    registry lists exactly the open and acknowledged alerts (docs: alerts)."""
    status = "false_positive" if reason == "fp" else "closed"
    return [
        {
            "Update": {
                "TableName": table,
                "Key": key(alert_id),
                "UpdateExpression": (
                    "SET #status = :new, close_reason = :reason, updated_at = :now, "
                    "project_pending = :one "
                    "REMOVE notify_pending, notify_since"
                ),
                "ConditionExpression": (
                    "#status IN (:open, :acknowledged) AND dedup_key = :dedup "
                    "AND updated_at = :read"
                ),
                "ExpressionAttributeNames": {"#status": "status"},
                "ExpressionAttributeValues": {
                    ":new": string(status),
                    ":reason": string(reason),
                    ":now": string(later(read_at, now)),
                    ":read": string(read_at),
                    ":open": string("open"),
                    ":acknowledged": string("acknowledged"),
                    ":dedup": string(dedup_key),
                    ":one": string("1"),
                },
            }
        },
        {
            "Delete": {
                "TableName": table,
                "Key": {"PK": string(f"DEDUP#{dedup_key}"), "SK": string(f"OPEN#{alert_id}")},
            }
        },
    ], status


def ack_arguments(table, alert_id, read_at, now):
    return [
        "update-item",
        "--table-name",
        table,
        "--key",
        json.dumps(key(alert_id)),
        "--update-expression",
        "SET #status = :new, updated_at = :now, project_pending = :one",
        "--condition-expression",
        "#status = :open AND updated_at = :read",
        "--expression-attribute-names",
        json.dumps({"#status": "status"}),
        "--expression-attribute-values",
        json.dumps(
            {
                ":new": string("acknowledged"),
                ":now": string(later(read_at, now)),
                ":read": string(read_at),
                ":open": string("open"),
                ":one": string("1"),
            }
        ),
    ]


def aws(run, arguments):
    return run(  # noqa: S603 -- fixed executable and structured arguments
        ["aws", "dynamodb", *arguments, "--output", "json"],
        check=False,
        capture_output=True,
        text=True,
    )


VALID_ENVS = frozenset({"security-live", "security-replay"})


def update(env, action, alert_id, reason="", run=subprocess.run, now=None):
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live or ENV=security-replay")
    check(action, alert_id, reason)
    now = now or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    table = run(  # noqa: S603 -- fixed executable, validated environment, no shell
        ["terraform", f"-chdir={ROOT / 'infra/envs' / env}", "output", "-raw", "state_table_name"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,255}", table):
        raise ValueError("Terraform did not return a table name")
    wanted = "open" if action == "ack" else "open or acknowledged"
    found = aws(
        run,
        [
            "get-item",
            "--table-name",
            table,
            "--key",
            json.dumps(key(alert_id)),
            "--consistent-read",
        ],
    )
    if found.returncode != 0:
        raise ValueError(f"get-item failed: {found.stderr.strip()}")
    item = json.loads(found.stdout or "{}").get("Item")
    if not item:
        raise ValueError(f"alert {alert_id} is missing; nothing changed")
    read_at = item["updated_at"]["S"]
    if action == "ack":
        result = aws(run, ack_arguments(table, alert_id, read_at, now))
        status = "acknowledged"
    else:
        items, status = close_items(table, alert_id, item["dedup_key"]["S"], read_at, reason, now)
        result = aws(run, ["transact-write-items", "--transact-items", json.dumps(items)])
    if result.returncode != 0:
        if "ConditionalCheckFailed" in result.stderr:
            raise ValueError(
                f"alert {alert_id} is not {wanted}, or changed meanwhile; nothing changed"
            )
        raise ValueError(f"DynamoDB update failed: {result.stderr.strip()}")
    print(json.dumps({"alert_id": alert_id, "status": status}, sort_keys=True))
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if len(argv) != 1:
            raise ValueError("usage: python -m tools.alerts close|ack")
        return update(
            os.environ.get("ENV", ""),
            argv[0],
            os.environ.get("ID", ""),
            os.environ.get("REASON", ""),
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"alert update failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
