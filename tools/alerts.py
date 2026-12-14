"""Host-only alert status CLI (docs/plan.md 7.3). Offline tests substitute the runner.

`close` moves an open or acknowledged alert to `closed` (or `false_positive`
when REASON=fp); `ack` moves an open alert to `acknowledged`. Both are single
conditional updates, so a status that changed meanwhile is refused, never
overwritten. A cycle that read the alert before the change fails its
conditional write and repeats on the next cycle.
"""

import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALERT_ID = re.compile(r"[0-9a-f]{64}")
REASON = re.compile(r"[a-z][a-z0-9_-]{0,31}")


def string(value):
    return {"S": value}


def request(action, alert_id, reason, now):
    if not ALERT_ID.fullmatch(alert_id):
        raise ValueError("ID must be a 64-character alert id")
    names = {"#status": "status"}
    if action == "close":
        if not REASON.fullmatch(reason):
            raise ValueError("REASON is required: fp, or a short lower-case word")
        status = "false_positive" if reason == "fp" else "closed"
        expression = (
            "SET #status = :new, close_reason = :reason, updated_at = :now "
            "REMOVE open_dedup_key, notify_pending, notify_since"
        )
        condition = "#status IN (:open, :acknowledged)"
        values = {
            ":new": string(status),
            ":reason": string(reason),
            ":now": string(now),
            ":open": string("open"),
            ":acknowledged": string("acknowledged"),
        }
    elif action == "ack":
        expression = "SET #status = :new, updated_at = :now"
        condition = "#status = :open"
        values = {":new": string("acknowledged"), ":now": string(now), ":open": string("open")}
    else:
        raise ValueError("action must be close or ack")
    return {
        "Key": {"PK": string(f"ALERT#{alert_id}"), "SK": string("ALERT")},
        "UpdateExpression": expression,
        "ConditionExpression": condition,
        "ExpressionAttributeNames": names,
        "ExpressionAttributeValues": values,
    }


def update(env, action, alert_id, reason="", run=subprocess.run, now=None):
    if env != "security-live":
        raise ValueError("set ENV=security-live; replay alerts are not wired (#22)")
    now = now or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    body = request(action, alert_id, reason, now)
    table = run(  # noqa: S603 -- fixed executable, validated environment, no shell
        ["terraform", f"-chdir={ROOT / 'infra/envs' / env}", "output", "-raw", "state_table_name"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,255}", table):
        raise ValueError("Terraform did not return a table name")
    result = run(  # noqa: S603 -- fixed executable and structured arguments
        [
            "aws",
            "dynamodb",
            "update-item",
            "--table-name",
            table,
            "--key",
            json.dumps(body["Key"]),
            "--update-expression",
            body["UpdateExpression"],
            "--condition-expression",
            body["ConditionExpression"],
            "--expression-attribute-names",
            json.dumps(body["ExpressionAttributeNames"]),
            "--expression-attribute-values",
            json.dumps(body["ExpressionAttributeValues"]),
            "--return-values",
            "UPDATED_NEW",
            "--output",
            "json",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        if "ConditionalCheckFailedException" in result.stderr:
            wanted = "open" if action == "ack" else "open or acknowledged"
            raise ValueError(f"alert {alert_id} is missing or not {wanted}; nothing changed")
        raise ValueError(f"update-item failed: {result.stderr.strip()}")
    status = json.loads(result.stdout)["Attributes"]["status"]["S"]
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
