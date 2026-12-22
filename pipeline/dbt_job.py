"""Step Functions starter Lambda for the daily dbt job (#32)."""

import json
import os
import re
from datetime import UTC, datetime, timedelta

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
ALLOWED_VARS = frozenset({"start", "end", "ingest_date", "refresh_run_id", "built_at"})
DUPLICATE_TOLERANCE = timedelta(seconds=1)


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamps must include a timezone")
    return parsed.astimezone(UTC)


def _validate_vars(raw_vars):
    if raw_vars is None:
        return {}
    if not isinstance(raw_vars, dict):
        raise ValueError("vars must be an object")
    clean = {}
    for key, val in raw_vars.items():
        if key not in ALLOWED_VARS:
            raise ValueError(f"unsupported dbt var {key!r}")
        if val is None:
            continue
        if not isinstance(val, str) or not val:
            raise ValueError(f"var {key!r} must be a non-empty string")
        if key in {"start", "end", "ingest_date"} and not DATE_RE.fullmatch(val):
            raise ValueError(f"var {key!r} must be YYYY-MM-DD")
        if key == "refresh_run_id" and not IDENTIFIER_RE.fullmatch(val):
            raise ValueError("invalid refresh_run_id")
        if key == "built_at" and not re.fullmatch(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", val):
            raise ValueError("built_at must be 'YYYY-MM-DD HH:MM:SS'")
        clean[key] = val
    return clean


def start_input(event, now):
    if isinstance(event, dict) and event.get("manual") is True:
        unknown = set(event) - {"manual", "vars", "run_date"}
        if unknown:
            raise ValueError(f"unexpected keys in manual event: {sorted(unknown)}")
        stamp = now().astimezone(UTC).replace(microsecond=0)
        today = stamp.strftime("%Y-%m-%d")
        run_date = event.get("run_date") or today
        if not isinstance(run_date, str) or not DATE_RE.fullmatch(run_date):
            raise ValueError("run_date must be YYYY-MM-DD")
        clean_vars = _validate_vars(event.get("vars"))
        if run_date != today and not ({"start", "end", "ingest_date"} & set(clean_vars)):
            raise ValueError("historical run_date requires start, end, or ingest_date in vars")
        return (
            f"manual-{stamp:%Y%m%dT%H%M%SZ}",
            {
                "run_date": run_date,
                "trigger": "manual",
                "vars": clean_vars,
            },
        )
    if (
        isinstance(event, dict)
        and set(event) == {"scheduled_time"}
        and isinstance(event["scheduled_time"], str)
    ):
        stamp = _parse_time(event["scheduled_time"]).astimezone(UTC)
        run_date = stamp.strftime("%Y-%m-%d")
        return (
            f"daily-{stamp:%Y%m%d}",
            {
                "run_date": run_date,
                "trigger": "schedule",
                "vars": {},
            },
        )
    raise ValueError('event must be {"scheduled_time": "<timestamp>"} or {"manual": true}')


def start(event, *, states, state_machine_arn, now):
    name, payload = start_input(event, now)
    called = now()
    try:
        response = states.start_execution(
            stateMachineArn=state_machine_arn,
            name=name,
            input=json.dumps(payload, sort_keys=True),
        )
    except states.exceptions.ExecutionAlreadyExists:
        return {"started": False, "reason": "duplicate", "name": name}
    if response["startDate"] < called - DUPLICATE_TOLERANCE:
        return {"started": False, "reason": "duplicate", "name": name}
    return {"started": True, "name": name, "payload": payload}


def start_handler(event, context):
    del context
    import boto3

    states = boto3.client("stepfunctions")
    return start(
        event,
        states=states,
        state_machine_arn=os.environ["STATE_MACHINE_ARN"],
        now=lambda: datetime.now(UTC),
    )
