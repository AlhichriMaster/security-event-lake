"""Host-only replay harness (`make replay`) targeting `security-replay` exclusively."""

import argparse
import copy
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from pipeline.detect import baseline_ready
from tools.capture.capture import RULE_ID_RE, parse_expected, validate_slug
from tools.capture.collect import utc_time
from tools.capture.sanitize import HEX_HASH, UUID

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CAPTURES_ROOT = ROOT / "captures"
REPLAY_ENV = "security-replay"
REGION = "us-east-1"

BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
FUNCTION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TABLE_RE = re.compile(r"^[A-Za-z0-9_.-]{3,255}$")
SFN_ARN_RE = re.compile(r"^arn:aws:states:[a-z0-9-]+:[0-9]{12}:stateMachine:[A-Za-z0-9_-]{1,80}$")
SQS_URL_RE = re.compile(r"^https://sqs\.[a-z0-9-]+\.amazonaws\.com/[0-9]{12}/[A-Za-z0-9_-]+$")
EXEC_NAME_RE = re.compile(r"^manual-\d{8}T\d{6}Z$")
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def parse_utc(value):
    return utc_time(value)


IAM_ROLE = re.compile(r"arn:aws:iam::\d{12}:role/(?:[^/]+/)*(?P<role>[^/]+)")
STS_ROLE = re.compile(r"arn:aws:sts::\d{12}:assumed-role/(?:[^/]+/)*(?P<role>[^/]+)/[^/]+")


def isolate_principals(record, suffix, aliases):
    def rename(name):
        return aliases.setdefault(name, f"{name[:53]}-r-{suffix}")

    def rewrite(obj, key):
        arn = obj.get(key)
        if not isinstance(arn, str):
            return
        # IAM paths end in the role name, STS adds one session segment.
        pattern = STS_ROLE if arn.startswith("arn:aws:sts:") else IAM_ROLE
        match = pattern.fullmatch(arn)
        if match:
            start, end = match.span("role")
            obj[key] = arn[:start] + rename(match["role"]) + arn[end:]

    identity = record.get("userIdentity") or {}
    if identity.get("type") == "AssumedRole":
        rewrite(identity, "arn")
        issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
        rewrite(issuer, "arn")
        if isinstance(issuer.get("userName"), str) and issuer["userName"]:
            issuer["userName"] = rename(issuer["userName"])
    if record.get("eventSource") == "sts.amazonaws.com" and record.get("eventName") == "AssumeRole":
        rewrite(record.get("requestParameters") or {}, "roleArn")
        rewrite((record.get("responseElements") or {}).get("assumedRoleUser") or {}, "arn")


def prepare_records(records, *, now, run_id, horizon_hours=24):
    """Shift event times near now - 2m and isolate event IDs and role names per run."""
    if not isinstance(records, list) or not records:
        raise ValueError("records.json must be a non-empty list of CloudTrail records")
    if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    if horizon_hours < 2:
        raise ValueError("horizon_hours must be at least 2")

    times = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"Record {index} is not a JSON object")
        event_time = record.get("eventTime")
        event_id = record.get("eventID")
        if not isinstance(event_time, str) or not event_time:
            raise ValueError(f"Record {index} is missing eventTime")
        if not isinstance(event_id, str) or not event_id:
            raise ValueError(f"Record {index} is missing eventID")
        times.append(parse_utc(event_time))

    min_t, max_t = min(times), max(times)
    if max_t - min_t >= timedelta(hours=horizon_hours - 1):
        raise ValueError(
            f"Capture span {(max_t - min_t)} exceeds replay horizon limit ({horizon_hours - 1}h)"
        )

    target_end = now.astimezone(UTC).replace(microsecond=0) - timedelta(minutes=2)
    delta = target_end - max_t

    suffix = hashlib.sha256(f"sec-replay-principal:{run_id}".encode()).hexdigest()[:8]
    aliases = {}
    prepared = []
    for record, event_time in zip(records, times, strict=True):
        copied = copy.deepcopy(record)
        copied["eventTime"] = (event_time + delta).strftime("%Y-%m-%dT%H:%M:%SZ")
        copied["eventID"] = str(
            uuid.uuid5(uuid.NAMESPACE_URL, f"sec-replay:{run_id}:{record['eventID']}")
        )
        isolate_principals(copied, suffix, aliases)
        prepared.append(copied)

    return prepared, min_t + delta, max_t + delta


def load_capture(capture_name, *, captures_root=DEFAULT_CAPTURES_ROOT, expected_override=""):
    validate_slug(capture_name, "CAPTURE")
    capture_dir = Path(captures_root) / capture_name
    records_path = capture_dir / "records.json"
    manifest_path = capture_dir / "manifest.json"
    if not records_path.is_file():
        raise ValueError(f"Missing capture records: {records_path}")
    if not manifest_path.is_file():
        raise ValueError(f"Missing capture manifest: {manifest_path}")

    records = json.loads(records_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("expected_rules"), list):
        raise ValueError(f"Manifest must contain an expected_rules list: {manifest_path}")

    if expected_override and expected_override.strip():
        expected_rules = parse_expected(expected_override)
    else:
        for rule_id in manifest["expected_rules"]:
            if not isinstance(rule_id, str) or not RULE_ID_RE.fullmatch(rule_id):
                raise ValueError(f"Invalid rule id in manifest: {rule_id!r}")
        expected_rules = sorted(set(manifest["expected_rules"]))
    return records, manifest, expected_rules


def terraform_outputs(env, run=subprocess.run):
    if env != REPLAY_ENV:
        raise ValueError("replay targets only security-replay; refusing non-replay environment")
    result = run(  # noqa: S603 -- fixed executable, hardcoded replay env
        ["terraform", f"-chdir={ROOT / 'infra/envs' / env}", "output", "-json"],
        check=True,
        capture_output=True,
        text=True,
    )
    raw = json.loads(result.stdout or "{}")
    values = {key: entry["value"] for key, entry in raw.items() if isinstance(entry, dict)}
    return validate_outputs(values, env)


def validate_outputs(values, env):
    cycle = values.get("cycle_state_machine_arn")
    if isinstance(cycle, str) and SFN_ARN_RE.fullmatch(cycle):
        account = cycle.split(":")[4]
        values.setdefault("dbt_start_function_name", "sec-replay-daily-dbt-start")
        values.setdefault(
            "dbt_state_machine_arn",
            f"arn:aws:states:{REGION}:{account}:stateMachine:sec-replay-daily-dbt",
        )
    required = {
        "dbt_start_function_name": FUNCTION_RE,
        "dbt_state_machine_arn": SFN_ARN_RE,
        "raw_bucket": BUCKET_RE,
        "landing_bucket": BUCKET_RE,
        "raw_queue_url": SQS_URL_RE,
        "raw_dlq_url": SQS_URL_RE,
        "state_table_name": TABLE_RE,
        "cycle_start_function_name": FUNCTION_RE,
        "cycle_state_machine_arn": SFN_ARN_RE,
    }
    outputs = {}
    for key, pattern in required.items():
        value = values.get(key)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ValueError(f"Invalid or missing Terraform output {key!r} for {env}")
        if "-replay" not in value:
            raise ValueError(f"Refusing non-replay resource in output {key!r}")
        outputs[key] = value
    settle = values.get("merge_read_settle_seconds")
    if isinstance(settle, bool) or not isinstance(settle, int) or settle < 0:
        raise ValueError(
            f"Invalid or missing Terraform output 'merge_read_settle_seconds' for {env}"
        )
    outputs["merge_read_settle_seconds"] = settle
    return outputs


def aws_json(arguments, run=subprocess.run):
    result = run(  # noqa: S603 -- fixed executable and structured arguments
        ["aws", "--region", REGION, "--no-cli-pager", *arguments, "--output", "json"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout or "{}")


def discover_aws_outputs(env=REPLAY_ENV, run=subprocess.run):
    if env != REPLAY_ENV:
        raise ValueError("Refusing non-replay environment")
    account = aws_json(["sts", "get-caller-identity"], run=run).get("Account")
    if not isinstance(account, str) or not re.fullmatch("[0-9]{12}", account):
        raise ValueError("Invalid AWS account")

    def variable(function, key):
        config = aws_json(
            ["lambda", "get-function-configuration", "--function-name", f"sec-replay-{function}"],
            run=run,
        )
        return config["Environment"]["Variables"][key]

    rule = aws_json(["events", "describe-rule", "--name", "sec-replay-raw-cloudtrail"], run=run)
    queue = f"https://sqs.{REGION}.amazonaws.com/{account}/sec-replay-raw-objects"
    try:
        names = json.loads(rule["EventPattern"])["detail"]["bucket"]["name"]
        if not isinstance(names, list) or not names:
            raise ValueError("Missing replay bucket")
        values = {
            "raw_bucket": names[0],
            "landing_bucket": variable("normaliser", "LANDING_BUCKET"),
            "merge_read_settle_seconds": int(variable("merge", "READ_SETTLE_SECONDS")),
            "raw_queue_url": queue,
            "raw_dlq_url": queue + "-dlq",
            "state_table_name": "sec-replay-state",
            "cycle_start_function_name": "sec-replay-cycle-start",
            "cycle_state_machine_arn": (
                f"arn:aws:states:{REGION}:{account}:stateMachine:sec-replay-cycle"
            ),
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Invalid replay discovery response") from exc
    return validate_outputs(values, env)


def resolve_outputs(env=REPLAY_ENV, *, source="auto", run=subprocess.run):
    if source == "auto":
        initialized = (ROOT / "infra/envs" / REPLAY_ENV / ".terraform").is_dir()
        source = (
            "terraform"
            if run is not subprocess.run or (initialized and shutil.which("terraform"))
            else "aws"
        )
    if source == "terraform":
        return terraform_outputs(env, run=run)
    if source == "aws":
        return discover_aws_outputs(env, run=run)
    raise ValueError("Invalid replay source")


def upload_capture(raw_bucket, capture_name, run_id, records, upload_time, run=subprocess.run):
    utc_now = upload_time.astimezone(UTC)
    key = (
        f"cloudtrail/AWSLogs/o-replay000000/000000000000/CloudTrail/{REGION}/"
        f"{utc_now:%Y/%m/%d}/{capture_name}-{run_id}.json.gz"
    )
    payload = json.dumps({"Records": records}, separators=(",", ":")).encode("utf-8")
    compressed = gzip.compress(payload, mtime=0)
    with tempfile.TemporaryDirectory(prefix="sec-replay-upload-") as directory:
        body_path = Path(directory) / "payload.json.gz"
        body_path.write_bytes(compressed)
        response = aws_json(
            [
                "s3api",
                "put-object",
                "--bucket",
                raw_bucket,
                "--key",
                key,
                "--body",
                str(body_path),
            ],
            run=run,
        )
    etag = str(response.get("ETag", "")).strip('"')
    if not etag:
        raise RuntimeError("s3api put-object did not return an ETag")
    object_hash = hashlib.sha256((key + etag).encode()).hexdigest()
    return key, object_hash


def queue_counts(queue_url, run=subprocess.run):
    response = aws_json(
        [
            "sqs",
            "get-queue-attributes",
            "--queue-url",
            queue_url,
            "--attribute-names",
            "ApproximateNumberOfMessages",
            "ApproximateNumberOfMessagesNotVisible",
        ],
        run=run,
    )
    attrs = response.get("Attributes") or {}
    return int(attrs.get("ApproximateNumberOfMessages", 0)), int(
        attrs.get("ApproximateNumberOfMessagesNotVisible", 0)
    )


def dlq_count(raw_dlq_url, run=subprocess.run):
    visible, in_flight = queue_counts(raw_dlq_url, run=run)
    return visible + in_flight


def find_receipt_key(landing_bucket, object_hash, *, prefixes, run=subprocess.run):
    suffix = f"/{object_hash}.json"
    for prefix in prefixes:
        token = None
        seen = set()
        while True:
            args = [
                "s3api",
                "list-objects-v2",
                "--bucket",
                landing_bucket,
                "--prefix",
                prefix,
                "--no-paginate",
            ]
            if token:
                args += ["--continuation-token", token]
            page = aws_json(args, run=run)
            for obj in page.get("Contents", []):
                key = obj.get("Key", "")
                if key.endswith(suffix):
                    return key
            if not page.get("IsTruncated"):
                break
            token = page.get("NextContinuationToken")
            if not token or token in seen:
                raise RuntimeError("Truncated S3 listing returned no new continuation token")
            seen.add(token)
    return None


def wait_for_receipt(
    landing_bucket,
    raw_dlq_url,
    object_hash,
    *,
    upload_time,
    raw_queue_url="",
    timeout_seconds=180,
    poll_interval=3.0,
    run=subprocess.run,
    now=None,
    sleep=time.sleep,
    clock=time.monotonic,
):
    now_fn = now or (lambda: datetime.now(UTC))
    upload_date = upload_time.astimezone(UTC).date()
    deadline = clock() + timeout_seconds
    while True:
        current_date = now_fn().astimezone(UTC).date()
        prefixes = sorted(
            {f"landing/_receipts/arrival_date={d:%Y-%m-%d}/" for d in (upload_date, current_date)}
        )
        receipt_key = find_receipt_key(landing_bucket, object_hash, prefixes=prefixes, run=run)
        if receipt_key:
            result = run(  # noqa: S603 -- fixed executable and structured arguments
                [
                    "aws",
                    "--region",
                    REGION,
                    "--no-cli-pager",
                    "s3",
                    "cp",
                    f"s3://{landing_bucket}/{receipt_key}",
                    "-",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            receipt = json.loads(result.stdout)
            if receipt.get("rejected_count", 0) != 0:
                raise RuntimeError(
                    f"Normaliser rejected {receipt['rejected_count']} records "
                    f"({receipt.get('rejects_by_reason')})"
                )
            total_rows = sum((receipt.get("rows_per_table") or {}).values())
            if total_rows <= 0:
                raise RuntimeError("Normaliser receipt recorded zero output rows")
            return receipt_key, receipt
        if clock() >= deadline:
            dlq_depth = dlq_count(raw_dlq_url, run=run)
            if raw_queue_url:
                q_vis, q_in_flight = queue_counts(raw_queue_url, run=run)
                queue_detail = f"raw queue visible={q_vis}, in_flight={q_in_flight}; "
            else:
                queue_detail = ""
            raise RuntimeError(
                f"Timed out after {timeout_seconds}s waiting for normaliser receipt {object_hash} "
                f"({queue_detail}replay DLQ depth={dlq_depth}, may include earlier runs)"
            )
        sleep(poll_interval)


def wait_for_merge_settle(
    receipt,
    settle_seconds,
    *,
    margin_seconds=5,
    now=None,
    sleep=time.sleep,
):
    ingested_raw = receipt.get("_ingested_at")
    if not isinstance(ingested_raw, str) or not ingested_raw:
        raise RuntimeError("Normaliser receipt is missing _ingested_at")
    ingested_at = parse_utc(ingested_raw)
    settle_at = ingested_at + timedelta(seconds=settle_seconds + margin_seconds)
    now_fn = now or (lambda: datetime.now(UTC))
    remaining = (settle_at - now_fn().astimezone(UTC)).total_seconds()
    if remaining > 0:
        sleep(remaining)


def invoke_cycle_start(function_name, run=subprocess.run):
    with tempfile.TemporaryDirectory(prefix="sec-replay-cycle-") as directory:
        output = Path(directory) / "result.json"
        result = run(  # noqa: S603 -- fixed executable and structured arguments
            [
                "aws",
                "--region",
                REGION,
                "--no-cli-pager",
                "lambda",
                "invoke",
                "--function-name",
                function_name,
                "--cli-binary-format",
                "raw-in-base64-out",
                "--payload",
                '{"manual": true}',
                "--cli-read-timeout",
                "310",
                "--output",
                "json",
                str(output),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        metadata = json.loads(result.stdout)
        if not isinstance(metadata, dict) or metadata.get("FunctionError"):
            raise RuntimeError("starter Lambda invocation failed")
        if metadata.get("StatusCode") != 200:
            raise RuntimeError("starter Lambda did not return HTTP 200")
        payload = json.loads(output.read_text(encoding="utf-8"))
        name = payload.get("name")
        if not isinstance(name, str) or not EXEC_NAME_RE.fullmatch(name):
            raise RuntimeError(f"starter returned invalid execution name: {payload!r}")
        return payload


def run_cycle(
    *,
    function_name,
    state_machine_arn,
    timeout_seconds=300,
    poll_interval=3.0,
    max_busy_retries=2,
    require_merged_rows=True,
    run=subprocess.run,
    sleep=time.sleep,
    clock=time.monotonic,
):
    exec_arn_prefix = state_machine_arn.replace(":stateMachine:", ":execution:", 1)
    for attempt in range(max_busy_retries + 1):
        started = invoke_cycle_start(function_name, run=run)
        if not started.get("started"):
            if attempt < max_busy_retries:
                sleep(2.0)
                continue
            raise RuntimeError(f"Cycle starter refused execution: {started!r}")
        exec_name = started["name"]
        exec_arn = f"{exec_arn_prefix}:{exec_name}"
        deadline = clock() + timeout_seconds
        while True:
            desc = aws_json(
                ["stepfunctions", "describe-execution", "--execution-arn", exec_arn], run=run
            )
            status = desc.get("status")
            if status == "SUCCEEDED":
                output = json.loads(desc.get("output") or "{}")
                guard_proceed = output.get("guard_result", {}).get("value", {}).get("proceed")
                if guard_proceed is False:
                    if attempt < max_busy_retries:
                        sleep(5.0)
                        break
                    raise RuntimeError("Replay cycle stayed busy after retries")
                cycle_status = output.get("success", {}).get("value", {}).get("status")
                if cycle_status != "succeeded":
                    raise RuntimeError(f"Unexpected cycle output status: {output!r}")
                if require_merged_rows:
                    rows_out = output.get("merge_result", {}).get("value", {}).get("rows_out")
                    if not isinstance(rows_out, int) or isinstance(rows_out, bool) or rows_out <= 0:
                        raise RuntimeError(
                            f"Replay cycle merged zero rows (rows_out={rows_out!r}); "
                            "check read_settle_seconds cutoff or event deduplication"
                        )
                    if (
                        output.get("decision_result", {}).get("value", {}).get("detection_ran")
                        is not True
                    ):
                        raise RuntimeError("Replay cycle skipped detection despite merged rows")
                return exec_name, output
            if status in {"FAILED", "TIMED_OUT", "ABORTED"}:
                raise RuntimeError(f"Replay cycle execution {exec_name} ended with {status}")
            if clock() >= deadline:
                raise RuntimeError(f"Timed out waiting for cycle execution {exec_name}")
            sleep(poll_interval)
    raise RuntimeError("Replay cycle failed to complete")


def scan_state_table(table_name, run=subprocess.run):
    items = []
    start_key = None
    while True:
        args = [
            "dynamodb",
            "scan",
            "--table-name",
            table_name,
            "--consistent-read",
        ]
        if start_key:
            args += ["--exclusive-start-key", json.dumps(start_key)]
        page = aws_json(args, run=run)
        items.extend(page.get("Items", []))
        start_key = page.get("LastEvaluatedKey")
        if not start_key:
            return items


def attr_str(item, key):
    value = item.get(key)
    return value.get("S") if isinstance(value, dict) else None


def attr_str_list(item, key):
    value = item.get(key)
    if not isinstance(value, dict) or "L" not in value:
        return []
    return [elem["S"] for elem in value["L"] if isinstance(elem, dict) and "S" in elem]


def verify_replay_results(
    items,
    *,
    expected_rules,
    min_shifted,
    max_shifted,
    remapped_event_ids,
):
    lower = min_shifted - timedelta(seconds=1)
    upper = max_shifted + timedelta(seconds=1)

    alerts = {}
    for item in items:
        pk = attr_str(item, "PK") or ""
        sk = attr_str(item, "SK") or ""
        if pk.startswith("ALERT#") and sk == "ALERT":
            alert_id = attr_str(item, "alert_id")
            if alert_id:
                alerts[alert_id] = item

    matched_occurrences = []
    for item in items:
        pk = attr_str(item, "PK") or ""
        if not pk.startswith("OCC#") or pk.endswith("#ID"):
            continue
        if attr_str(item, "status") != "active":
            continue
        anchor_raw = attr_str(item, "anchor_time")
        if not anchor_raw:
            continue
        anchor_dt = parse_utc(anchor_raw)
        if not (lower <= anchor_dt <= upper):
            continue
        evidence = set(attr_str_list(item, "evidence_event_uids"))
        if not (evidence & remapped_event_ids):
            continue
        matched_occurrences.append(item)

    actual_rules = sorted(
        {attr_str(occ, "rule_id") for occ in matched_occurrences if attr_str(occ, "rule_id")}
    )
    expected_sorted = sorted(set(expected_rules))

    alert_ids = []
    rules_with_alerts = set()
    for occ in matched_occurrences:
        rule_id = attr_str(occ, "rule_id")
        alert_id = attr_str(occ, "alert_id")
        if not alert_id or alert_id not in alerts:
            continue
        alert = alerts[alert_id]
        if attr_str(alert, "rule_id") == rule_id and attr_str(alert, "status") in {
            "open",
            "acknowledged",
        }:
            alert_ids.append(alert_id)
            rules_with_alerts.add(rule_id)

    missing_rules = sorted(set(expected_sorted) - set(actual_rules))
    unexpected_rules = sorted(set(actual_rules) - set(expected_sorted))
    missing_alerts = sorted(set(expected_sorted) - rules_with_alerts)
    passed = not missing_rules and not unexpected_rules and not missing_alerts
    return {
        "passed": passed,
        "expected_rules": expected_sorted,
        "actual_rules": actual_rules,
        "missing_rules": missing_rules,
        "unexpected_rules": unexpected_rules,
        "missing_alerts": missing_alerts,
        "occurrence_count": len(matched_occurrences),
        "alert_ids": sorted(set(alert_ids)),
    }


def ensure_baseline_ready(
    outputs,
    expected_rules,
    *,
    current_time,
    run=subprocess.run,
    sleep=time.sleep,
    clock=time.monotonic,
    timeout_seconds=600,
    cycle_timeout=300,
    poll_interval=3.0,
):
    rules = [
        yaml.safe_load(path.read_text()) for path in (ROOT / "detections/rules").glob("*.yaml")
    ]
    if not any(rule["requires_baseline"] and rule["id"] in expected_rules for rule in rules):
        return

    def read_state():
        response = aws_json(
            [
                "dynamodb",
                "get-item",
                "--table-name",
                outputs["state_table_name"],
                "--key",
                json.dumps({"PK": {"S": "STATE"}, "SK": {"S": "STATE"}}),
                "--consistent-read",
            ],
            run=run,
        )
        item = response.get("Item", {})
        return {key: attr_str(item, key) for key in item}

    state = read_state()
    slot = current_time.isoformat()
    if baseline_ready(state, slot):
        return
    merged = state.get("merged_through")
    if not merged or parse_utc(merged).date() < current_time.date():
        run_cycle(
            function_name=outputs["cycle_start_function_name"],
            state_machine_arn=outputs["cycle_state_machine_arn"],
            require_merged_rows=False,
            timeout_seconds=cycle_timeout,
            run=run,
            sleep=sleep,
            clock=clock,
        )
    deadline = clock() + timeout_seconds
    execution = None
    while clock() < deadline:
        if execution is None:
            started = invoke_cycle_start(outputs["dbt_start_function_name"], run=run)
            if not started.get("started"):
                sleep(poll_interval)
                continue
            prefix = outputs["dbt_state_machine_arn"].replace(":stateMachine:", ":execution:", 1)
            execution = f"{prefix}:{started['name']}"
        status = aws_json(
            ["stepfunctions", "describe-execution", "--execution-arn", execution], run=run
        ).get("status")
        if status == "SUCCEEDED":
            break
        if status in {"FAILED", "TIMED_OUT", "ABORTED"}:
            raise RuntimeError(f"Replay dbt execution ended with {status}")
        sleep(poll_interval)
    else:
        raise RuntimeError("Timed out waiting for replay dbt")
    if not baseline_ready(read_state(), slot):
        raise RuntimeError("Replay baseline still not ready after dbt")


def discover_captures(captures_root=DEFAULT_CAPTURES_ROOT):
    names = sorted(
        path.name
        for path in Path(captures_root).glob("*/")
        if not path.name.endswith("-private")
        and (path / "manifest.json").is_file()
        and (path / "records.json").is_file()
    )
    if not names:
        raise ValueError("No complete captures found")
    return names


def replay_all(**kwargs):
    return replay("all", **kwargs)


def replay(
    capture_name,
    *,
    env=REPLAY_ENV,
    expected_override="",
    captures_root=DEFAULT_CAPTURES_ROOT,
    run_id=None,
    source="auto",
    skip_baseline_check=False,
    receipt_timeout=180,
    cycle_timeout=300,
    horizon_hours=24,
    run=subprocess.run,
    now=None,
    sleep=time.sleep,
    clock=time.monotonic,
):
    if env != REPLAY_ENV:
        raise ValueError("replay targets only security-replay; refusing non-replay environment")

    now_fn = now or (lambda: datetime.now(UTC))
    current_time = now_fn().astimezone(UTC)
    effective_run_id = run_id or f"{current_time:%Y%m%dt%H%M%Sz}-{uuid.uuid4().hex[:8]}"

    batch = capture_name == "all"
    if batch and expected_override:
        raise ValueError("Cannot override expected rules with CAPTURE=all")
    names = discover_captures(captures_root) if batch else [capture_name]
    captures = []
    for idx, name in enumerate(names):
        records, manifest, expected = load_capture(
            name, captures_root=captures_root, expected_override=expected_override
        )
        capture_id = effective_run_id
        if batch:
            slug_hash = hashlib.sha256(name.encode()).hexdigest()
            capture_id = f"{effective_run_id}-{idx:02d}-{slug_hash[:6]}"
        shifted, start, end = prepare_records(
            records, now=current_time, run_id=capture_id, horizon_hours=horizon_hours
        )
        count = manifest.get("record_count", len(shifted))
        if manifest.get("name", name) != name or count != len(shifted):
            raise ValueError(f"Capture manifest mismatch for {name}")
        captures.append(
            (
                name,
                capture_id,
                shifted,
                dict(
                    expected_rules=expected,
                    min_shifted=start,
                    max_shifted=end,
                    remapped_event_ids={r["eventID"] for r in shifted},
                ),
            )
        )

    outputs = resolve_outputs(env, source=source, run=run)
    runtime = dict(run=run, sleep=sleep, clock=clock)
    if not skip_baseline_check:
        expected_rules = {rule for *_, check in captures for rule in check["expected_rules"]}
        ensure_baseline_ready(
            outputs,
            expected_rules,
            current_time=current_time,
            cycle_timeout=cycle_timeout,
            **runtime,
        )
    uploads = [
        upload_capture(outputs["raw_bucket"], name, capture_id, shifted, current_time, run=run)
        for name, capture_id, shifted, _ in captures
    ]
    receipts = [
        wait_for_receipt(
            outputs["landing_bucket"],
            outputs["raw_dlq_url"],
            object_hash,
            upload_time=current_time,
            raw_queue_url=outputs["raw_queue_url"],
            timeout_seconds=receipt_timeout,
            now=now_fn,
            **runtime,
        )
        for _, object_hash in uploads
    ]
    latest = max((r for _, r in receipts), key=lambda r: parse_utc(r["_ingested_at"]))
    wait_for_merge_settle(latest, outputs["merge_read_settle_seconds"], now=now_fn, sleep=sleep)
    # AssignAlerts uses an eventually consistent GSI. Retry only for alert lag.
    for attempt in range(3):
        if attempt:
            sleep(2.0)
        exec_name, _ = run_cycle(
            function_name=outputs["cycle_start_function_name"],
            state_machine_arn=outputs["cycle_state_machine_arn"],
            timeout_seconds=cycle_timeout,
            require_merged_rows=attempt == 0,
            **runtime,
        )
        items = scan_state_table(outputs["state_table_name"], run=run)
        results = [
            {"capture": name, "run_id": capture_id, **verify_replay_results(items, **check)}
            for name, capture_id, _, check in captures
        ]
        if not any(
            r["missing_alerts"] and not r["missing_rules"] and not r["unexpected_rules"]
            for r in results
        ):
            break
    passed_count = sum(r["passed"] for r in results)
    summary = {"env": env, "execution_name": exec_name}
    if batch:
        summary.update(
            batch_run_id=effective_run_id,
            passed=passed_count == len(results),
            capture_count=len(results),
            passed_count=passed_count,
            failed_count=len(results) - passed_count,
            captures=results,
        )
    else:
        summary.update(
            results[0], s3_key=uploads[0][0], object_hash=uploads[0][1], receipt_key=receipts[0][0]
        )
    public = json.dumps(summary, sort_keys=True)
    if batch:
        for key in ("raw_bucket", "landing_bucket", "raw_queue_url", "raw_dlq_url"):
            public = public.replace(outputs[key], "[redacted]")
        public = redact_text(public)
    print(public)
    return 0 if summary["passed"] else 1


def redact_error(exc):
    if isinstance(exc, subprocess.CalledProcessError):
        args = exc.cmd.split() if isinstance(exc.cmd, str) else exc.cmd
        head = Path(args[0]).name if args else "unknown"
        if head == "aws":
            # Only emit service and operation names used by this harness.
            for service, operation in zip(args[1:], args[2:], strict=False):
                if service in {
                    "s3api",
                    "s3",
                    "sqs",
                    "lambda",
                    "stepfunctions",
                    "dynamodb",
                    "events",
                    "sts",
                } and re.fullmatch("[a-z][a-z0-9-]*", operation):
                    head = f"aws {service} {operation}"
                    break
        elif head == "terraform":
            head = "terraform output"
        else:
            head = "unknown"
        return f"command {head} failed (exit {exc.returncode})"
    return redact_text(str(exc))


def redact_text(message):
    return re.sub(
        rf"(?P<identifier>{UUID.pattern}|{HEX_HASH.pattern})|"
        r"""(?:arn:aws:|s3://|https://sqs)[^\s'"]+|sec-replay-(?:raw|landing)-[a-z0-9-]+|\d{12}""",
        lambda match: match["identifier"] or "[redacted]",
        message,
    )


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        choices=("auto", "terraform", "aws"),
        default=os.environ.get("REPLAY_SOURCE") or "auto",
    )
    parser.add_argument("--skip-baseline-check", action="store_true")
    parser.add_argument("--capture", default=os.environ.get("CAPTURE", ""))
    parser.add_argument("--expected", default=os.environ.get("EXPECTED", ""))
    parser.add_argument("--receipt-timeout", type=int, default=180)
    parser.add_argument("--cycle-timeout", type=int, default=300)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if not args.capture:
            raise ValueError("CAPTURE is required")
        return replay(
            args.capture,
            expected_override=args.expected,
            source=args.source,
            skip_baseline_check=args.skip_baseline_check,
            receipt_timeout=args.receipt_timeout,
            cycle_timeout=args.cycle_timeout,
        )
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        RuntimeError,
        json.JSONDecodeError,
        subprocess.CalledProcessError,
    ) as exc:
        print(f"replay failed: {redact_error(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
