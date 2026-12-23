"""Exercise real cycle interruptions and verify convergence in security-replay."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import boto3
from boto3.dynamodb.types import TypeDeserializer

from tools.measure import query_athena_rows
from tools.recovery.orphan_probe import ACTIVE, probe_sql
from tools.replay import replay

SCENARIOS = ("baseline", "abort-detect", "abort-project", "orphan-fence")
PENDING = {"assign_pending", "project_pending", "notify_pending"}
CURATED = "sec_replay_curated"
OCC_FIELDS = ("rule_id", "status", "severity", "dedup_values", "event_count")
ALERT_FIELDS = (
    "rule_id",
    "status",
    "max_severity",
    "notified_severity",
    "event_count",
    "dedup_values",
)


# Compare run-specific keys within a run, then compare the stable fields across runs.
PROJECTIONS = (
    (
        "occurrences",
        "detections",
        "occurrence_id",
        (*OCC_FIELDS, "rule_version", "geo_version"),
        ("alert_id", "dedup_key", "occurrence_key"),
    ),
    ("alerts", "alerts", "alert_id", (*ALERT_FIELDS, "close_reason"), ("dedup_key",)),
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate_outputs(values, env):
    if env != replay.REPLAY_ENV:
        raise ValueError("Recovery requires security-replay")
    outputs = replay.validate_outputs(dict(values), env)
    account = outputs["cycle_state_machine_arn"].split(":")[4]
    prefix = f"arn:aws:states:{replay.REGION}:{account}:stateMachine:sec-replay"
    queue = f"https://sqs.{replay.REGION}.amazonaws.com/{account}/sec-replay-raw-objects"
    expected = {
        "raw_queue_url": queue,
        "raw_dlq_url": queue + "-dlq",
        "state_table_name": "sec-replay-state",
        "cycle_start_function_name": "sec-replay-cycle-start",
        "cycle_state_machine_arn": prefix + "-cycle",
        "dbt_start_function_name": "sec-replay-daily-dbt-start",
        "dbt_state_machine_arn": prefix + "-daily-dbt",
        "orphan_probe_function_name": "sec-replay-orphan-probe",
        "writer_workgroup": "sec-replay-writer",
        "reader_workgroup": "sec-replay-reader",
        "run_log_table": "sec_replay_ops.run_log",
    }
    platform = values.get("platform")
    if not isinstance(platform, dict):
        raise ValueError("Missing platform outputs")
    outputs["orphan_probe_function_name"] = values.get("orphan_probe_function_name")
    for key in ("writer_workgroup", "reader_workgroup", "run_log_table"):
        outputs[key] = platform.get(key)
    for key, value in expected.items():
        if outputs[key] != value:
            raise ValueError(f"Invalid replay output {key}")
    for kind in ("raw", "landing"):
        if not re.fullmatch(f"sec-replay-{kind}-[0-9a-f]{{8}}", outputs[f"{kind}_bucket"]):
            raise ValueError(f"Invalid replay {kind} bucket")
    return outputs


def load_outputs(env):
    # replay.terraform_outputs drops platform and probe outputs.
    if env != replay.REPLAY_ENV:
        raise ValueError("Recovery requires security-replay")
    result = subprocess.run(  # noqa: S603 -- fixed replay root
        ["terraform", f"-chdir={replay.ROOT / 'infra/envs' / env}", "output", "-json"],  # noqa: S607
        check=True,
        text=True,
        capture_output=True,
    )
    outputs = validate_outputs({k: v["value"] for k, v in json.loads(result.stdout).items()}, env)
    config = replay.aws_json(
        ["lambda", "get-function-configuration", "--function-name", "sec-replay-cycle"]
    )
    variables = config.get("Environment", {}).get("Variables", {})
    outputs["orphan_age_seconds"] = int(variables.get("ORPHAN_AGE_SECONDS", 360))
    require(outputs["orphan_age_seconds"] > 0, "Invalid orphan age")
    return outputs


def recovery_records():
    account = "333333333333"
    records = []
    for index, (role, action) in enumerate(
        [
            ("operator-a", "StopLogging"),
            ("operator-a", "DeleteTrail"),
            ("operator-b", "StopLogging"),
        ]
    ):
        record = {
            "eventVersion": "1.11",
            "userIdentity": {
                "type": "AssumedRole",
                "principalId": f"AROAEXAMPLEEXAMPLE:{role}",
                "arn": f"arn:aws:sts::{account}:assumed-role/{role}/session",
                "accountId": account,
                "sessionContext": {
                    "sessionIssuer": {
                        "type": "Role",
                        "principalId": "AROAEXAMPLEEXAMPLE",
                        "arn": f"arn:aws:iam::{account}:role/{role}",
                        "accountId": account,
                        "userName": role,
                    }
                },
            },
            "eventTime": f"2026-12-14T19:{55 + index}:00Z",
            "eventID": f"00000000-0000-4000-8000-{101 + index:012d}",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": action,
            "awsRegion": replay.REGION,
            "sourceIPAddress": "192.0.2.10",
            "userAgent": "aws-cli/2.0 recovery",
            "requestParameters": {"name": "sec-org-trail"},
            "responseElements": None,
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": account,
        }
        if index == 2:
            record.update(errorCode="AccessDenied", errorMessage="Access denied")
        records.append(record)
    return records


def upload(outputs, run_id):
    now = datetime.now(UTC)
    records, _, _ = replay.prepare_records(recovery_records(), now=now, run_id=run_id)
    _, digest = replay.upload_capture(outputs["raw_bucket"], "recovery", run_id, records, now)
    _, receipt = replay.wait_for_receipt(
        outputs["landing_bucket"],
        outputs["raw_dlq_url"],
        digest,
        upload_time=now,
        raw_queue_url=outputs["raw_queue_url"],
    )
    replay.wait_for_merge_settle(receipt, outputs["merge_read_settle_seconds"])
    return {record["eventID"] for record in records}


def cycle(outputs, *, require_merged_rows, max_busy_retries=2, busy_sleep=5.0):
    # The replay helper sleeps 2s for a refused start and 5s for a busy guard.
    def wait(seconds):
        time.sleep(busy_sleep if seconds in (2, 5) else seconds)

    return replay.run_cycle(
        function_name=outputs["cycle_start_function_name"],
        state_machine_arn=outputs["cycle_state_machine_arn"],
        require_merged_rows=require_merged_rows,
        max_busy_retries=max_busy_retries,
        sleep=wait,
        poll_interval=3.0,
        timeout_seconds=900,
    )


def run_items(outputs, event_ids):
    decoder = TypeDeserializer()
    items = [
        decoder.deserialize({"M": item})
        for item in replay.scan_state_table(outputs["state_table_name"])
    ]
    occurrences = [
        i
        for i in items
        if i["PK"].startswith("OCC#")
        and not i["PK"].endswith("#ID")
        and event_ids.intersection(i.get("evidence_event_uids", []))
    ]
    ids = {i.get("alert_id") for i in occurrences}
    alerts = [
        i
        for i in items
        if i["PK"].startswith("ALERT#") and i["SK"] == "ALERT" and i["alert_id"] in ids
    ]
    marker = next((i for i in items if i["PK"] == i["SK"] == "STATE"), {})
    return {"occurrences": occurrences, "alerts": alerts, "marker": marker}


def settle_cycles(outputs, event_ids):
    for attempt in range(4):
        state = run_items(outputs, event_ids)
        rows = state["occurrences"] + state["alerts"]
        # The successful recovery cycle still describes its aborted predecessor.
        if state["marker"].get("previous_succeeded") is True and not any(
            PENDING.intersection(row) for row in rows
        ):
            return state
        if attempt < 3:
            cycle(outputs, require_merged_rows=False)
    raise RuntimeError("Recovery state did not settle after three follow-up cycles")


def reader(athena, outputs, sql):
    require(outputs["reader_workgroup"] == "sec-replay-reader", "Unsafe reader workgroup")
    return query_athena_rows(athena, outputs["reader_workgroup"], sql)


def snapshot_run_state(outputs, event_ids, athena):
    state = settle_cycles(outputs, event_ids)
    for source, table, key, fields, links in PROJECTIONS:
        ids = [row[key] for row in state[source]]
        require(
            ids and all(re.fullmatch("[0-9a-f]{64}", x) for x in ids), f"Missing or invalid {key}"
        )
        literals = ", ".join(f"'{x}'" for x in ids)
        columns = (key, *fields, *links)
        sql = (
            f"SELECT {', '.join(columns)} FROM {CURATED}.{table} "  # noqa: S608
            f"WHERE {key} IN ({literals})"
        )
        rows = []
        for values in reader(athena, outputs, sql):
            row = dict(zip(columns, values, strict=True))
            row["event_count"] = int(row["event_count"])
            if table == "detections":
                row["rule_version"] = int(row["rule_version"])
            row["dedup_values"] = json.loads(row["dedup_values"])
            rows.append(row)
        state[f"curated_{table}"] = rows
    require(
        {uid for row in state["occurrences"] for uid in row["evidence_event_uids"]} == event_ids,
        "Incomplete or mixed recovery evidence",
    )
    return state


def signature(row, fields, *, normalize=True):
    dedup = json.dumps(row["dedup_values"], sort_keys=True)
    if normalize:
        dedup = re.sub(r"-r-[0-9a-f]{8}", "-r-<run>", dedup)
    values = {"geo_version": None, "close_reason": None, **row, "dedup_values": dedup}
    return tuple(values[key] for key in fields)


def multisets(state):
    marker = state["marker"]
    require(
        "active_execution" not in marker and marker.get("previous_succeeded") is True,
        "Cycle claim or previous success marker invalid",
    )
    require(
        replay.parse_utc(marker["last_success_at"]) >= replay.parse_utc(marker["last_started_at"]),
        "Last cycle has no success marker",
    )
    occurrences, alerts = state["occurrences"], state["alerts"]
    allowed_rules = {"logging_tampering", "unusual_api_call"}
    for row in occurrences + alerts:
        require(not PENDING.intersection(row), "Pending recovery work")
        require(row["rule_id"] in allowed_rules, "Unexpected recovery rule")
    require(
        all(i["status"] == "active" and i.get("alert_id") for i in occurrences),
        "Inactive or unassigned occurrence",
    )
    require(
        all(
            i["status"] == "open"
            and i.get("notified_at")
            and i["notified_severity"] == i["max_severity"]
            for i in alerts
        ),
        "Alert not open and notified",
    )
    lt_occs = [i for i in occurrences if i["rule_id"] == "logging_tampering"]
    lt_alerts = [i for i in alerts if i["rule_id"] == "logging_tampering"]
    require(
        Counter((i["severity"], i["event_count"]) for i in lt_occs)
        == Counter({("critical", 1): 2, ("high", 1): 1}),
        "Unexpected occurrences",
    )
    require(
        Counter((i["max_severity"], i["event_count"]) for i in lt_alerts)
        == Counter({("critical", 2): 1, ("high", 1): 1}),
        "Unexpected alerts",
    )
    ua_occs = [i for i in occurrences if i["rule_id"] == "unusual_api_call"]
    ua_alerts = [i for i in alerts if i["rule_id"] == "unusual_api_call"]
    if ua_occs or ua_alerts:
        require(
            Counter((i["severity"], i["event_count"]) for i in ua_occs) == Counter({("low", 1): 3})
            and Counter((i["max_severity"], i["event_count"]) for i in ua_alerts)
            == Counter({("low", 1): 3}),
            "Unexpected unusual_api_call results",
        )
    require(
        {i["alert_id"] for i in occurrences} == {i["alert_id"] for i in alerts},
        "Alert links do not match",
    )
    for alert in alerts:
        linked = [i for i in occurrences if i["alert_id"] == alert["alert_id"]]
        require(
            len(linked) == alert["event_count"]
            and all(
                i["dedup_values"] == alert["dedup_values"]
                and i["severity"] == alert["max_severity"]
                for i in linked
            ),
            "Incorrect occurrence grouping",
        )
    result = {}
    for source, table, key, fields, links in PROJECTIONS:
        projection = f"curated_{table}"
        exact = (key, *fields, *links)
        require(
            Counter(signature(i, exact, normalize=False) for i in state[source])
            == Counter(signature(i, exact, normalize=False) for i in state[projection]),
            f"Invalid {projection}",
        )
        result[projection] = Counter(signature(i, fields) for i in state[projection])
        result[source] = Counter(
            (signature(i, fields), i.get("baseline_confidence")) for i in state[source]
        )
    return result


def assert_recovered_matches_baseline(baseline, recovered):
    require(multisets(baseline) == multisets(recovered), "Recovery differs from baseline")


def execution_arn(outputs, name):
    require(replay.EXEC_NAME_RE.fullmatch(name), "Unexpected execution name")
    return outputs["cycle_state_machine_arn"].replace(":stateMachine:", ":execution:") + ":" + name


def start(outputs):
    response = replay.invoke_cycle_start(outputs["cycle_start_function_name"])
    require(response.get("started"), "Cycle starter refused execution")
    return execution_arn(outputs, response["name"])


def wait_execution(arn, expected):
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        desc = replay.aws_json(["stepfunctions", "describe-execution", "--execution-arn", arn])
        if desc["status"] != "RUNNING":
            require(desc["status"] == expected, f"Expected {expected}, got {desc['status']}")
            return json.loads(desc.get("output") or "{}")
        time.sleep(0.5)
    raise TimeoutError(f"Execution did not reach {expected}")


def claim_marker(outputs):
    response = replay.aws_json(
        [
            "dynamodb",
            "get-item",
            "--table-name",
            outputs["state_table_name"],
            "--key",
            json.dumps({"PK": {"S": "STATE"}, "SK": {"S": "STATE"}}),
            "--consistent-read",
        ]
    )
    return TypeDeserializer().deserialize({"M": response.get("Item", {})})


def abort(outputs, target):
    arn = start(outputs)
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        history = replay.aws_json(
            [
                "stepfunctions",
                "get-execution-history",
                "--execution-arn",
                arn,
                "--reverse-order",
                "--no-include-execution-data",
            ]
        )
        events = history["events"]
        if any(
            e["type"] == "TaskStateEntered" and e["stateEnteredEventDetails"]["name"] == target
            for e in events
        ):
            replay.aws_json(["stepfunctions", "stop-execution", "--execution-arn", arn])
            wait_execution(arn, "ABORTED")
            marker = claim_marker(outputs)
            require(marker.get("active_execution") == arn, "Aborted claim was not retained")
            break
        require(
            not any(
                e["type"]
                in {
                    "ExecutionFailed",
                    "ExecutionSucceeded",
                    "ExecutionTimedOut",
                    "ExecutionAborted",
                }
                for e in events
            ),
            f"Missed {target}",
        )
        time.sleep(0.5)
    else:
        raise TimeoutError(f"Did not enter {target}")
    name, result = cycle(outputs, require_merged_rows=False, max_busy_retries=8, busy_sleep=10.0)
    marker = claim_marker(outputs)
    require(
        result["guard_result"]["value"]["proceed"] is True
        and marker.get("last_started_by") == execution_arn(outputs, name)
        and "active_execution" not in marker,
        "Claim not reclaimed and released",
    )
    if target == "Detect":
        require(
            result["merge_result"]["value"]["rows_out"] == 0
            and result["decision_result"]["value"]["detection_ran"] is True,
            "Expected detection on a zero-row recovery merge",
        )
    return name


def invoke_probe(outputs, token, iterations):
    payload = {"token": token, "iterations": iterations, "sleep_seconds": 60}
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "response.json"
        meta = replay.aws_json(
            [
                "lambda",
                "invoke",
                "--function-name",
                outputs["orphan_probe_function_name"],
                "--cli-binary-format",
                "raw-in-base64-out",
                "--payload",
                json.dumps(payload),
                str(path),
            ]
        )
        return meta.get("FunctionError"), path.read_text()


def find_probe(athena, outputs, token):
    prefix = f"/* sec-replay-orphan-probe:{token} */"
    for _ in range(5):
        request = {"WorkGroup": outputs["writer_workgroup"], "MaxResults": 50}
        while True:
            page = athena.list_query_executions(**request)
            if page["QueryExecutionIds"]:
                batch = athena.batch_get_query_execution(
                    QueryExecutionIds=page["QueryExecutionIds"]
                )
                for query in batch["QueryExecutions"]:
                    if query["Query"].startswith(prefix):
                        return query
            if not page.get("NextToken"):
                break
            request["NextToken"] = page["NextToken"]
        time.sleep(0.5)
    raise RuntimeError("Could not locate probe query in replay writer")


def orphan_fence(outputs, athena, run_id, iterations, margin):
    token = f"rec-{run_id[:24]}"
    probe_sql(token, iterations)
    qid = None

    def status():
        return athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]["State"]

    def check_active():
        require(status() in ACTIVE, "Probe ended before fencing. Increase --iterations")

    try:
        error, payload = invoke_probe(outputs, token, iterations)
        probe = find_probe(athena, outputs, token)
        qid = probe["QueryExecutionId"]
        require(error == "Unhandled" and "Task timed out" in payload, "Expected probe timeout")
        require(probe["Status"]["State"] in ACTIVE, "Probe already finished after Lambda timeout")
        submitted = probe["Status"]["SubmissionDateTime"]
        check_active()
        busy = wait_execution(start(outputs), "SUCCEEDED")
        require(
            busy["guard_result"]["value"] == {"proceed": False, "reason": "busy_query"},
            "Guard did not return busy_query",
        )
        check_active()
        ids = upload(outputs, run_id)
        remaining = submitted.timestamp() + outputs["orphan_age_seconds"] + margin - time.time()
        if remaining > 0:
            time.sleep(remaining)
        check_active()
        name, result = cycle(outputs, require_merged_rows=True, max_busy_retries=0)
        guard = result["guard_result"]["value"]
        require(
            guard["proceed"] is True and guard.get("fenced", 0) >= 1,
            "Guard did not fence an orphan",
        )
        require(status() == "CANCELLED", "Guard did not cancel the probe")
        arn = execution_arn(outputs, name)
        # run_log_sql stores guard details in the shared error column.
        sql = (
            f"SELECT error AS details FROM {outputs['run_log_table']} WHERE run_id = '{arn}' "  # noqa: S608
            "AND step = 'guard' AND status = 'succeeded'"
        )
        require(
            any(json.loads(row[0]).get("fenced", 0) >= 1 for row in reader(athena, outputs, sql)),
            "Missing guard fence in run_log",
        )
        return ids, name, qid
    finally:
        # The invoke response can be lost after Athena accepts the query.
        if qid is None:
            qid = find_probe(athena, outputs, token)["QueryExecutionId"]
        try:
            active = status() in ACTIVE
        except Exception:
            athena.stop_query_execution(QueryExecutionId=qid)
            raise
        if active:
            athena.stop_query_execution(QueryExecutionId=qid)


def run_suite(env=replay.REPLAY_ENV, scenario="all", iterations=4500, orphan_margin=10):
    if scenario not in ("all", *SCENARIOS) or orphan_margin < 0:
        raise ValueError("Invalid scenario or orphan margin")
    probe_sql("validate", iterations)
    outputs = load_outputs(env)
    athena = boto3.Session(region_name=replay.REGION).client("athena")
    rules = {path.stem for path in (replay.ROOT / "detections/rules").glob("*.yaml")}
    replay.ensure_baseline_ready(outputs, rules, current_time=datetime.now(UTC))
    summary = {}
    for case in SCENARIOS:
        if case != "baseline" and scenario not in ("all", case):
            continue
        run_id = uuid.uuid4().hex
        entry = {"run_id": run_id}
        if case == "orphan-fence":
            ids, name, entry["query_execution_id"] = orphan_fence(
                outputs, athena, run_id, iterations, orphan_margin
            )
        else:
            ids = upload(outputs, run_id)
            if case == "baseline":
                name, _ = cycle(outputs, require_merged_rows=True)
            else:
                name = abort(outputs, "Detect" if case == "abort-detect" else "Project")
        snapshot = snapshot_run_state(outputs, ids, athena)
        if case == "baseline":
            multisets(snapshot)
            baseline = snapshot
        else:
            assert_recovered_matches_baseline(baseline, snapshot)
        entry.update(
            execution=name,
            occurrences=len(snapshot["occurrences"]),
            alerts=len(snapshot["alerts"]),
            status="passed",
        )
        summary[case] = entry
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default=os.getenv("ENV", replay.REPLAY_ENV))
    parser.add_argument(
        "--scenario", choices=("all", *SCENARIOS), default=os.getenv("SCENARIO") or "all"
    )
    parser.add_argument("--iterations", type=int, default=4500)
    parser.add_argument("--orphan-margin", type=int, default=10)
    parser.add_argument("--profile", default=os.getenv("PROFILE"))
    args = parser.parse_args(argv)
    if args.profile:
        os.environ["AWS_PROFILE"] = args.profile
    try:
        summary = run_suite(args.env, args.scenario, args.iterations, args.orphan_margin)
    except Exception as exc:
        print(json.dumps({"error": replay.redact_error(exc)}), file=sys.stderr)
        return 1
    print(replay.redact_text(json.dumps(summary, indent=2)))
    return 0
