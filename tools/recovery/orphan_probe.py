"""Replay-only Lambda. The runtime supplies boto3 when invoked."""

import json
import os
import re
import time

TOKEN = re.compile(r"[a-z0-9][a-z0-9-]{7,63}")
ACTIVE = {"QUEUED", "RUNNING"}


def probe_sql(token, iterations=4500):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise ValueError("Invalid probe token")
    if type(iterations) is not int or not 1 <= iterations <= 10000:
        raise ValueError("iterations must be an integer in [1, 10000]")
    # Promote before multiplying so the upper end of sequence fits.
    return f"""/* sec-replay-orphan-probe:{token} */
SELECT count(*) AS n
FROM UNNEST(sequence(1, 1000)) AS t1(a)
CROSS JOIN UNNEST(sequence(1, 1000)) AS t2(b)
CROSS JOIN UNNEST(sequence(1, {iterations})) AS t3(c)
WHERE sha256(to_utf8(CAST(CAST(a AS bigint) * 10000000 + b * 10000 + c AS varchar)))
    = from_hex('00')"""  # noqa: S608 -- validated token and bounded integer


def lambda_handler(event, context):
    workgroup = os.environ.get("WORKGROUP", "")
    if "-replay-" not in workgroup:
        raise ValueError("Refusing non-replay workgroup")
    if not isinstance(event, dict) or event.keys() - {"token", "iterations", "sleep_seconds"}:
        raise ValueError("Invalid probe event")
    token = event.get("token")
    sql = probe_sql(token, event.get("iterations", 4500))
    delay = event.get("sleep_seconds", 60)
    if type(delay) is not int or not 1 <= delay <= 600:
        raise ValueError("sleep_seconds must be an integer in [1, 600]")

    import boto3

    athena = boto3.client("athena")
    qid = athena.start_query_execution(
        QueryString=sql,
        WorkGroup=workgroup,
        ResultReuseConfiguration={"ResultReuseByAgeConfiguration": {"Enabled": False}},
    )["QueryExecutionId"]
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        query = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        state = query["Status"]["State"]
        if state in ACTIVE:
            print(
                json.dumps({"event": "orphan_started", "token": token, "query_execution_id": qid}),
                flush=True,
            )
            time.sleep(delay)
            return
        if state in {"SUCCEEDED", "FAILED", "CANCELLED"}:
            raise RuntimeError(f"Probe ended immediately in {state}")
        time.sleep(0.1)
    raise TimeoutError("Probe did not become active within 5 seconds")
