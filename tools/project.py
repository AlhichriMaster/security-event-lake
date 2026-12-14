"""Host-only projection requeue (#20). Offline tests substitute the runner.

`make project-requeue ENV=<security-live|security-replay> [KIND=alerts|detections]` sets
`project_pending` on every occurrence and/or alert item, so the next cycles
project them again; use it to rebuild an Iceberg table that was dropped and
recreated. `updated_at` is left alone, so rows already in the table with the same
`updated_at` are kept and only missing rows are inserted.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OCCURRENCE = (
    re.compile(r"OCC#[a-z][a-z0-9_]{1,62}"),
    re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z#[0-9a-f]{64}"),
)
ALERT = (re.compile(r"ALERT#[0-9a-f]{64}"), re.compile(r"ALERT"))
KINDS = {"detections": OCCURRENCE, "alerts": ALERT}
VALID_ENVS = frozenset({"security-live", "security-replay"})


def aws(run, arguments):
    return run(  # noqa: S603 -- fixed executable and structured arguments
        ["aws", "dynamodb", *arguments, "--output", "json"],
        check=False,
        capture_output=True,
        text=True,
    )


def wanted(kinds, item):
    pk, sk = item["PK"]["S"], item["SK"]["S"]
    return any(KINDS[kind][0].fullmatch(pk) and KINDS[kind][1].fullmatch(sk) for kind in kinds)


def requeue(env, kind="", run=subprocess.run):
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live or ENV=security-replay")
    if kind not in {"", *KINDS}:
        raise ValueError("KIND must be alerts or detections, or empty for both")
    kinds = [kind] if kind else sorted(KINDS)
    table = run(  # noqa: S603 -- fixed executable, validated environment, no shell
        ["terraform", f"-chdir={ROOT / 'infra/envs' / env}", "output", "-raw", "state_table_name"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,255}", table):
        raise ValueError("Terraform did not return a table name")
    # The CLI pages through the whole scan; only keys are read.
    found = aws(
        run,
        [
            "scan",
            "--table-name",
            table,
            "--projection-expression",
            "PK, SK",
            "--filter-expression",
            "begins_with(PK, :occ) OR begins_with(PK, :alert)",
            "--expression-attribute-values",
            json.dumps({":occ": {"S": "OCC#"}, ":alert": {"S": "ALERT#"}}),
        ],
    )
    if found.returncode != 0:
        raise ValueError(f"scan failed: {found.stderr.strip()}")
    keys = [
        item for item in json.loads(found.stdout or "{}").get("Items", []) if wanted(kinds, item)
    ]
    counts = {"queued": 0, "gone": 0}
    for key in sorted(keys, key=lambda item: (item["PK"]["S"], item["SK"]["S"])):
        result = aws(
            run,
            [
                "update-item",
                "--table-name",
                table,
                "--key",
                json.dumps({"PK": key["PK"], "SK": key["SK"]}),
                "--update-expression",
                "SET project_pending = :one",
                "--condition-expression",
                "attribute_exists(PK)",
                "--expression-attribute-values",
                json.dumps({":one": {"S": "1"}}),
            ],
        )
        if result.returncode == 0:
            counts["queued"] += 1
        elif "ConditionalCheckFailed" in result.stderr:
            counts["gone"] += 1
        else:
            raise ValueError(f"DynamoDB update failed after {counts['queued']} items")
    print(json.dumps(counts | {"kinds": kinds}, sort_keys=True))
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv:
            raise ValueError("usage: python -m tools.project")
        return requeue(os.environ.get("ENV", ""), os.environ.get("KIND", ""))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"project requeue failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
