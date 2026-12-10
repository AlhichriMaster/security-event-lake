"""Host-run Athena spike. All AWS access goes through the caller's AWS CLI."""

import argparse
import json
import math
import re
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATABASE = "sec_live_spike"
PREFIX = "spike/athena-merge"
REGION = "us-east-1"
WORKGROUP = "sec-live-writer"
PROJECTION_TOKENS = {"${arrival_date}", "${arrival_hour}"}


def render_sql(filename, values):
    if "window_date_start" in values:
        values = values | {"window_predicate": window_predicate(values)}
    rendered = string.Template((HERE / "sql" / filename).read_text()).substitute(values)
    remaining = set(re.findall(r"\$\{[^}]*\}", rendered))
    allowed = PROJECTION_TOKENS if filename in {"02_landing.sql", "14_landing_us.sql"} else set()
    if remaining - allowed or "${" in re.sub(r"\$\{(?:arrival_date|arrival_hour)\}", "", rendered):
        raise ValueError("Unresolved SQL placeholder")
    return rendered


def window_predicate(window):
    start, end = window["window_date_start"], window["window_date_end"]
    low, high = window["window_hour_start"], window["window_hour_end"]
    if start == end:
        return f"arrival_date = '{start}' AND arrival_hour >= '{low}' AND arrival_hour < '{high}'"
    return (
        f"(arrival_date = '{start}' AND arrival_hour >= '{low}') OR "
        f"(arrival_date = '{end}' AND arrival_hour < '{high}')"
    )


def redact(value, bucket, account=None):
    if isinstance(value, dict):
        return {
            redact(key, bucket, account): "[account omitted]"
            if re.fullmatch(r"(?:aws)?account(?:id|number)?", re.sub(r"[_-]", "", key), re.I)
            else redact(item, bucket, account)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item, bucket, account) for item in value]
    if account and isinstance(value, int) and str(value) == account:
        return "[account omitted]"
    if isinstance(value, str):
        if account:
            value = value.replace(account, "[account omitted]")
        value = re.sub(r"s3://[^\s\"'<>]+", "[S3 location omitted]", value)
        value = value.replace(bucket, "[bucket omitted]")
        return re.sub(r"(arn:aws[^:]*:[^:]*:[^:]*:)\d{12}:", r"\1[account omitted]:", value)
    return value


def cost_estimate(scanned):
    # Decimal MB/TB, round up to 1 MB, floor at 10 MB: a conservative per-query estimate.
    return round(max(10, math.ceil(scanned / 1_000_000)) * 1_000_000 * 5 / 1_000_000_000_000, 9)


def unsupported_distinct(step):
    message = (step.get("error") or "").lower()
    return (
        step["state"] == "FAILED"
        and "distinct" in message
        and "window" in message
        and any(term in message for term in ("not supported", "not yet supported", "unsupported"))
    )


def missing_database(step):
    message = step.get("error") or ""
    return step["state"] == "FAILED" and bool(
        re.search(
            r"(?:schema|database)\s+['\"`]?sec_live_spike['\"`]?\s+does not exist"
            r"|(?:schema|database)\s+does not exist:\s*['\"`]?sec_live_spike\b",
            message,
            re.IGNORECASE,
        )
    )


def partition_constraint(rows, database=DATABASE):
    """Inspect EXPLAIN IO domains, not merely echoed predicate text.

    Fail closed on unknown EXPLAIN formats. Evaluate all projected partition values
    against the domains to establish the date/hour bounds. IO domains cannot
    express the correlation between dates and hours in the cross-midnight OR.
    """
    try:
        text = "\n".join(cell for row in rows for cell in row if cell is not None)
        plan = json.loads(text[text.index("{") :])
        tables = plan["inputTableColumnInfos"]
        landing = []
        for item in tables:
            table = item["table"]
            table = table.get("schemaTable", table)
            if table["schema"] == database and table["table"] == "landing":
                landing.append(item)
        if len(landing) != 1:
            return False
        constraint = landing[0].get("constraint", landing[0])
        if "constraint" in landing[0] and constraint["none"] is not False:
            return False
        constraints = {
            item["columnName"]: item["domain"] for item in constraint["columnConstraints"]
        }

        def includes(domain, value):
            if domain["nullsAllowed"]:
                raise ValueError("Nullable partition constraint")
            for interval in domain["ranges"]:
                low, high = interval["low"], interval["high"]
                lb, hb = low["bound"], high["bound"]
                lv, hv = low.get("value"), high.get("value")
                if lb not in {"EXACTLY", "ABOVE", "BELOW"} or hb not in {
                    "EXACTLY",
                    "ABOVE",
                    "BELOW",
                }:
                    raise ValueError("Unknown bound")
                lower_ok = (lv is None and lb == "ABOVE") or (
                    lv is not None and (value >= lv if lb == "EXACTLY" else value > lv)
                )
                upper_ok = (hv is None and hb == "BELOW") or (
                    hv is not None and (value <= hv if hb == "EXACTLY" else value < hv)
                )
                if lower_ok and upper_ok:
                    return True
            return False

        dates = [
            date
            for date in ("2026-01-01", "2026-01-02")
            if includes(constraints["arrival_date"], date)
        ]
        hours = [
            f"{hour:02}"
            for hour in range(24)
            if includes(constraints["arrival_hour"], f"{hour:02}")
        ]
        return dates == ["2026-01-01", "2026-01-02"] and hours == ["00", "01", "22", "23"]
    except (AttributeError, KeyError, TypeError, ValueError, IndexError):
        return False


def timestamp_rendering(value):
    """Normalize trailing zeroes for comparison, retaining the observed digit count."""
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.(\d+))?", value)
    if not match:
        raise ValueError("Unexpected timestamp rendering in precision probe")
    whole, fraction = match.group(1), match.group(2) or ""
    return whole + "." + fraction.rstrip("0").ljust(6, "0"), len(fraction)


class Harness:
    def __init__(self, bucket, out, workgroup=WORKGROUP, timeout=600, poll_interval=1):
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
            raise ValueError("Expected an S3 bucket name, without a path or URI")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", workgroup):
            raise ValueError("Invalid workgroup name")
        self.bucket, self.out = bucket, Path(out)
        self.account = None
        self.workgroup, self.timeout, self.poll_interval = workgroup, timeout, poll_interval
        self.values = {"bucket": bucket, "prefix": PREFIX, "database": DATABASE}
        self.report = {
            "database": DATABASE,
            "prefix": PREFIX,
            "region": REGION,
            "workgroup": workgroup,
            "mapping": {
                "parquet_event_time": "timestamp[us], naive UTC",
                "landing_ddl": "timestamp",
                "target_ddl": "timestamp; INSERT casts timestamp(6)",
                "variant_landing_ddl": "timestamp(6) over the same Parquet files",
                "q1_snapshot_precision": "event_time truncated to milliseconds; _staged_at exact",
                "variants": {
                    "baseline": {
                        "conversion": "Hive timestamp -> CAST timestamp(6)",
                        "target": "target",
                    },
                    "hive_timestamp_6": {
                        "conversion": "Hive timestamp(6) -> CAST timestamp(6)",
                        "target": "target_us",
                    },
                    "epoch_microseconds": {
                        "conversion": "Parquet int64 / Hive bigint event_time_us -> "
                        "from_unixtime_nanos(event_time_us * 1000) AT TIME ZONE 'UTC' "
                        "-> CAST timestamp(6)",
                        "target": "target_epoch",
                    },
                },
                "precision_observations": {
                    table: {
                        "state": "NOT_RUN",
                        "rows": [],
                        "fractional_digits": [],
                        "preserves_microseconds": None,
                    }
                    for table in ("landing", "target", "landing_us", "target_us", "target_epoch")
                },
                "precision_scope": "Not observed yet; no precision preservation assumed",
                "mapping_used_for_q1_checks": "Baseline Hive timestamp -> CAST timestamp(6)",
                "projection": {
                    "arrival_date": "date yyyy-MM-dd",
                    "arrival_hour": "integer 0-23 digits=2",
                },
            },
            "cost_basis": "$5/decimal TB; round up to MB, minimum 10 MB per submitted query. "
            "Conservative estimate including the minimum for DDL/failed queries; not an invoice. "
            "Excludes S3, Glue and KMS costs.",
            "result_location": "Enforced location omitted; cleanup preserves query results",
            "steps": [],
        }

    def save(self):
        mapping = self.report["mapping"]
        for variant in mapping["variants"].values():
            variant["observation"] = mapping["precision_observations"][variant["target"]].copy()
        mapping["microsecond_preserving_variants"] = [
            name
            for name, variant in mapping["variants"].items()
            if variant["observation"]["preserves_microseconds"] is True
        ]
        self.report["passed"] = bool(self.report["steps"]) and all(
            step["passed"] for step in self.report["steps"]
        )
        self.report["estimated_query_cost_usd"] = round(
            sum(step.get("estimated_cost_usd") or 0 for step in self.report["steps"]), 9
        )
        self.out.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.out.with_name(self.out.name + ".tmp")
        temporary.write_text(
            json.dumps(redact(self.report, self.bucket, self.account), indent=2) + "\n"
        )
        temporary.replace(self.out)

    def cli(self, *args, json_output=True):
        command = ["aws", "--region", REGION, "--no-cli-pager", *args]
        if json_output:
            command += ["--output", "json"]
        # Argument vectors, no shell; intentionally inherit AWS_PROFILE and credentials.
        completed = subprocess.run(command, capture_output=True, text=True, check=False)  # noqa: S603
        if completed.returncode:
            raise RuntimeError(
                completed.stderr.strip() or "AWS CLI failed without an error message"
            )
        return json.loads(completed.stdout) if json_output else completed.stdout

    def new_step(self, name, sql_file=None, expected=None):
        step = {
            "name": name,
            "sql_file": sql_file,
            "query_id": None,
            "state": "PENDING",
            "error": None,
            "bytes_scanned": None,
            "engine_execution_ms": None,
            "total_execution_ms": None,
            "estimated_cost_usd": None,
            "rows": [],
            "expected": expected,
            "passed": False,
        }
        self.report["steps"].append(step)
        return step

    def query(
        self, name, filename, values=None, expected=None, distinct_probe=False, variant_probe=False
    ):
        step = self.new_step(name, filename, expected if expected is not None else "SUCCEEDED")
        try:
            sql = render_sql(filename, self.values | (values or {}))
            response = self.cli(
                "athena",
                "start-query-execution",
                "--work-group",
                self.workgroup,
                "--query-string",
                sql,
                "--result-reuse-configuration",
                json.dumps({"ResultReuseByAgeConfiguration": {"Enabled": False}}),
            )
            step["query_id"] = response["QueryExecutionId"]
            self.save()
            deadline = time.monotonic() + self.timeout
            while True:
                execution = self.cli(
                    "athena", "get-query-execution", "--query-execution-id", step["query_id"]
                )["QueryExecution"]
                status, stats = execution["Status"], execution.get("Statistics", {})
                step.update(
                    state=status["State"],
                    error=status.get("StateChangeReason"),
                    bytes_scanned=stats.get("DataScannedInBytes", 0),
                    engine_execution_ms=stats.get("EngineExecutionTimeInMillis", 0),
                    total_execution_ms=stats.get("TotalExecutionTimeInMillis", 0),
                    estimated_cost_usd=cost_estimate(stats.get("DataScannedInBytes", 0)),
                )
                self.save()
                if step["state"] in {"SUCCEEDED", "FAILED", "CANCELLED"}:
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        "Polling deadline exceeded; query may still run. "
                        "Wait for terminal state before cleanup."
                    )
                time.sleep(self.poll_interval)
            if step["state"] == "SUCCEEDED":
                token = None
                first_page = True
                while True:
                    args = [
                        "athena",
                        "get-query-results",
                        "--query-execution-id",
                        step["query_id"],
                        "--no-paginate",
                    ]
                    if token:
                        args += ["--next-token", token]
                    result = self.cli(*args)
                    result_set = result["ResultSet"]
                    rows = [
                        [cell.get("VarCharValue") for cell in row["Data"]]
                        for row in result_set.get("Rows", [])
                    ]
                    columns = [
                        column["Name"]
                        for column in result_set.get("ResultSetMetadata", {}).get("ColumnInfo", [])
                    ]
                    if first_page and rows and rows[0] == columns:
                        rows = rows[1:]
                    step["rows"].extend(rows)
                    first_page = False
                    token = result.get("NextToken")
                    if not token:
                        break
                step["passed"] = expected is None or step["rows"] == expected
                if not step["passed"]:
                    step["error"] = "Result rows differ from the independent Python expectation"
            if distinct_probe:
                step["accepted"] = step["state"] == "SUCCEEDED"
                step["expected_failure"] = unsupported_distinct(step)
                step["passed"] = step["passed"] or step["expected_failure"]
                step["expected"] = {
                    "if_supported": expected,
                    "otherwise": "Explicit unsupported DISTINCT window error only",
                }
        except (OSError, ValueError, KeyError, RuntimeError, TimeoutError) as exc:
            step["error"] = str(exc)
        if variant_probe:
            # An engine rejection is evidence for this optional mapping. Transport errors,
            # cancellations and timeouts are not evidence and remain unexpected failures.
            step["accepted"] = step["state"] == "SUCCEEDED"
            step["expected_failure"] = step["state"] == "FAILED" and bool(step["query_id"])
            step["matches_expected"] = step["passed"] if step["accepted"] else None
            step["passed"] = (
                step["passed"]
                or step["expected_failure"]
                or (
                    step["accepted"]
                    and step["error"]
                    == "Result rows differ from the independent Python expectation"
                )
            )
            step["expected"] = {
                "if_preserved": step["expected"],
                "otherwise": "Record engine rejection or observed precision loss",
            }
        self.save()
        return step

    def identity(self):
        step = self.new_step("caller_identity", expected="Caller account available for redaction")
        try:
            account = self.cli(
                "sts",
                "get-caller-identity",
                "--query",
                "Account",
                "--output",
                "text",
                json_output=False,
            ).strip()
            if not re.fullmatch(r"\d{12}", account):
                raise ValueError("Invalid account response")
            self.account = account
            step.update(state="SUCCEEDED", passed=True)
        except (OSError, ValueError, RuntimeError):
            # The account is unknown: do not persist raw STS diagnostics that may expose it.
            step.update(state="FAILED", error="Caller account lookup failed; no changes attempted")
        self.save()
        return step["passed"]

    def precision(self, table, expected):
        step = self.query(
            f"precision_{table}",
            "17_precision.sql",
            {
                "precision_table": table,
                "precision_uid": expected["precision_uid"],
                "precision_predicate": window_predicate(expected["initial_window"])
                if table.startswith("landing")
                else "TRUE",
            },
            variant_probe=True,
        )
        observed = [timestamp_rendering(row[0]) for row in step["rows"]]
        normalized_expected = [timestamp_rendering(row[0])[0] for row in expected["precision_rows"]]
        preserved = (
            [value for value, digits in observed] == normalized_expected
            if step["state"] == "SUCCEEDED" and step["passed"]
            else None
        )
        step["expected"]["if_preserved"] = expected["precision_rows"]
        step["matches_expected"] = preserved
        self.report["mapping"]["precision_observations"][table] = {
            "state": step["state"],
            "rows": step["rows"],
            "expected": expected["precision_rows"],
            "fractional_digits": [digits for value, digits in observed],
            "preserves_microseconds": preserved,
            "error": step["error"],
        }
        self.report["mapping"]["precision_scope"] = (
            "Observed values are recorded per table for the isolated .123456 fixture; "
            "fractional digit counts retain the CAST rendering before normalization. "
            "Precision preservation is observational and does not determine pass/fail. "
            "Unqueried or rejected mappings have no precision conclusion. "
            "Q1 event_time snapshots truncate to milliseconds; precision probes stay exact. "
            "No fallback is selected automatically."
        )
        self.save()
        return step

    def precision_variant(self, expected):
        observations = self.report["mapping"]["precision_observations"]
        for name, filename in (
            ("create_landing_us", "14_landing_us.sql"),
            ("create_target_us", "15_target_us.sql"),
        ):
            step = self.query(name, filename, variant_probe=True)
            if step["state"] != "SUCCEEDED" or not step["passed"]:
                observations[name.removeprefix("create_")].update(
                    state=step["state"], error=step["error"]
                )
                self.save()
                return
            if name == "create_landing_us":
                read = self.precision("landing_us", expected)
                if read["state"] != "SUCCEEDED" or not read["passed"]:
                    return
        merge = self.query(
            "merge_us",
            "16_merge_us.sql",
            expected["initial_window"] | {"staged_at": expected["initial_stage"]},
            variant_probe=True,
        )
        if merge["state"] == "SUCCEEDED" and merge["passed"]:
            self.precision("target_us", expected)
        else:
            observations["target_us"].update(state=merge["state"], error=merge["error"])
            self.save()

    def epoch_variant(self, expected):
        for name, filename, values in (
            ("create_target_epoch", "18_target_epoch.sql", None),
            (
                "merge_epoch",
                "19_merge_epoch.sql",
                expected["initial_window"] | {"staged_at": expected["initial_stage"]},
            ),
        ):
            step = self.query(name, filename, values, variant_probe=True)
            if step["state"] != "SUCCEEDED" or not step["passed"]:
                self.report["mapping"]["precision_observations"]["target_epoch"].update(
                    state=step["state"], error=step["error"]
                )
                self.save()
                return
        self.precision("target_epoch", expected)

    def transfer(self, name, *args):
        step = self.new_step(name, expected="AWS CLI exit 0")
        try:
            self.cli(*args, json_output=False)
            step.update(state="SUCCEEDED", passed=True)
        except (OSError, RuntimeError) as exc:
            step.update(state="FAILED", error=str(exc))
        self.save()
        return step

    def preflight(self):
        step = self.new_step("preflight", expected="Empty spike prefix and absent database")
        try:
            objects = self.cli(
                "s3api",
                "list-objects-v2",
                "--bucket",
                self.bucket,
                "--prefix",
                f"{PREFIX}/",
                "--max-items",
                "1",
            )
            if objects.get("Contents"):
                raise RuntimeError("prefix not empty; run cleanup")
            databases = self.cli("athena", "list-databases", "--catalog-name", "AwsDataCatalog")
            if any(database["Name"] == DATABASE for database in databases["DatabaseList"]):
                raise RuntimeError("prefix not empty; run cleanup (database already exists)")
            step.update(state="SUCCEEDED", passed=True)
        except (OSError, ValueError, KeyError, RuntimeError) as exc:
            step.update(state="FAILED", error=str(exc))
        self.save()
        return step["passed"]

    def run(self):
        self.report["command"] = "run"
        if not self.identity() or not self.preflight():
            return
        with tempfile.TemporaryDirectory(prefix="athena-merge-") as directory:
            step = self.new_step(
                "generate_fixtures", expected="Generator exits 0 and writes expected.json"
            )
            try:
                subprocess.run(  # noqa: S603
                    [sys.executable, str(HERE / "fixtures.py"), directory],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                expected = json.loads((Path(directory) / "expected.json").read_text())
                self.report["fixture_expected"] = expected
                self.report["ties"] = expected["ties"]
                self.report["window_predicates"] = {
                    phase: window_predicate(expected[f"{phase}_window"])
                    for phase in ("initial", "late")
                }
                self.report["partition_constraint_scope"] = (
                    "EXPLAIN IO verifies separate date/hour domains, not their correlation; "
                    "scan sums and MERGE snapshots also test excluded date/hour pairings."
                )
                step.update(state="SUCCEEDED", passed=True)
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                detail = exc.stderr if isinstance(exc, subprocess.CalledProcessError) else None
                step.update(state="FAILED", error=detail or str(exc))
                self.save()
                return
            self.save()
            for name, filename in [
                ("create_database", "01_database.sql"),
                ("create_landing", "02_landing.sql"),
                ("create_target", "03_target.sql"),
            ]:
                if not self.query(name, filename)["passed"]:
                    return
            if not self.transfer(
                "upload_initial",
                "s3",
                "sync",
                str(Path(directory) / "initial"),
                f"s3://{self.bucket}/{PREFIX}/landing/",
                "--only-show-errors",
            )["passed"]:
                return
            self.precision("landing", expected)
            self.precision_variant(expected)
            self.epoch_variant(expected)
            initial = expected["initial_window"] | {"staged_at": expected["initial_stage"]}
            # Byte-identical SQL for the replay; snapshot includes _staged_at and _source_file.
            for phase in ("initial", "replay"):
                if not self.query(f"merge_{phase}", "04_merge.sql", initial)["passed"]:
                    return
                if phase == "initial":
                    self.precision("target", expected)
                self.query(
                    f"snapshot_{phase}", "05_snapshot.sql", expected=expected["initial_snapshot"]
                )
                self.query(
                    f"count_{phase}", "06_count.sql", expected=[[str(expected["initial_count"])]]
                )
            window = self.query(
                "scan_window", "07_scan_window.sql", initial, expected["scan_window"]
            )
            all_hours = self.query("scan_all", "08_scan_all.sql", expected=expected["scan_all"])
            explain = self.query("explain_window", "09_explain.sql", initial)
            pruning = self.new_step(
                "partition_pruning", "09_explain.sql", expected["partition_pruning"]
            )
            pruning["actual"] = {
                "window_bytes_less_than_all": bool(
                    window["passed"]
                    and all_hours["passed"]
                    and window["bytes_scanned"] < all_hours["bytes_scanned"]
                ),
                "partition_constraint": explain["passed"] and partition_constraint(explain["rows"]),
            }
            pruning["state"] = "CHECKED"
            pruning["passed"] = pruning["actual"] == pruning["expected"]
            if not pruning["passed"]:
                pruning["error"] = (
                    "Scan reduction or bounded EXPLAIN IO partition domains not proven"
                )
            self.save()
            if not self.transfer(
                "upload_late",
                "s3",
                "sync",
                str(Path(directory) / "late"),
                f"s3://{self.bucket}/{PREFIX}/landing/",
                "--only-show-errors",
            )["passed"]:
                return
            late = expected["late_window"] | {"staged_at": expected["late_stage"]}
            if not self.query("merge_late", "04_merge.sql", late)["passed"]:
                return
            self.query("snapshot_late", "05_snapshot.sql", expected=expected["final_snapshot"])
            self.query("count_late", "06_count.sql", expected=[[str(expected["final_count"])]])
            self.query("range_counts", "10_range.sql", expected=expected["range_counts"])
            self.query(
                "threshold_crossings",
                "11_threshold.sql",
                {"threshold": expected["threshold"]},
                expected["threshold_crossings"],
            )
            self.query(
                "distinct_native",
                "12_distinct.sql",
                expected=expected["distinct_counts"],
                distinct_probe=True,
            )
            self.query(
                "distinct_array", "13_distinct_array.sql", expected=expected["distinct_counts"]
            )

    def cleanup(self):
        self.report["command"] = "cleanup"
        if not self.identity():
            return
        drops = []
        for name, filename in [
            ("drop_target_epoch", "87_drop_target_epoch.sql"),
            ("drop_target_us", "88_drop_target_us.sql"),
            ("drop_landing_us", "89_drop_landing_us.sql"),
            ("drop_target", "90_drop_target.sql"),
            ("drop_landing", "91_drop_landing.sql"),
            ("drop_database", "92_drop_database.sql"),
        ]:
            step = self.query(name, filename)
            # Some engine versions reject DROP TABLE IF EXISTS when its database is absent.
            if missing_database(step):
                step.update(passed=True, expected_failure=True)
            drops.append(step)
        if all(step["passed"] for step in drops):
            self.transfer(
                "delete_spike_prefix",
                "s3",
                "rm",
                f"s3://{self.bucket}/{PREFIX}/",
                "--recursive",
                "--only-show-errors",
            )
        else:
            step = self.new_step(
                "delete_spike_prefix", expected="Successful metadata cleanup first"
            )
            step.update(state="BLOCKED", error="A DROP failed; preserve Iceberg metadata for retry")
        self.save()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("run", "cleanup"))
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--workgroup", default=WORKGROUP)
    parser.add_argument("--timeout-seconds", type=float, default=600)
    args = parser.parse_args(argv)
    if args.timeout_seconds <= 0:
        parser.error("--timeout-seconds must be positive")
    try:
        harness = Harness(
            args.bucket,
            args.out,
            args.workgroup,
            args.timeout_seconds,
        )
    except ValueError as exc:
        parser.error(str(exc))
    try:
        getattr(harness, args.command)()
    except KeyboardInterrupt:
        step = harness.new_step("interrupted")
        step.update(
            state="INTERRUPTED", error="Query may still run; inspect recorded IDs before cleanup"
        )
    except Exception as exc:  # Preserve diagnostic results even for an unexpected local failure.
        step = harness.new_step("harness_error")
        step.update(state="FAILED", error=str(exc))
    harness.save()
    print(
        f"{args.command}: {'PASS' if harness.report['passed'] else 'FAIL'}; results: {harness.out}"
    )
    return 0 if harness.report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
