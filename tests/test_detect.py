"""Rule schema (CI gate), SQL rendering, Detect and Reconcile against fakes."""

import copy
import hashlib
import json
import re
from dataclasses import replace
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import boto3
import jsonschema
import pytest
import yaml
from botocore.stub import Stubber
from test_sec_lake_policies import LAKE, ROOT, console

from pipeline import detect
from pipeline.merge import parse_time

SCHEMA = json.loads((ROOT / "detections/rule.schema.json").read_text())
FIXTURES = ROOT / "tests/fixtures/detections"
GOLDEN = ROOT / "tests/golden/detect"
SLOT = "2026-12-13T14:05:00Z"
ARN = "arn:aws:states:us-east-1:111111111111:execution:sec-live-cycle:slot-20261213T1405Z"
CONFIG = detect.Config(
    workgroup="sec-live-writer", staged_db="sec_live_staged", ops_topic_arn="topic"
)


# ---------------------------------------------------------------- schema (CI)


def rule_problems(directory):
    """Every problem with the rule files under <directory>/rules (empty means valid)."""
    validator = jsonschema.Draft202012Validator(SCHEMA)
    problems, ids = [], {}
    for path in sorted((directory / "rules").glob("*.yaml")):
        rule = yaml.safe_load(path.read_text())
        problems += [f"{path.name}: {error.message}" for error in validator.iter_errors(rule)]
        if not isinstance(rule, dict):
            continue
        if rule.get("id") != path.stem:
            problems.append(f"{path.name}: id must equal the file stem")
        if rule.get("id") in ids:
            problems.append(f"{path.name}: duplicate id {rule['id']}")
        ids[rule.get("id")] = path
        sql = rule.get("sql")
        if isinstance(sql, str) and not (directory / sql).is_file():
            problems.append(f"{path.name}: missing SQL file {sql}")
        if set(rule.get("dedup_fields") or []) & detect.RESERVED_COLUMNS:
            problems.append(f"{path.name}: dedup field collides with a result column")
    return problems


def load_directory(directory):
    """The Python equivalent of detect.tf's Terraform rules.json expression."""
    rules = []
    for path in sorted((directory / "rules").glob("*.yaml")):
        rule = yaml.safe_load(path.read_text())
        rules.append(rule | {"sql_text": (directory / rule["sql"]).read_text()})
    return rules


def test_schema_is_a_valid_draft_2020_12_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)


@pytest.mark.parametrize("directory", [ROOT / "detections", FIXTURES], ids=["repo", "fixtures"])
def test_every_rule_file_validates(directory):
    assert rule_problems(directory) == []


def test_every_repo_and_fixture_rule_renders(tmp_path):
    for directory in [ROOT / "detections", FIXTURES]:
        for rule in load_directory(directory):
            detect.render(rule, SLOT, CONFIG)


VALID = yaml.safe_load((FIXTURES / "rules/fixture_root_use.yaml").read_text())


@pytest.mark.parametrize(
    "change,message",
    [
        (lambda rule: rule.pop("severity"), "'severity' is a required property"),
        (lambda rule: rule.update(owner="me"), "Additional properties"),
        (lambda rule: rule.update(lookback="5 minutes"), "does not match"),
        (lambda rule: rule.update(lookahead="5w"), "does not match"),
        (lambda rule: rule.update(severity="severe"), "is not one of"),
        (lambda rule: rule.update(dedup_fields=["principal_key"]), "does not contain"),
        (lambda rule: rule.update(version=0), "less than the minimum"),
        (lambda rule: rule.update(attack=["T110"]), "does not match"),
        (lambda rule: rule.update(sql="../x.sql"), "does not match"),
        (lambda rule: rule.update(params={"x": []}), "is not valid under any"),
        (lambda rule: rule.update(params={"x": {"y": 1}}), "is not valid under any"),
        (lambda rule: rule.update(allow_list={"src_ip": [1]}), "is not of type"),
    ],
)
def test_schema_rejects_bad_rules(change, message):
    rule = copy.deepcopy(VALID)
    change(rule)
    errors = [error.message for error in jsonschema.Draft202012Validator(SCHEMA).iter_errors(rule)]
    assert any(message in error for error in errors), errors


def write_rule(directory, name, rule, sql=True):
    (directory / "rules").mkdir(parents=True, exist_ok=True)
    (directory / "sql").mkdir(exist_ok=True)
    (directory / "rules" / f"{name}.yaml").write_text(yaml.safe_dump(rule))
    if sql:
        (directory / rule["sql"]).write_text("SELECT 1")


def test_repository_checks_beyond_the_schema(tmp_path):
    write_rule(tmp_path, "fixture_root_use", VALID)
    assert rule_problems(tmp_path) == []
    write_rule(tmp_path, "other_name", VALID)  # same id in a second file
    problems = rule_problems(tmp_path)
    assert any("id must equal the file stem" in problem for problem in problems)
    assert any("duplicate id" in problem for problem in problems)
    missing = tmp_path / "missing"
    write_rule(missing, "fixture_root_use", VALID, sql=False)
    assert any("missing SQL file" in problem for problem in rule_problems(missing))
    colliding = tmp_path / "colliding"
    write_rule(colliding, "fixture_root_use", VALID | {"dedup_fields": ["account_id", "severity"]})
    assert any("collides" in problem for problem in rule_problems(colliding))


# ---------------------------------------------------------------- packaging


def terraform_rules(tmp_path, directory):
    """detect.tf's rules.json expression, evaluated by Terraform for <directory>."""
    hcl = (LAKE / "detect.tf").read_text()
    expression = re.search(r"^  detection_rules = (\[.*?^  \])", hcl, re.M | re.S)[1]
    expression = expression.replace("local.detection_dir", json.dumps(str(directory)))
    tmp_path.mkdir(parents=True, exist_ok=True)
    result = console(tmp_path, LAKE, f"jsonencode({expression})")
    assert result.returncode == 0, result.stderr
    return json.loads(json.loads(result.stdout))


def schema_errors(rule):
    validator = jsonschema.Draft202012Validator(SCHEMA)
    return [error.message for error in validator.iter_errors(rule)]


@pytest.mark.parametrize("directory", [ROOT / "detections", FIXTURES], ids=["repo", "fixtures"])
def test_the_lambda_receives_exactly_the_rules_ci_validated(tmp_path, directory):
    built = terraform_rules(tmp_path / "tf", directory)
    # CI validates PyYAML's reading; Terraform's YAML 1.2 reading is what ships.
    assert built == load_directory(directory)
    for rule in built:
        assert schema_errors({k: v for k, v in rule.items() if k != "sql_text"}) == []
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(built))
    assert set(detect.load_rules(path)) == {rule["id"] for rule in built}


def test_terraform_packages_the_fixture_rule_with_its_sql(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(terraform_rules(tmp_path / "tf", FIXTURES)))
    loaded = detect.load_rules(path)
    assert list(loaded) == ["fixture_root_use"]
    assert loaded["fixture_root_use"]["sql_text"].startswith("-- Root calls")


@pytest.mark.parametrize(
    "line,terraform,pyyaml",
    [
        # Each scalar decodes differently in Terraform 1.15 and PyYAML.
        ("requires_baseline: n", False, "n"),
        ("params: {min_calls: 1_000}", {"min_calls": "1_000"}, {"min_calls": 1000}),
        ("params: {min_calls: 1e3}", {"min_calls": 1000}, {"min_calls": "1e3"}),
    ],
)
def test_a_yaml_scalar_the_parsers_disagree_on_is_caught(tmp_path, line, terraform, pyyaml):
    directory = tmp_path / "rules-dir"
    field = line.split(":")[0]
    write_rule(directory, "fixture_root_use", {k: v for k, v in VALID.items() if k != field})
    path = directory / "rules/fixture_root_use.yaml"
    path.write_text(path.read_text() + line + "\n")
    built = terraform_rules(tmp_path / "tf", directory)
    assert built[0][field] == terraform
    assert load_directory(directory)[0][field] == pyyaml
    # The packaging check fails, so CI never validates one reading and ships another.
    assert built != load_directory(directory)


def test_the_loader_rejects_a_string_where_terraform_kept_one(tmp_path):
    rules_json = tmp_path / "rules.json"
    rules_json.write_text(json.dumps([load_directory(FIXTURES)[0] | {"requires_baseline": "n"}]))
    with pytest.raises(detect.DetectionError, match="requires_baseline must be a bool"):
        detect.load_rules(rules_json)


@pytest.mark.parametrize(
    "change,message",
    [
        ({"version": True}, "version must be a int"),
        ({"version": "1"}, "version must be a int"),
        ({"requires_baseline": "no"}, "requires_baseline must be a bool"),
        ({"dedup_fields": "account_id"}, "dedup_fields must be a list"),
        ({"dedup_fields": ["account_id", 1]}, "dedup_fields must be strings"),
        ({"sql_text": None}, "sql_text must be a str"),
    ],
)
def test_loader_rejects_wrongly_typed_fields(tmp_path, change, message):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps([load_directory(FIXTURES)[0] | change]))
    with pytest.raises(detect.DetectionError, match=message):
        detect.load_rules(path)


def test_loader_rejects_duplicate_ids_and_reserved_dedup_fields(tmp_path):
    rule = load_directory(FIXTURES)[0]
    path = tmp_path / "rules.json"
    path.write_text(json.dumps([rule, rule]))
    with pytest.raises(detect.DetectionError, match="duplicate"):
        detect.load_rules(path)
    path.write_text(json.dumps([rule | {"dedup_fields": ["account_id", "anchor_time"]}]))
    with pytest.raises(detect.DetectionError, match="collides"):
        detect.load_rules(path)


def test_repo_rules_load_as_detect_loads_rules_json(tmp_path):
    # Real rules ship from #21 onward; Detect loads whatever detect.tf packages.
    rules = load_directory(ROOT / "detections")
    expected = [
        "brute_force_burst",
        "discovery_burst",
        "guardduty_correlation",
        "impossible_travel",
        "key_used_from_new_place",
        "logging_tampering",
        "root_account_use",
        "unusual_api_call",
    ]
    assert [rule["id"] for rule in rules] == expected
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules))
    assert list(detect.load_rules(path)) == expected


# ---------------------------------------------------------------- rendering

RULE = load_directory(FIXTURES)[0]


def test_golden_rendered_sql_is_deterministic():
    rendered = detect.render(RULE, SLOT, CONFIG)
    assert rendered == detect.render(RULE, SLOT, CONFIG)
    assert rendered == (GOLDEN / "fixture_root_use.sql").read_text()
    assert "$" not in rendered.replace("$path", "")


def test_horizon_context_and_day_bounds():
    rendered = detect.render(RULE, "2026-12-01T00:10:00Z", CONFIG)
    ts = "CAST(TIMESTAMP '{}' AS timestamp(6))".format
    # anchor 2026-11-30 00:10 .. 2026-12-01 00:10; context -5m / +30m.
    assert f"BETWEEN {ts('2026-11-30 00:05:00.000000')} AND {ts('2026-12-01 00:40:00.000000')}" in (
        rendered
    )
    assert f"BETWEEN {ts('2026-11-30 00:10:00.000000')} AND {ts('2026-12-01 00:10:00.000000')}" in (
        rendered
    )
    # Day bounds span the month boundary: 2026-11-30 inclusive to 2026-12-02 exclusive.
    assert (
        f">= {ts('2026-11-30 00:00:00.000000')} AND event_time < {ts('2026-12-02 00:00:00.000000')}"
        in rendered
    )
    longer = detect.render(RULE, SLOT, detect.Config("w", "db", "t", horizon_hours=48))
    assert ts("2026-12-11 14:05:00.000000") in longer
    curated_sql = detect.render(
        RULE
        | {
            "sql_text": (
                "SELECT * FROM $v_authentication JOIN $v_api_activity ON true "
                "JOIN $obs_principal_operation_daily ON true "
                "JOIN $obs_key_location_daily ON true"
            )
        },
        SLOT,
        detect.Config("w", "db", "t", curated_db="curated_db"),
    )
    assert '"curated_db"."v_authentication"' in curated_sql
    assert '"curated_db"."v_api_activity"' in curated_sql
    assert '"curated_db"."obs_principal_operation_daily"' in curated_sql
    assert '"curated_db"."obs_key_location_daily"' in curated_sql


@pytest.mark.parametrize(
    "value,expected",
    [
        (True, "TRUE"),
        (False, "FALSE"),
        (10, "10"),
        (0.5, "0.5"),
        ("o'root", "'o''root'"),
        (["a", 2, True], "ARRAY['a', 2, TRUE]"),
    ],
)
def test_typed_parameter_literals(value, expected):
    assert detect.sql_value(value) == expected


def test_parameter_values_that_cannot_be_rendered_fail():
    for value in [[], None, {"a": 1}]:
        with pytest.raises(detect.DetectionError):
            detect.sql_value(value)


def test_allow_lists_render_typed_empty_and_quoted_arrays():
    assert detect.string_array([]) == "CAST(ARRAY[] AS array(varchar))"
    assert detect.string_array(["a'b"]) == "ARRAY['a''b']"


@pytest.mark.parametrize("sql", ["SELECT $unknown", "SELECT $param_missing", "SELECT $ 1"])
def test_unknown_or_malformed_placeholders_fail(sql):
    with pytest.raises(detect.DetectionError, match="placeholder"):
        detect.render(RULE | {"sql_text": sql}, SLOT, CONFIG)


def test_escaped_dollar_reaches_athena():
    assert detect.render(RULE | {"sql_text": 'SELECT "$$path"'}, SLOT, CONFIG) == 'SELECT "$path"'


# ---------------------------------------------------------------- Detect


class FakeAthena:
    def __init__(self, states=None, results=None):
        self.states = states or {}
        self.results = results or {}
        self.started, self.stopped = [], []

    def start_query_execution(self, **kwargs):
        self.started.append(kwargs)
        return {"QueryExecutionId": f"query-{len(self.started)}"}

    def get_query_execution(self, QueryExecutionId):  # noqa: N803
        sequence = self.states.get(QueryExecutionId, ["SUCCEEDED"])
        state = sequence.pop(0) if len(sequence) > 1 else sequence[0]
        return {"QueryExecution": {"Status": {"State": state}}}

    def stop_query_execution(self, QueryExecutionId):  # noqa: N803
        self.stopped.append(QueryExecutionId)

    def get_paginator(self, name):
        assert name == "get_query_results"
        return SimpleNamespace(paginate=lambda QueryExecutionId: self.results[QueryExecutionId])  # noqa: N803


class Conflict(Exception):
    pass


def as_dynamodb(value):
    """boto3's resource API returns every number as Decimal."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int | float):
        return Decimal(str(value))
    if isinstance(value, dict):
        return {key: as_dynamodb(item) for key, item in value.items()}
    if isinstance(value, list):
        return [as_dynamodb(item) for item in value]
    return value


class Cancelled(Exception):
    def __init__(self, codes):
        super().__init__(codes)
        self.response = {"CancellationReasons": [{"Code": code} for code in codes]}


class FakeTable:
    """DynamoDB table with the conditions Reconcile uses; transactions are atomic."""

    name = "sec-live-state"

    def __init__(self, markers=None, page_size=2):
        self.items = {("STATE", "STATE"): markers or {}}
        self.writes = []
        self.transactions = []
        self.page_size = page_size
        self.before_write = lambda: None  # lets a test interleave another writer
        self.meta = SimpleNamespace(
            client=SimpleNamespace(
                exceptions=SimpleNamespace(
                    ConditionalCheckFailedException=Conflict,
                    TransactionCanceledException=Cancelled,
                ),
                transact_write_items=self.transact_write_items,
            )
        )

    def get_item(self, Key, ConsistentRead):  # noqa: N803
        assert ConsistentRead
        item = self.items.get((Key["PK"], Key["SK"]))
        return {"Item": as_dynamodb(item)} if item is not None else {}

    def query(self, **kwargs):
        assert kwargs["ConsistentRead"]
        assert kwargs["KeyConditionExpression"] == "PK = :pk AND SK BETWEEN :start AND :end"
        values = kwargs["ExpressionAttributeValues"]
        keys = sorted(
            key
            for key in self.items
            if key[0] == values[":pk"] and values[":start"] <= key[1] <= values[":end"]
        )
        if "ExclusiveStartKey" in kwargs:
            after = (kwargs["ExclusiveStartKey"]["PK"], kwargs["ExclusiveStartKey"]["SK"])
            keys = [key for key in keys if key > after]
        page = keys[: self.page_size]
        result = {"Items": [as_dynamodb(self.items[key]) for key in page]}
        if len(keys) > self.page_size:
            result["LastEvaluatedKey"] = {"PK": page[-1][0], "SK": page[-1][1]}
        return result

    def check(self, kind, body):
        """(key, holds, write) for one transaction item."""
        assert body["TableName"] == self.name
        values = body.get("ExpressionAttributeValues", {})
        condition = body["ConditionExpression"]
        if kind == "Put":
            item = body["Item"]
            key = (item["PK"], item["SK"])
            old = self.items.get(key)
            if key[0].endswith("#ID"):
                assert condition == "attribute_not_exists(PK) OR anchor_time = :anchor"
                holds = old is None or old["anchor_time"] == values[":anchor"]
                return key, holds, ("anchor", item)
            assert condition == "attribute_not_exists(PK)"
            return key, old is None, ("put", item)
        key = (body["Key"]["PK"], body["Key"]["SK"])
        old = self.items.get(key)
        if kind == "ConditionCheck":
            assert key == ("STATE", "STATE")
            assert condition == "active_execution = :owner"
            return key, old.get("active_execution") == values[":owner"], None
        assert kind == "Update" and condition == "updated_at = :read"
        holds = old is not None and old["updated_at"] == values[":read"]
        changed = copy.deepcopy(old)
        if holds:
            names = body["ExpressionAttributeNames"]
            for assignment in body["UpdateExpression"].removeprefix("SET ").split(", "):
                name, value = assignment.split(" = ")
                changed[names.get(name, name)] = values[value]
        return key, holds, ("update", changed)

    def transact_write_items(self, TransactItems):  # noqa: N803
        self.before_write()
        checked = [self.check(*next(iter(entry.items()))) for entry in TransactItems]
        assert len({key for key, _, _ in checked}) == len(checked)  # one action per item
        if not all(holds for _, holds, _ in checked):
            raise Cancelled(
                ["None" if holds else "ConditionalCheckFailed" for _, holds, _ in checked]
            )
        self.transactions.append([next(iter(entry)) for entry in TransactItems])
        for key, _, write in checked:
            if write:
                self.writes.append((write[0], key))
                self.items[key] = write[1]


class FakeSNS:
    def __init__(self):
        self.messages = []

    def publish(self, **kwargs):
        self.messages.append(kwargs)


def run_detect(rules, athena=None, state=None, sns=None, remaining=lambda: 300000):
    return detect.detect(
        {"slot": SLOT, "step": "detect"},
        config=CONFIG,
        rules=rules,
        athena=athena or FakeAthena(),
        state=state or FakeTable(),
        sns=sns or FakeSNS(),
        remaining_ms=remaining,
        sleep=lambda _: None,
    )


def rules_with(*names, baseline=()):
    return {name: RULE | {"id": name, "requires_baseline": name in baseline} for name in names}


def test_detect_starts_every_rule_and_waits_for_all():
    athena = FakeAthena(
        states={"query-1": ["RUNNING", "SUCCEEDED"], "query-2": ["QUEUED", "RUNNING", "SUCCEEDED"]}
    )
    rules = rules_with("b_rule", "a_rule")
    result = run_detect(rules, athena=athena)
    assert result == detected(rules, {"a_rule": "query-1", "b_rule": "query-2"})
    assert [call["WorkGroup"] for call in athena.started] == ["sec-live-writer"] * 2
    assert athena.started[0]["QueryString"] == detect.render(RULE | {"id": "a_rule"}, SLOT, CONFIG)
    assert all(
        call["ResultReuseConfiguration"] == {"ResultReuseByAgeConfiguration": {"Enabled": False}}
        for call in athena.started
    )
    json.dumps(result)


def test_detect_with_no_rules_is_a_no_op():
    athena = FakeAthena()
    assert run_detect({}, athena=athena) == detected({}, {})
    assert athena.started == []


@pytest.mark.parametrize("state", ["FAILED", "CANCELLED"])
def test_a_failed_rule_query_fails_detect_and_stops_the_others(state):
    athena = FakeAthena(states={"query-1": [state], "query-2": ["RUNNING"]})
    with pytest.raises(detect.DetectionError, match=f"a_rule: query {state.lower()}"):
        run_detect(rules_with("a_rule", "b_rule"), athena=athena)
    assert athena.stopped == ["query-1", "query-2"]


def test_detect_deadline_stops_running_queries():
    athena = FakeAthena(states={"query-1": ["RUNNING"]})
    with pytest.raises(detect.DetectionError, match="deadline"):
        run_detect(rules_with("a_rule"), athena=athena, remaining=iter([300000, 1000]).__next__)
    assert athena.stopped == ["query-1"]


@pytest.mark.parametrize(
    "markers,ready",
    [
        ({}, False),
        ({"obs_built_through": "2026-12-11"}, False),
        ({"obs_built_through": "2026-12-12"}, True),
        ({"obs_built_through": "2026-12-13"}, True),
        ({"obs_built_through": "2026-12-13T05:00:00Z"}, False),
        ({"obs_built_through": "not-a-date"}, False),
        ({"obs_built_through": "2026-13-45"}, False),
        ({"obs_built_through": 20261213}, False),
    ],
)
def test_baseline_gating(markers, ready):
    sns, athena = FakeSNS(), FakeAthena()
    result = run_detect(
        rules_with("plain_rule", "baseline_rule", baseline=["baseline_rule"]),
        athena=athena,
        state=FakeTable(markers),
        sns=sns,
    )
    if ready:
        assert result["skipped"] == [] and len(result["queries"]) == 2
        assert sns.messages == []
    else:
        assert result["queries"] == {"plain_rule": "query-1"}
        assert result["skipped"] == ["baseline_rule"]
        assert len(sns.messages) == 1
        message = json.loads(sns.messages[0]["Message"])
        assert message == {"type": "baseline_gated", "slot": SLOT, "rules": ["baseline_rule"]}
        assert sns.messages[0]["TopicArn"] == "topic"


def test_no_baseline_rule_means_no_marker_read():
    state = FakeTable()
    state.get_item = None  # would raise if called
    run_detect(rules_with("plain_rule"), state=state)


# ---------------------------------------------------------------- Reconcile

HEADER = [
    "occurrence_key",
    "anchor_time",
    "account_id",
    "principal_key",
    "severity",
    "condition_event_time",
    "condition_staged_at",
    "evidence_event_uids",
    "event_count",
    "geo_version",
]


def row(key, anchor="2026-12-13 10:00:00.000000", severity="high", evidence=None, count="1"):
    evidence = [key] if evidence is None else evidence
    return [
        key,
        anchor,
        "111111111111",
        "root:111111111111",
        severity,
        anchor,
        "2026-12-13 10:03:00.000000",
        json.dumps(evidence),
        count,
        None,
    ]


def pages(rows, header=HEADER, size=2):
    """Athena pages: the first page's first row repeats the header."""
    cells = [[{"VarCharValue": name} for name in header]] + [
        [{} if value is None else {"VarCharValue": value} for value in values] for values in rows
    ]
    chunks = [cells[index : index + size] for index in range(0, len(cells), size)] or [[]]
    metadata = {"ColumnInfo": [{"Name": name} for name in header]}
    return [
        {"ResultSet": {"ResultSetMetadata": metadata, "Rows": [{"Data": data} for data in chunk]}}
        for chunk in chunks
    ]


class Clock:
    def __init__(self):
        self.now = parse_time("2026-12-13T14:06:00Z")

    def __call__(self):
        self.now += timedelta(seconds=1)
        return self.now


def detected(rules, queries, config=CONFIG):
    return {
        "queries": queries,
        "skipped": [],
        "evaluation_digest": detect.evaluation_digest(rules, config),
    }


def claimed(state, owner=ARN):
    """The cycle claim Guard holds for the running execution."""
    state.items[("STATE", "STATE")]["active_execution"] = owner
    return state


def run_reconcile(state, rows, rule=RULE, slot=SLOT, header=HEADER, clock=None):
    athena = FakeAthena(results={"query-1": pages(rows, header)})
    rules = {rule["id"]: rule}
    state.items[("STATE", "STATE")].setdefault("active_execution", ARN)
    return detect.reconcile(
        {"slot": slot, "execution_arn": ARN, "detect": detected(rules, {rule["id"]: "query-1"})},
        config=CONFIG,
        rules=rules,
        athena=athena,
        state=state,
        now=clock or Clock(),
    )


def occurrences(state):
    return {
        key: item
        for key, item in state.items.items()
        if key[0] != "STATE" and not key[0].endswith("#ID")
    }


def anchor_records(state):
    return {
        key[1]: item["anchor_time"] for key, item in state.items.items() if key[0].endswith("#ID")
    }


def test_reconcile_transactions_are_serialized_once_at_the_sdk_boundary():
    table = boto3.resource(
        "dynamodb",
        region_name="us-east-1",
        aws_access_key_id="x",
        aws_secret_access_key="x",  # noqa: S106 -- offline Stubber credentials
    ).Table("sec-live-state")
    client = table.meta.client
    requests = []

    def capture(model, params, **kwargs):
        if model.name == "TransactWriteItems":
            requests.append(json.loads(params["body"]))

    rules = {RULE["id"]: RULE}
    event = {
        "slot": SLOT,
        "execution_arn": ARN,
        "detect": detected(rules, {RULE["id"]: "query-1"}),
    }
    clock = Clock()
    with Stubber(client) as stubber:
        # Stubber stops before network I/O. Inspect the serialized request body
        # before its before-call handler returns the queued response; expected_params
        # alone would inspect native values before boto3's serialization hooks.
        client.meta.events.register_first("before-call.*.*", capture)
        stubber.add_response("get_item", {"Item": {"active_execution": {"S": ARN}}})
        stubber.add_response("query", {"Items": []})
        stubber.add_response("get_item", {})
        stubber.add_response("transact_write_items", {})
        result = detect.reconcile(
            event,
            config=CONFIG,
            rules=rules,
            athena=FakeAthena(results={"query-1": pages([row("evt-1")])}),
            state=table,
            now=clock,
        )
        assert result["rules"][RULE["id"]]["created"] == 1
        created = requests[0]["TransactItems"][2]["Put"]["Item"]
        assert created["event_count"] == {"N": "1"}
        assert created["geo_version"] == {"NULL": True}
        assert created["dedup_values"] == {
            "M": {
                "account_id": {"S": "111111111111"},
                "principal_key": {"S": "root:111111111111"},
            }
        }
        assert created["evidence_event_uids"] == {"L": [{"S": "evt-1"}]}

        stubber.add_response("get_item", {"Item": {"active_execution": {"S": ARN}}})
        stubber.add_response("query", {"Items": [copy.deepcopy(created)]})
        stubber.add_response("transact_write_items", {})
        result = detect.reconcile(
            event,
            config=CONFIG,
            rules=rules,
            athena=FakeAthena(results={"query-1": pages([row("evt-1", count="2")])}),
            state=table,
            now=clock,
        )
        assert result["rules"][RULE["id"]]["updated"] == 1
        stubber.assert_no_pending_responses()

    assert len(requests) == 2
    for request in requests:
        fence = request["TransactItems"][0]["ConditionCheck"]
        assert fence["Key"] == {"PK": {"S": "STATE"}, "SK": {"S": "STATE"}}
        assert fence["ExpressionAttributeValues"] == {":owner": {"S": ARN}}
    update = requests[1]["TransactItems"][1]["Update"]
    assert update["Key"] == {"PK": created["PK"], "SK": created["SK"]}
    assert update["ExpressionAttributeNames"]["#a0"] == "event_count"
    assert update["ExpressionAttributeValues"][":v0"] == {"N": "2"}
    assert update["ExpressionAttributeValues"][":read"] == created["updated_at"]


def test_known_answer_hashes():
    occurrence_id = hashlib.sha256(b'["fixture_root_use",1,"evt-1"]').hexdigest()
    dedup_key = hashlib.sha256(
        b'["fixture_root_use",["111111111111","root:111111111111"]]'
    ).hexdigest()
    state = FakeTable()
    run_reconcile(state, [row("evt-1")])
    (item,) = occurrences(state).values()
    assert item["occurrence_id"] == occurrence_id
    assert item["dedup_key"] == dedup_key
    assert item["SK"] == f"2026-12-13T10:00:00.000000Z#{occurrence_id}"
    assert item["PK"] == "OCC#fixture_root_use"


def test_new_occurrence_is_created_with_the_full_item():
    state = FakeTable()
    result = run_reconcile(state, [row("evt-1", evidence=["a", "b"], count="7")])
    assert result == {
        "rules": {"fixture_root_use": {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}}
    }
    (item,) = occurrences(state).values()
    assert item | {"occurrence_id": "-", "dedup_key": "-", "SK": "-"} == {
        "PK": "OCC#fixture_root_use",
        "SK": "-",
        "rule_id": "fixture_root_use",
        "occurrence_id": "-",
        "status": "active",
        "rule_version": 1,
        "occurrence_key": "evt-1",
        "dedup_key": "-",
        "dedup_values": {"account_id": "111111111111", "principal_key": "root:111111111111"},
        "severity": "high",
        "anchor_time": "2026-12-13T10:00:00.000000Z",
        "condition_event_time": "2026-12-13T10:00:00.000000Z",
        "condition_staged_at": "2026-12-13T10:03:00.000000Z",
        "evidence_event_uids": ["a", "b"],
        "event_count": 7,
        "geo_version": None,
        "created_at": "2026-12-13T14:06:01.000000Z",
        "updated_at": "2026-12-13T14:06:01.000000Z",
        "last_produced_slot": SLOT,
        "assign_pending": "1",
        "project_pending": "1",
    }


@pytest.mark.parametrize("flag", ["assign_pending", "project_pending"])
def test_every_occurrence_write_flags_it_for_assign_alerts_and_project(flag):
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1"), row("evt-2")], clock=clock)
    assert anchor_records(state)  # anchor records are not occurrences: never flagged
    assert all(flag not in item for key, item in state.items.items() if key[0].endswith("#ID"))
    for item in occurrences(state).values():
        del item[flag]  # as AssignAlerts / Project leave them
    run_reconcile(state, [row("evt-1")], clock=clock)  # evt-2 retracted
    run_reconcile(state, [row("evt-1", severity="critical")], clock=clock)  # evt-1 updated
    assert {item["occurrence_key"]: item.get(flag) for item in occurrences(state).values()} == {
        "evt-1": "1",
        "evt-2": "1",
    }
    for item in occurrences(state).values():
        del item[flag]
    run_reconcile(state, [row("evt-1", severity="critical")], clock=clock)  # unchanged
    assert all(flag not in item for item in occurrences(state).values())


def test_identical_rerun_writes_nothing():
    state, clock = FakeTable(), Clock()
    rows = [row(f"evt-{index}") for index in range(5)]  # more than one query page
    run_reconcile(state, rows, clock=clock)
    before, writes = copy.deepcopy(state.items), len(state.writes)
    result = run_reconcile(state, rows, clock=clock)
    assert result["rules"]["fixture_root_use"] == {
        "created": 0,
        "updated": 0,
        "retracted": 0,
        "unchanged": 5,
    }
    assert len(state.writes) == writes and state.items == before


@pytest.mark.parametrize(
    "change",
    [
        {"severity": "critical"},
        {"evidence": ["evt-1", "evt-2"]},
        {"count": "2"},
    ],
)
def test_changed_content_is_updated_once(change):
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    (key,) = occurrences(state)
    created = copy.deepcopy(state.items[key])
    for _ in range(2):  # the second pass proves the update itself is idempotent
        run_reconcile(state, [row("evt-1", **change)], clock=clock)
    assert [write[0] for write in state.writes] == ["anchor", "put", "update"]
    item = state.items[key]
    assert item["updated_at"] > created["updated_at"]
    assert item["created_at"] == created["created_at"]


def test_an_update_stamps_after_a_stored_updated_at_from_a_faster_clock():
    """#20: the projection lets only a later updated_at win."""
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    (key,) = occurrences(state)
    state.items[key]["updated_at"] = "2099-01-01T00:00:00.000000Z"
    run_reconcile(state, [row("evt-1", severity="critical")], clock=clock)
    assert state.items[key]["updated_at"] == "2099-01-01T00:00:00.000001Z"


def test_not_produced_is_retracted_and_reactivated_when_produced_again():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1"), row("evt-2")], clock=clock)
    for _ in range(2):
        result = run_reconcile(state, [row("evt-1")], clock=clock)
    assert result["rules"]["fixture_root_use"]["retracted"] == 0  # already retracted
    statuses = {item["occurrence_key"]: item["status"] for item in occurrences(state).values()}
    assert statuses == {"evt-1": "active", "evt-2": "retracted"}
    run_reconcile(state, [row("evt-1"), row("evt-2")], clock=clock)
    statuses = {item["occurrence_key"]: item["status"] for item in occurrences(state).values()}
    assert statuses == {"evt-1": "active", "evt-2": "active"}
    assert [write[0] for write in state.writes] == [
        *["anchor", "put"] * 2,
        "update",
        "update",
    ]


def test_retraction_is_limited_to_the_horizon():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("old", anchor="2026-12-12 14:05:00.000000")], clock=clock)
    # A day later the old anchor is outside [slot - 24h, slot]: it is kept as is.
    run_reconcile(state, [], slot="2026-12-13T14:10:00Z", clock=clock)
    (item,) = occurrences(state).values()
    assert item["status"] == "active"


def test_version_bump_retracts_old_and_creates_new_with_the_same_dedup_key():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    run_reconcile(state, [row("evt-1")], rule=RULE | {"version": 2}, clock=clock)
    items = sorted(occurrences(state).values(), key=lambda item: item["rule_version"])
    assert [(item["rule_version"], item["status"]) for item in items] == [
        (1, "retracted"),
        (2, "active"),
    ]
    assert items[0]["dedup_key"] == items[1]["dedup_key"]
    assert items[0]["occurrence_id"] != items[1]["occurrence_id"]


def test_existing_alert_id_and_created_at_are_preserved():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    (key,) = occurrences(state)
    state.items[key]["alert_id"] = "alert-1"  # written by AssignAlerts (#19)
    run_reconcile(state, [row("evt-1", severity="critical")], clock=clock)
    run_reconcile(state, [], clock=clock)
    assert state.items[key]["alert_id"] == "alert-1"
    assert state.items[key]["status"] == "retracted"


def test_evidence_is_capped_at_fifty():
    state = FakeTable()
    run_reconcile(state, [row("evt-1", evidence=[f"e{index}" for index in range(60)])])
    (item,) = occurrences(state).values()
    assert item["evidence_event_uids"] == [f"e{index}" for index in range(50)]


@pytest.mark.parametrize(
    "rows,header,message",
    [
        ([row("evt-1", anchor="2026-12-12 14:04:59.999999")], HEADER, "outside the horizon"),
        ([row("evt-1", anchor="2026-12-13 14:05:00.000001")], HEADER, "outside the horizon"),
        ([row("evt-1")], [*HEADER[:2], "principal_key", "account_id", *HEADER[4:]], "contract"),
        ([row("evt-1")[:-1]], HEADER[:-1], "contract"),
        ([row("evt-1"), row("evt-1")], HEADER, "duplicate occurrence_key"),
        ([row("evt-1", severity="severe")], HEADER, "bad severity"),
        ([row("evt-1", count="x")], HEADER, "encoding"),
        ([row("evt-1")[:7] + ["not json"] + row("evt-1")[8:]], HEADER, "encoding"),
        ([row("evt-1")[:7] + ["[1]"] + row("evt-1")[8:]], HEADER, "string array"),
        ([[None] + row("evt-1")[1:]], HEADER, "occurrence_key is null"),
        ([row("evt-1")[:2] + [None] + row("evt-1")[3:]], HEADER, "account_id is null"),
        ([row("evt-1")[:2] + [""] + row("evt-1")[3:]], HEADER, "account_id is null"),
    ],
)
def test_contract_violations_fail_without_writes(rows, header, message):
    state = FakeTable()
    with pytest.raises(detect.DetectionError, match=message):
        run_reconcile(state, rows, header=header)
    assert state.writes == []


def test_horizon_bounds_are_inclusive():
    state = FakeTable()
    run_reconcile(
        state,
        [
            row("start", anchor="2026-12-12 14:05:00.000000"),
            row("end", anchor="2026-12-13 14:05:00.000000"),
        ],
    )
    assert len(occurrences(state)) == 2


def test_athena_timestamp_with_zone_suffix_is_accepted():
    state = FakeTable()
    run_reconcile(state, [row("evt-1", anchor="2026-12-13 10:00:00.000 UTC")])
    (item,) = occurrences(state).values()
    assert item["anchor_time"] == "2026-12-13T10:00:00.000000Z"


def test_a_concurrent_writer_fails_the_step():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    (key,) = occurrences(state)

    def elsewhere():
        state.items[key]["updated_at"] = "changed-elsewhere"

    state.before_write = elsewhere
    with pytest.raises(Cancelled):
        run_reconcile(state, [row("evt-1", severity="critical")], clock=clock)
    assert state.items[key]["severity"] == "high"


def test_every_write_is_fenced_on_the_cycle_claim():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1"), row("evt-2")], clock=clock)
    run_reconcile(state, [row("evt-1", severity="critical")], clock=clock)  # update + retract
    assert state.transactions == [
        ["ConditionCheck", "Put", "Put"],
        ["ConditionCheck", "Put", "Put"],
        ["ConditionCheck", "Update"],
        ["ConditionCheck", "Update"],
    ]


def test_a_claim_lost_mid_step_stops_the_remaining_writes():
    """Execution aborted after the early check while its Lambda keeps running."""
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1"), row("evt-2")], clock=clock)
    before, writes = copy.deepcopy(state.items), len(state.writes)
    lost = iter([False, True])  # the claim moves to a newer cycle after the first write

    def takeover():
        if next(lost):
            state.items[("STATE", "STATE")]["active_execution"] = ARN.replace("1405Z", "1410Z")

    state.before_write = takeover
    rows = [row("evt-1", severity="critical"), row("evt-2", severity="critical")]
    with pytest.raises(detect.DetectionError, match="superseded"):
        run_reconcile(state, rows, clock=clock)
    assert len(state.writes) == writes + 1  # only the write made while it held the claim
    changed = [key for key in occurrences(state) if state.items[key] != before[key]]
    assert len(changed) == 1


def test_results_for_unknown_rules_fail():
    with pytest.raises(detect.DetectionError, match="unknown rules"):
        detect.reconcile(
            {"slot": SLOT, "execution_arn": ARN, "detect": detected({}, {"gone": "query-1"})},
            config=CONFIG,
            rules={},
            athena=FakeAthena(),
            state=claimed(FakeTable()),
            now=Clock(),
        )


def reconcile_event(digest):
    detect_result = {"queries": {RULE["id"]: "query-1"}, "skipped": []}
    if digest is not None:
        detect_result["evaluation_digest"] = digest
    return {"slot": SLOT, "execution_arn": ARN, "detect": detect_result}


@pytest.mark.parametrize(
    "digest",
    [
        None,
        detect.evaluation_digest({RULE["id"]: RULE | {"version": 2}}, CONFIG),
        detect.evaluation_digest({}, CONFIG),
        # A deploy changed the horizon between Detect and Reconcile.
        detect.evaluation_digest({RULE["id"]: RULE}, replace(CONFIG, horizon_hours=48)),
    ],
)
def test_an_evaluation_changed_since_detect_fails_before_reading(digest):
    state = claimed(FakeTable())
    with pytest.raises(detect.DetectionError, match="changed between Detect and Reconcile"):
        detect.reconcile(
            reconcile_event(digest),
            config=CONFIG,
            rules={RULE["id"]: RULE},
            athena=FakeAthena(),
            state=state,
            now=Clock(),
        )
    assert state.writes == []


def test_evaluation_digest_covers_rules_horizon_and_database():
    rules = {RULE["id"]: RULE}
    base = detect.evaluation_digest(rules, CONFIG)
    assert base == detect.evaluation_digest({RULE["id"]: copy.deepcopy(RULE)}, CONFIG)
    # The workgroup and ops topic do not change what was evaluated.
    assert base == detect.evaluation_digest(
        rules, replace(CONFIG, workgroup="w", ops_topic_arn="t")
    )
    for changed in [
        detect.evaluation_digest({RULE["id"]: RULE | {"sql_text": RULE["sql_text"] + " "}}, CONFIG),
        detect.evaluation_digest({RULE["id"]: RULE | {"params": {"extra": 1}}}, CONFIG),
        detect.evaluation_digest(rules, replace(CONFIG, horizon_hours=25)),
        detect.evaluation_digest(rules, replace(CONFIG, staged_db="other")),
        detect.evaluation_digest(rules, replace(CONFIG, curated_db="other_curated")),
    ]:
        assert changed != base


@pytest.mark.parametrize("owner", [None, ARN.replace("1405Z", "1410Z")])
def test_a_superseded_execution_writes_nothing(owner):
    """A failed execution redriven after a later Guard took over its claim."""
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    state.items[("STATE", "STATE")]["active_execution"] = owner
    before, writes = copy.deepcopy(state.items), len(state.writes)
    with pytest.raises(detect.DetectionError, match="superseded"):
        run_reconcile(state, [row("evt-1", severity="critical"), row("evt-2")], clock=clock)
    with pytest.raises(detect.DetectionError, match="superseded"):
        run_reconcile(state, [], clock=clock)  # would retract evt-1
    assert len(state.writes) == writes and state.items == before


@pytest.mark.parametrize("column,value", [(2, "222222222222"), (3, "root:222222222222")])
def test_changed_dedup_values_for_an_existing_occurrence_fail_without_writes(column, value):
    """Dedup values decide the occurrence's alert (#19), so they are fixed per
    occurrence_key like the anchor (Codex ALERT-103)."""
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    before, writes = copy.deepcopy(state.items), len(state.writes)
    changed = row("evt-1")
    changed[column] = value
    with pytest.raises(detect.DetectionError, match="dedup values changed"):
        run_reconcile(state, [row("evt-0"), changed], clock=clock)
    assert len(state.writes) == writes and state.items == before


def test_a_changed_anchor_for_an_existing_occurrence_fails_without_writes():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    before, writes = copy.deepcopy(state.items), len(state.writes)
    # evt-0 is new and would be created; the batch must still write nothing.
    rows = [row("evt-0"), row("evt-1", anchor="2026-12-13 11:00:00.000000")]
    with pytest.raises(detect.DetectionError, match="anchor_time changed"):
        run_reconcile(state, rows, clock=clock)
    assert len(state.writes) == writes and state.items == before


def test_a_changed_anchor_is_caught_when_the_old_anchor_left_the_horizon():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1", anchor="2026-12-12 14:05:00.000000")], clock=clock)
    before, writes = copy.deepcopy(state.items), len(state.writes)
    # At 14:10 the stored anchor (12th 14:05) is outside [12th 14:10, 13th 14:10].
    rows = [row("evt-1", anchor="2026-12-12 14:10:00.000000")]
    with pytest.raises(detect.DetectionError, match="anchor_time changed"):
        run_reconcile(state, rows, slot="2026-12-13T14:10:00Z", clock=clock)
    assert len(state.writes) == writes and state.items == before


def test_each_occurrence_records_its_anchor_once():
    state, clock = FakeTable(), Clock()
    for _ in range(2):
        run_reconcile(state, [row("evt-1"), row("evt-2")], clock=clock)
    ids = {item["occurrence_id"]: item["anchor_time"] for item in occurrences(state).values()}
    assert anchor_records(state) == ids
    assert [write[0] for write in state.writes] == ["anchor", "put"] * 2


def test_an_anchor_record_with_the_same_anchor_does_not_block_a_create():
    state, clock = FakeTable(), Clock()
    run_reconcile(state, [row("evt-1")], clock=clock)
    (key,) = occurrences(state)
    del state.items[key]  # e.g. an item removed by hand; its anchor record remains
    result = run_reconcile(state, [row("evt-1")], clock=clock)
    assert result["rules"]["fixture_root_use"]["created"] == 1
    assert len(occurrences(state)) == 1


def test_reconcile_result_is_json():
    json.dumps(run_reconcile(FakeTable(), [row("evt-1")]))


# ---------------------------------------------------------------- handler


def test_handler_rejects_unknown_steps():
    for event in [None, {}, {"step": "guard"}]:
        with pytest.raises(ValueError, match="detect or reconcile"):
            detect.lambda_handler(event, None)


def test_duration_parsing():
    assert detect.duration("90s") == timedelta(seconds=90)
    assert detect.duration("5m") == timedelta(minutes=5)
    assert detect.duration("2h") == timedelta(hours=2)
    assert detect.duration("1d") == timedelta(days=1)
    for bad in ["5", "m", "5w", 5]:
        with pytest.raises(detect.DetectionError):
            detect.duration(bad)


def test_fixture_paths_are_test_only():
    assert not list(Path(ROOT / "detections/rules").glob("fixture_*"))


def test_optional_baseline_confidence_contract(tmp_path):
    base_rule = load_directory(FIXTURES)[0]
    baseline_rule = base_rule | {"id": "fixture_baseline", "requires_baseline": True}
    base_header = detect.expected_columns(baseline_rule)
    ext_header = [*base_header, "baseline_confidence"]
    assert detect.accepted_headers(base_rule) == (detect.expected_columns(base_rule),)
    assert detect.accepted_headers(baseline_rule) == (base_header, ext_header)

    # baseline_confidence is reserved and rejected in dedup_fields.
    bad_path = tmp_path / "rules.json"
    bad_path.write_text(
        json.dumps([baseline_rule | {"dedup_fields": ["account_id", "baseline_confidence"]}])
    )
    with pytest.raises(detect.DetectionError, match="collides"):
        detect.load_rules(bad_path)

    anchor_start, anchor_end = detect.horizon(SLOT, CONFIG)
    # Non-baseline rule rejects trailing baseline_confidence header.
    with pytest.raises(detect.DetectionError, match="result columns"):
        detect.reconcile_rule(
            base_rule,
            [*detect.expected_columns(base_rule), "baseline_confidence"],
            [],
            slot=SLOT,
            execution_arn=ARN,
            config=CONFIG,
            state=FakeTable(),
            now=Clock(),
        )

    # Invalid baseline_confidence value fails validation.
    with pytest.raises(detect.DetectionError, match="bad baseline_confidence"):
        detect.occurrence(
            baseline_rule,
            ext_header,
            [*row("evt-1"), "medium"],
            anchor_start,
            anchor_end,
        )

    # Valid baseline_confidence persists and updates cleanly in reconcile_rule.
    state, clock = FakeTable({"active_execution": ARN}), Clock()
    res1 = detect.reconcile_rule(
        baseline_rule,
        ext_header,
        [[*row("evt-1", severity="low"), "low"]],
        slot=SLOT,
        execution_arn=ARN,
        config=CONFIG,
        state=state,
        now=clock,
    )
    assert res1 == {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}
    (stored_item,) = occurrences(state).values()
    assert stored_item["baseline_confidence"] == "low"

    res2 = detect.reconcile_rule(
        baseline_rule,
        ext_header,
        [[*row("evt-1", severity="medium"), "high"]],
        slot=SLOT,
        execution_arn=ARN,
        config=CONFIG,
        state=state,
        now=clock,
    )
    assert res2 == {"created": 0, "updated": 1, "retracted": 0, "unchanged": 0}
    (stored_after,) = occurrences(state).values()
    assert stored_after["baseline_confidence"] == "high"
    assert stored_after["severity"] == "medium"
