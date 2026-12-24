"""Offline checks for the provisioned Athena dashboard and local config writer."""

import json
import re
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
import sqlglot
import yaml
from sqlglot.optimizer.qualify import qualify

from tools import grafana_config

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "dashboards/grafana"
DS = {"type": "grafana-athena-datasource", "uid": "sec-lake-athena"}
DASH = json.loads((BASE / "dashboards/security-event-lake.json").read_text())
PANELS = {
    "Open Alerts": "table",
    "Principal Timeline": "table",
    "Login Map": "geomap",
    "Detection Latency": "timeseries",
    "Pipeline Health": "timeseries",
}
DEFAULTS = {
    "curated_db": "sec_live_curated",
    "staged_db": "sec_live_staged",
    "ops_db": "sec_live_ops",
    "principal": "All",
}


def test_local_compose():
    service = yaml.safe_load((BASE / "docker-compose.yml").read_text())["services"]["grafana"]
    assert service["image"] == "grafana/grafana:11.4.0"
    assert service["ports"] == ["127.0.0.1:3000:3000"]
    assert service["env_file"] == [{"path": ".env", "required": False}]
    assert set(service["volumes"]) == {
        "./provisioning:/etc/grafana/provisioning:ro",
        "./dashboards:/var/lib/grafana/dashboards:ro",
        "${HOME}/.aws:/usr/share/grafana/.aws:ro",
    }
    assert service["environment"]["GF_INSTALL_PLUGINS"] == DS["type"]
    assert set(service["environment"]) == {
        "GF_INSTALL_PLUGINS",
        "AWS_REGION",
        "AWS_PROFILE",
        "SEC_LAKE_ATHENA_WORKGROUP",
        "SEC_LAKE_OUTPUT_LOCATION",
        "SEC_LAKE_CURATED_DB",
        "SEC_LAKE_STAGED_DB",
        "SEC_LAKE_OPS_DB",
    }


def test_provisioning():
    config = BASE / "provisioning"
    (source,) = yaml.safe_load((config / "datasources/athena.yaml").read_text())["datasources"]
    assert DS.items() <= source.items()
    assert source["jsonData"] == {
        "authType": "default",
        "profile": "${AWS_PROFILE}",
        "defaultRegion": "${AWS_REGION}",
        "catalog": "AwsDataCatalog",
        "database": "${SEC_LAKE_CURATED_DB}",
        "workgroup": "${SEC_LAKE_ATHENA_WORKGROUP}",
        "outputLocation": "${SEC_LAKE_OUTPUT_LOCATION}",
    }
    (provider,) = yaml.safe_load((config / "dashboards/security-lake.yaml").read_text())[
        "providers"
    ]
    assert provider["type"] == "file"
    assert provider["options"]["path"] == "/var/lib/grafana/dashboards"


def test_five_panels():
    assert DASH["uid"] == "security-event-lake"
    assert DASH["title"] == "Security Event Lake"
    assert DASH["schemaVersion"] == 39
    assert len(DASH["panels"]) == 5
    assert {p["title"]: p["type"] for p in DASH["panels"]} == PANELS
    assert {v["name"]: v["current"]["value"] for v in DASH["templating"]["list"]} == DEFAULTS


def query_schema():
    projections = json.loads((ROOT / "pipeline/projection.json").read_text())
    curated = {
        table: {col["name"]: "unknown" for col in spec["columns"]}
        for table, spec in projections.items()
    }
    dictionary = (ROOT / "docs/data-dictionary.md").read_text()
    for table in ("authentication", "api_activity"):
        section = dictionary.split(f"## {table}\n")[1].split("\n## ")[0]
        columns = re.findall(r"^\| `(\w+)` \|", section, re.M)
        view = (ROOT / f"transform/models/v_{table}.sql").read_text()
        columns.extend(re.findall(r"g_(?:city|asn)\.(\w+)", view))
        curated[f"v_{table}"] = dict.fromkeys(columns, "unknown")
    catalog = (ROOT / "infra/modules/platform/catalog.tf").read_text()
    audit = dict.fromkeys(re.findall(r'name\s*=\s*"(\w+)"', catalog), "unknown")
    return {"sec_live_curated": curated, "sec_live_ops": {"run_log": audit}}


@pytest.mark.parametrize("panel", DASH["panels"], ids=lambda p: p["title"])
def test_athena_sql(panel):
    (target,) = panel["targets"]
    assert panel["datasource"] == target["datasource"] == DS
    assert target["format"] == (0 if panel["type"] == "timeseries" else 1)
    sql = target["rawSQL"]
    assert "${principal}" not in sql
    if panel["title"] == "Principal Timeline":
        assert "(${principal:sqlstring} = 'All' OR principal_key = ${principal:sqlstring})" in sql
    sql = sql.replace("${principal:sqlstring}", "'O''Brien'")
    for key, value in DEFAULTS.items():
        sql = sql.replace("${" + key + "}", value)
    sql, count = re.subn(
        r"\$__timeFilter\(([\w.]+)\)",
        r"\1 BETWEEN TIMESTAMP '2026-12-23 00:00:00' AND TIMESTAMP '2026-12-24 00:00:00'",
        sql,
    )
    assert bool(count) == (panel["title"] != "Open Alerts")
    assert "$" not in sql
    expression = sqlglot.parse_one(sql, read="trino")
    qualify(expression, dialect="trino", schema=query_schema(), infer_schema=False)


@pytest.mark.parametrize("short,profile", [("live", "lake-reader"), ("replay", "")])
def test_write_config(tmp_path, short, profile):
    outputs = {
        "platform": {
            "value": {
                "reader_workgroup": "example-reader",
                "platform_bucket": "example",
                "ops_database": "audit",
                "kms_key_arn": "private",
            }
        },
        "staged_database_name": {"value": "staging"},
    }
    run = Mock(return_value=Mock(stdout=json.dumps(outputs)))
    out = tmp_path / ".env"
    grafana_config.write_config(f"security-{short}", out, profile, run=run)
    run.assert_called_once_with(
        ["terraform", f"-chdir={ROOT}/infra/envs/security-{short}", "output", "-json"],
        check=True,
        capture_output=True,
        text=True,
    )
    expected = {
        "AWS_REGION": "us-east-1",
        "SEC_LAKE_ATHENA_WORKGROUP": "example-reader",
        "SEC_LAKE_OUTPUT_LOCATION": "s3://example/athena-results/reader/",
        "SEC_LAKE_CURATED_DB": f"sec_{short}_curated",
        "SEC_LAKE_STAGED_DB": "staging",
        "SEC_LAKE_OPS_DB": "audit",
    }
    if profile:
        expected["AWS_PROFILE"] = profile
    assert dict(line.split("=", 1) for line in out.read_text().splitlines()) == expected


def test_detection_latency_filters():
    panel = next(p for p in DASH["panels"] if p["title"] == "Detection Latency")
    ranked, outer = panel["targets"][0]["rawSQL"].rsplit("WHERE", 1)
    assert "a.status <> 'withdrawn'" in ranked
    assert "d.condition_staged_at <= a.notified_at" in outer


def test_config_failure(monkeypatch, capsys):
    monkeypatch.setattr(
        grafana_config, "terraform_outputs", Mock(side_effect=ValueError("sensitive output"))
    )
    assert grafana_config.main() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "grafana-config failed: ValueError\n"


def test_no_dashboard_credentials():
    assert "dashboards/grafana/.env" in (ROOT / ".gitignore").read_text().splitlines()
    tracked = subprocess.check_output(  # noqa: S603
        ["git", "ls-files", "--", "dashboards/grafana/.env"],  # noqa: S607
        cwd=ROOT,
    )
    assert not tracked
    for path in BASE.rglob("*"):
        if path.is_file() and path.name != ".env":
            assert not re.search(
                r"\d{12}|arn:aws[:]|s3://[a-z0-9]|sec-(live|replay)-\w+-[a-f0-9]{8}|"
                r"AKIA[A-Z0-9]{16}|AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN)|secureJsonData",
                path.read_text(),
            ), path
