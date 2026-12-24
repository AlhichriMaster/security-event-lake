"""Generate local Grafana reader settings from the selected Terraform deployment."""

import os
import re
import subprocess
import sys
from pathlib import Path

from tools.dbt_daily import ROOT, terraform_outputs

DEFAULT_OUT = ROOT / "dashboards/grafana/.env"


def write_config(env: str, out: Path, profile: str = "", *, run=subprocess.run) -> None:
    outputs = terraform_outputs(env, run=run)
    platform = outputs["platform"]
    short = env.removeprefix("security-")
    settings = {
        "AWS_REGION": "us-east-1",
        "SEC_LAKE_ATHENA_WORKGROUP": platform["reader_workgroup"],
        "SEC_LAKE_OUTPUT_LOCATION": f"s3://{platform['platform_bucket']}/athena-results/reader/",
        "SEC_LAKE_CURATED_DB": f"sec_{short}_curated",
        "SEC_LAKE_STAGED_DB": outputs["staged_database_name"],
        "SEC_LAKE_OPS_DB": platform["ops_database"],
    }
    if profile:
        settings["AWS_PROFILE"] = profile
    if any(not re.fullmatch(r"[\w./:@+=,-]+", value) for value in settings.values()):
        raise ValueError("Invalid Compose environment value")
    out.write_text("".join(f"{key}={value}\n" for key, value in settings.items()))


def main() -> int:
    try:
        write_config(
            os.environ.get("ENV", ""),
            Path(os.environ.get("OUT") or DEFAULT_OUT),
            os.environ.get("PROFILE") or os.environ.get("AWS_PROFILE", ""),
        )
    except Exception as exc:
        print(f"grafana-config failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
