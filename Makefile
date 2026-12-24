SHELL := /bin/bash
TF_ENVS := management security-live security-replay sandbox
ENV ?=

.PHONY: help bootstrap-state init plan apply fmt fmt-check validate tflint lint test check readiness measure evaluate-live iam-snapshot dim-principal geoip-refresh geo-enrichment synthetic-logins

help:
	@echo "make maintain ENV=<security-live|security-replay> [OWNER=all|cycle|dbt]  run owner maintenance"
	@echo "make maintain-measure ENV=<env> [OWNER=all] [OUT=…] [MARKDOWN=1] [FORCE_OPTIMIZE=1]  compare Iceberg files and reader queries"
	@echo "make bootstrap-state        create the Terraform state bucket (local state, once)"
	@echo "make init ENV=<env>         terraform init with infra/envs/<env>/backend.hcl"
	@echo "make plan ENV=<env>         terraform plan for one environment"
	@echo "make apply ENV=<env>        terraform apply for one environment (asks for approval)"
	@echo "make merge ENV=<security-live|security-replay> [START=… END=…]  invoke staging merge"
	@echo "make cycle ENV=<security-live|security-replay>  invoke a manual cycle through the starter"
	@echo "make alert-close ENV=<security-live|security-replay> ID=… REASON=fp|<word>  close an alert"
	@echo "make alert-ack ENV=<security-live|security-replay> ID=…  acknowledge an alert"
	@echo "make project-requeue ENV=<security-live|security-replay> [KIND=alerts|detections]  re-project items"
	@echo "make capture NAME=… START=… END=… MAPPING=…|OUT=… [TECHNIQUE=… EXPECTED=… FORCE=1]  capture Stratus CloudTrail events"
	@echo "make replay CAPTURE=<name|all> [EXPECTED=…]  replay a capture into security-replay"
	@echo "make recovery [SCENARIO=all] [PROFILE=...]  exercise real AWS recovery in security-replay"
	@echo "make rules-athena            every rule's fixture cases on real Athena (security account)"
	@echo "make grafana-config ENV=<security-live|security-replay> [PROFILE=...] [OUT=...]  write local Grafana settings"
	@echo "make readiness ENV=<security-live|security-replay> [PROFILE=...] [SANDBOX_PROFILE=...] [OUT=...] [MARKDOWN=1]  check measurement readiness"
	@echo "make evaluate-live ENV=<security-live|security-replay> [START=...|READINESS_FILE=...] [END=...] [PROFILE=...] [MANAGEMENT_PROFILE=...] [OUT=...] [MARKDOWN=1]  evaluate live detection and cost"
	@echo "make measure ENV=<security-live|security-replay> [HOURS=24] [PROFILE=...] [MARKDOWN=1]  measure Athena bytes, SFN transitions, and durations"
	@echo "make iam-snapshot ENV=security-live [PROFILE=...]  invoke cross-account IAM inventory snapshot"
	@echo "make dim-principal ENV=<security-live|security-replay> [START=YYYY-MM-DD END=YYYY-MM-DD] [PROFILE=...]  build curated.dim_principal"
	@echo "make geoip-refresh ENV=security-live [PROFILE=...]  invoke MaxMind GeoLite2 CSV refresh"
	@echo "make geo-enrichment ENV=<security-live|security-replay> [INGEST_DATE=YYYY-MM-DD] [PROFILE=...]  build curated.geo_ranges and enrichment views"
	@echo "make synthetic-logins [SCENARIO=all] [STAGE=all] [BASE_TIME=…] [RUN_ID=…] [IP_SLOT=0..19] [DRY_RUN=1] [PROFILE=…]  upload synthetic ConsoleLogin events to security-replay"
	@echo "make check                  everything CI runs: fmt, validate, tflint, ruff, pytest"
	@echo "environments: $(TF_ENVS)"

bootstrap-state:
	terraform -chdir=infra/envs/bootstrap-state init
	terraform -chdir=infra/envs/bootstrap-state apply

_require-env:
	@test -n "$(ENV)" || (echo "set ENV=<one of: $(TF_ENVS)>"; exit 1)
	@test -f infra/envs/$(ENV)/backend.hcl || (echo "missing infra/envs/$(ENV)/backend.hcl (copy the .example)"; exit 1)

init: _require-env
	terraform -chdir=infra/envs/$(ENV) init -backend-config=backend.hcl

plan: _require-env
	terraform -chdir=infra/envs/$(ENV) plan -out=$(ENV).tfplan

apply: _require-env
	terraform -chdir=infra/envs/$(ENV) apply $(ENV).tfplan

fmt:
	terraform fmt -recursive infra
	uv run ruff format .

fmt-check:
	terraform fmt -check -recursive infra
	uv run ruff format --check .

validate:
	@for d in infra/envs/bootstrap-state $(addprefix infra/envs/,$(TF_ENVS)); do \
		echo "== $$d"; \
		terraform -chdir=$$d init -backend=false -input=false >/dev/null && \
		terraform -chdir=$$d validate || exit 1; \
	done

tflint:
	tflint --init
	tflint --recursive --config "$(CURDIR)/.tflint.hcl"

lint:
	uv run ruff check .

test:
	uv run pytest

check: fmt-check validate tflint lint test

.PHONY: merge
merge: export ENV := $(ENV)
merge: export START := $(START)
merge: export END := $(END)
merge:
	uv run --no-sync python -m tools.merge

.PHONY: cycle
cycle: export ENV := $(ENV)
cycle:
	@uv run --no-sync python -m tools.cycle

.PHONY: alert-close alert-ack
alert-close alert-ack: export ENV := $(ENV)
alert-close alert-ack: export ID := $(ID)
alert-close: export REASON := $(REASON)
alert-close:
	@uv run --no-sync python -m tools.alerts close
alert-ack:
	@uv run --no-sync python -m tools.alerts ack

.PHONY: project-requeue
project-requeue: export ENV := $(ENV)
project-requeue: export KIND := $(KIND)
project-requeue:
	@uv run --no-sync python -m tools.project

# Every rule's fixture cases on real Athena, in a throwaway ci_* database
# (docs/plan.md 8.1 "Rules (truth)"). Needs security-account credentials.
.PHONY: rules-athena dbt-ci dbt-image-push dbt-daily dbt-local dbt-airflow-config
rules-athena:
	@uv run --no-sync python -m tools.rules_athena

dbt-ci:
	@uv run --no-sync python -m tools.dbt_ci

dbt-image-push: export ENV := $(if $(ENV),$(ENV),security-replay)
dbt-image-push: export TAG := $(if $(TAG),$(TAG),latest)
dbt-image-push: export PROFILE := $(PROFILE)
dbt-image-push:
	@uv run --no-sync python -m tools.dbt_daily --step push

dbt-daily: export ENV := $(if $(ENV),$(ENV),security-replay)
dbt-daily: export RUN_DATE := $(RUN_DATE)
dbt-daily: export PROFILE := $(PROFILE)
dbt-daily:
	@uv run --no-sync python -m tools.dbt_daily --step trigger

dbt-local: export ENV := $(if $(ENV),$(ENV),security-replay)
dbt-local: export RUN_DATE := $(RUN_DATE)
dbt-local: export PROFILE := $(PROFILE)
dbt-local:
	@uv run --no-sync python -m tools.dbt_daily --step all

dbt-airflow-config: export ENV := $(if $(ENV),$(ENV),security-replay)
dbt-airflow-config:
	@terraform -chdir=infra/envs/$(ENV) output -json > orchestration/airflow/.env.outputs.json

.PHONY: capture
capture: export OUT := $(OUT)
capture: export MAPPING := $(MAPPING)
capture: export NAME := $(NAME)
capture: export START := $(START)
capture: export END := $(END)
capture: export TECHNIQUE := $(TECHNIQUE)
capture: export EXPECTED := $(EXPECTED)
capture: export BUCKET := $(BUCKET)
capture: export ORG_ID := $(ORG_ID)
capture: export ACCOUNT_ID := $(ACCOUNT_ID)
capture: export FORCE := $(FORCE)
capture:
	@uv run --no-sync python -m tools.capture

.PHONY: recovery
recovery:
	@uv run --no-sync python -m tools.recovery

.PHONY: replay
replay: export REPLAY_SOURCE := $(REPLAY_SOURCE)
replay: export CAPTURE := $(CAPTURE)
replay: export EXPECTED := $(EXPECTED)
replay:
	@uv run --no-sync python -m tools.replay

readiness: export ENV := $(ENV)
readiness: export PROFILE := $(PROFILE)
readiness: export SANDBOX_PROFILE := $(SANDBOX_PROFILE)
readiness: export OUT := $(OUT)
readiness: export MARKDOWN := $(MARKDOWN)
readiness:
	@uv run --no-sync python -m tools.readiness $(ARGS)

evaluate-live: export ENV := $(ENV)
evaluate-live: export START := $(START)
evaluate-live: export END := $(END)
evaluate-live: export READINESS_FILE := $(READINESS_FILE)
evaluate-live: export PROFILE := $(PROFILE)
evaluate-live: export MANAGEMENT_PROFILE := $(MANAGEMENT_PROFILE)
evaluate-live: export OUT := $(OUT)
evaluate-live: export MARKDOWN := $(MARKDOWN)
evaluate-live:
	@uv run --no-sync python -m tools.evaluate_live $(ARGS)

measure: export ENV := $(ENV)
measure: export HOURS := $(if $(HOURS),$(HOURS),24)
measure: export PROFILE := $(PROFILE)
measure:
	@uv run --no-sync python -m tools.measure $(if $(MARKDOWN),--markdown,) $(ARGS)

iam-snapshot: export ENV := $(ENV)
iam-snapshot: export PROFILE := $(PROFILE)
iam-snapshot:
	@uv run --no-sync python -m tools.iam_snapshot

dim-principal: export ENV := $(ENV)
dim-principal: export START := $(START)
dim-principal: export END := $(END)
dim-principal: export PROFILE := $(PROFILE)
dim-principal:
	@uv run --no-sync python -m tools.dim_principal

geoip-refresh: export ENV := $(ENV)
geoip-refresh: export PROFILE := $(PROFILE)
geoip-refresh:
	@uv run --no-sync python -m tools.geoip_refresh

geo-enrichment: export ENV := $(ENV)
geo-enrichment: export INGEST_DATE := $(INGEST_DATE)
geo-enrichment: export REFRESH_RUN_ID := $(REFRESH_RUN_ID)
geo-enrichment: export PROFILE := $(PROFILE)
geo-enrichment:
	@uv run --no-sync python -m tools.geo_enrichment

synthetic-logins: export ENV := $(ENV)
synthetic-logins: export SCENARIO := $(SCENARIO)
synthetic-logins: export STAGE := $(STAGE)
synthetic-logins: export BASE_TIME := $(BASE_TIME)
synthetic-logins: export IP_A := $(IP_A)
synthetic-logins: export IP_B := $(IP_B)
synthetic-logins: export IP_MID := $(IP_MID)
synthetic-logins: export RUN_ID := $(RUN_ID)
synthetic-logins: export IP_SLOT := $(IP_SLOT)
synthetic-logins: export PROFILE := $(PROFILE)
synthetic-logins: export OUT := $(OUT)
synthetic-logins: export SEED_GEO := $(SEED_GEO)
synthetic-logins: export DRY_RUN := $(DRY_RUN)
synthetic-logins:
	@uv run --no-sync python -m tools.synthetic_logins

.PHONY: maintain maintain-measure
maintain maintain-measure: export ENV := $(ENV)
maintain maintain-measure: export PROFILE := $(PROFILE)
maintain maintain-measure:
	@uv run --no-sync python -m tools.maintain --action $(if $(filter maintain,$@),run,measure) \
		--owner "$(or $(OWNER),all)" $(if $(OUT),--out "$(OUT)") \
		$(if $(filter 1,$(MARKDOWN)),--markdown) $(if $(filter 1,$(FORCE_OPTIMIZE)),--force-optimize)

.PHONY: grafana-config
grafana-config: export ENV := $(ENV)
grafana-config: export PROFILE := $(PROFILE)
grafana-config: export OUT := $(OUT)
grafana-config:
	@uv run --no-sync python -m tools.grafana_config
