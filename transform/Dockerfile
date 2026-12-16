FROM public.ecr.aws/lambda/python:3.13

RUN pip install --no-cache-dir \
    dbt-core==1.9.11 \
    dbt-athena==1.9.5

COPY pipeline/__init__.py pipeline/dbt_job.py pipeline/merge.py pipeline/merge_sql.py \
    ${LAMBDA_TASK_ROOT}/pipeline/
COPY transform/__init__.py transform/dbt_project.yml transform/handler.py \
    ${LAMBDA_TASK_ROOT}/transform/
COPY transform/macros ${LAMBDA_TASK_ROOT}/transform/macros
COPY transform/models ${LAMBDA_TASK_ROOT}/transform/models
COPY transform/tests ${LAMBDA_TASK_ROOT}/transform/tests
COPY ingestion/normaliser/schemas.json ${LAMBDA_TASK_ROOT}/ingestion/normaliser/schemas.json

CMD ["transform.handler.lambda_handler"]
