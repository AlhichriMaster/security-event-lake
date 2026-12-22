{% macro delete_obs_partitions(start_var, end_var, touched) %}
  {%- if execute and is_incremental() and not should_full_refresh() -%}
    {%- if start_var is not none or end_var is not none -%}
      {%- set delete_preds = [] -%}
      {%- if start_var is not none -%}
        {%- do delete_preds.append("obs_date >= DATE '" ~ start_var ~ "'") -%}
      {%- endif -%}
      {%- if end_var is not none -%}
        {%- do delete_preds.append("obs_date <= DATE '" ~ end_var ~ "'") -%}
      {%- endif -%}
DELETE FROM {{ this }} WHERE {{ delete_preds | join(" AND ") }}
    {%- elif touched is not none -%}
      {%- if touched | length > 0 -%}
        {%- set sorted_touched = touched | sort -%}
DELETE FROM {{ this }} WHERE obs_date IN (DATE '{{ sorted_touched | join("', DATE '") }}')
      {%- endif -%}
    {%- else -%}
DELETE FROM {{ this }}
    {%- endif -%}
  {%- endif -%}
{% endmacro %}
