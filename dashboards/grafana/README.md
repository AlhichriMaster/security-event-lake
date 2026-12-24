# Local Grafana

Use an initialized Terraform environment and Docker Compose with optional env file support.
Choose a read-only IAM profile with Athena reader workgroup access, Glue and lake read
access, and permissions for encrypted reader results. The mount exposes the entire
local AWS configuration to Grafana. Use a dedicated home with only reader credentials.

```sh
export AWS_PROFILE=lake-reader
make grafana-config ENV=security-live
docker compose -f dashboards/grafana/docker-compose.yml up
```

Terraform needs permission to read its state. If that requires a separate profile,
run the Make target with that identity and set `PROFILE=lake-reader` for the generated
file. Shell variables override Compose defaults, so switch back to the reader before
starting Grafana. Keep the generated `.env` private.

Open [localhost](http://127.0.0.1:3000), change the initial admin password and open
**Security Event Lake**. The dashboard is capped at five panels. Use an exact
principal key or `All` in Principal Timeline. Open Alerts shows current state across
all dates. The other panels follow the time picker. Queries incur Athena charges.
For replay regenerate with `ENV=security-replay`, recreate Grafana and change all
three dashboard database text boxes from `sec_live_*` to `sec_replay_*`.
Grafana stores their live defaults in the dashboard JSON independently of provisioning.
