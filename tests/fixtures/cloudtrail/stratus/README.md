# Stratus CloudTrail fixtures

Reserved fake identities:

| Value | Meaning |
| --- | --- |
| `111111111111` | Management account |
| `222222222222` | Security account |
| `333333333333` | Sandbox account |
| `o-exampleorg1` | Organization |
| `203.0.113.0/24` | Fake source IPs |

The fixture guard allows only these three 12-digit account IDs and this
organization ID. IPv4 addresses must be in the documentation ranges
`192.0.2.0/24`, `198.51.100.0/24`, or `203.0.113.0/24`.

Case directories will be added in a later round. Each will contain:

- `records.json`: sanitised raw organization-trail records for the case.
- `meta.json`: technique (and version), role session, UTC run window, expected
  event names, and expected error codes (including the denied attempt).

The host runs Stratus Red Team v2.38.2 technique
`aws.defense-evasion.cloudtrail-stop` in sandbox as `sec-stratus-runner`, with
session `stratus-aws.defense-evasion.cloudtrail-stop`. A separate `StopLogging`
attempt targets the organization trail under session `stratus-denied-org-trail`.

Produce fixtures with collect → sanitise, from the checkout root:

```sh
uv run --no-sync python tools/capture/collect.py \
  --bucket '<raw-bucket>' --organization-id '<organization-id>' \
  --account-id '<sandbox-account-id>' \
  --start '<UTC-start>' --end '<UTC-end>' --out /tmp/stratus-private
uv run --no-sync python tools/capture/sanitize.py \
  --mapping /tmp/stratus-private/mapping.json \
  --in /tmp/stratus-private/records.json \
  --out tests/fixtures/cloudtrail/stratus/'<case>'/records.json
```

Collection inherits the security admin's `AWS_PROFILE`, uses `us-east-1`, and
includes both window endpoints. It reads raw gzip logs, includes runner session
records and matching STS AssumeRole calls, and skips digests. Run after delivery
completes. It scans only the window's UTC date prefixes; widen the window if logs
arrive in a later date prefix. It does not poll for completeness or use event
history. `delivery.json` remains private alongside the unmodified `records.json`;
it contains object keys, LastModified, per-record delay seconds and min/median/max
delay. Duplicate delivered records are retained with their delivery evidence.

The mapping file is private and must never be committed. Its format is
`{"salt": "private fixed salt", "replace": {"real": "fake"}}`. Supply mappings for
all three accounts, organization ID, SSO role suffix and user name, source IPs,
and any additional identifying strings such as bucket names. Longest matching
literal strings are replaced first in keys and values. Access keys, AWS unique
IDs (including principalId prefixes), and session tokens receive deterministic
salted replacements. Event structure, names, error codes and timestamps remain;
sensitive substrings inside error messages are replaced as elsewhere. Sanitiser
output is checked with the fixture guard and for surviving mapping source values;
failed output is removed. Review sanitised records and meta.json before adding
them: the guard cannot recognise arbitrary private names omitted from the mapping.
