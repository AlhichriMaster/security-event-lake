# Stratus CloudTrail fixtures

Reserved fake identities:

| Value | Meaning |
| --- | --- |
| `111111111111` | Management account |
| `222222222222` | Security account |
| `333333333333` | Sandbox account |
| `o-exampleorg1` | Organization |
| `00000000-0000-4000-8000-000000000001` | Identity Center user ID |
| `d-0000000000` | Identity store |
| `ssoins-0000000000000000` | Identity Center instance |
| `0123456789abcdef` | SSO role suffix |
| `example-user` | SSO user name |
| `203.0.113.10` | Source IP used in these cases |
| `203.0.113.0/24` | Fake source IPs |
| `2001:db8::/32` | Fake IPv6 source IPs |
| `example.com`, `example.org`, `example.net` | Fake email domains |

The fixture guard allows only these three 12-digit account IDs and this
organization ID. IPv4 addresses must be in the documentation ranges
`192.0.2.0/24`, `198.51.100.0/24`, or `203.0.113.0/24`.
Canonical UUIDs and hex hashes of at least 32 characters are excluded from the
account-number check, including UUIDs whose final group contains only decimal
digits. IPv6 addresses must be within `2001:db8::/32`. Email-like strings must use
exactly `example.com`, `example.org`,
or `example.net` as their domain (case-insensitive; subdomains are not allowed).

The host's 2026-12-10 capture contains two cases:

| Case | Records | Contents |
| --- | ---: | --- |
| `cloudtrail-stop/` | 66 | Stratus warm-up, detonation, revert and cleanup, including its AssumeRole calls |
| `org-trail-stop-denied/` | 3 | AssumeRole, GetCallerIdentity and the denied StopLogging attempt |

Each contains:

- `records.json`: sanitised raw organization-trail records for the case.
- `meta.json`: technique (and version, null for the manual attempt), role,
  session, inclusive UTC collection window, record count, expected key events
  with phase, event name, error code and event time, and the plan 7.4
  Logging tampering rule these fixtures feed. A null expected `errorCode`
  means the record has no error code. Setup and cleanup events provide context;
  listing an event in metadata does not assert that it should trigger the rule.

Both cases use the collection window `2026-12-10T22:25:00Z` through
`2026-12-10T22:26:00Z`. The metadata consistency test checks counts, expected
events, role/session membership and the window against the records.
See [Spike 2](../../../../docs/spikes.md#spike-2-stratus-tampering-and-scp-denied-attempts-in-cloudtrail-issue-13)
for the observed lifecycle and the denied record's attribution limits.

The host ran Stratus Red Team v2.38.2 technique
`aws.defense-evasion.cloudtrail-stop` in sandbox as `sec-stratus-runner`, with
session `stratus-aws.defense-evasion.cloudtrail-stop`. A separate `StopLogging`
attempt targeted the organization trail under session `stratus-denied-org-trail`.

The fixtures were produced with collect → sanitise and are grouped by session
(including matching AssumeRole calls). The mapping remained private. For future
captures, use the following commands from the checkout root for each case,
setting `--session-prefix` to its full session name:

```sh
uv run --no-sync python tools/capture/collect.py \
  --bucket '<raw-bucket>' --organization-id '<organization-id>' \
  --account-id '<sandbox-account-id>' \
  --session-prefix '<case-session>' \
  --start '<UTC-start>' --end '<UTC-end>' --out /tmp/stratus-private
uv run --no-sync python tools/capture/sanitize.py \
  --mapping /tmp/stratus-private/mapping.json \
  --in /tmp/stratus-private/records.json \
  --out tests/fixtures/cloudtrail/stratus/'<case>'/records.json
```

Collection inherits the security admin's `AWS_PROFILE`, uses `us-east-1`, and
includes both window endpoints. It reads raw gzip logs, includes runner session
records and matching STS AssumeRole calls, and skips digests. Run after delivery
completes. It scans UTC date prefixes from start minus 60 minutes to end plus
60 minutes by default. Adjust `--listing-slack-minutes` for later deliveries;
this does not widen the event-time filter. It does not poll for completeness or
use event history. `delivery.json` remains private alongside the unmodified `records.json`;
it contains object keys, LastModified, per-record delay seconds and min/median/max
delay. Duplicate delivered records are retained with their delivery evidence.

The mapping file is private and must never be committed. Its format is
`{"salt": "private fixed salt", "replace": {"real": "fake"}}`. Supply mappings for
all three accounts, organization ID, SSO role suffix and user name, source IPs,
and any additional identifying strings such as bucket names and email addresses.
Literal strings are replaced in a single pass through keys and values, choosing
the longest match at each position. Inserted fakes are not replaced again.
Access keys, AWS unique IDs (including principalId prefixes), and session tokens receive deterministic
salted replacements. Event structure, names, error codes and timestamps remain;
sensitive substrings inside error messages are replaced as elsewhere. Changes to
key paths or `eventName`, `eventSource`, `eventType`, or `errorCode` values are
refused before writing; revise the mapping if it affects these fields. Sanitiser
output and its serialised JSON are checked with the fixture guard and for surviving
mapping source values before writing. Valid output is written to a temporary file
in the destination directory and atomically replaces the fixture. Refused output
leaves any existing fixture intact; temporary files are cleaned up.
Review sanitised records and meta.json before adding them: the guard cannot
recognise arbitrary private names omitted from the mapping.
