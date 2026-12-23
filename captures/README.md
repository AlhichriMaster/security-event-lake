# CloudTrail replay captures

Each directory contains a sanitized CloudTrail array in `records.json` and a
`manifest.json` with the UTC collection window, runner, technique, record count
and exact expected rule IDs. The first two cases come from the repository's
[Stratus fixtures](../tests/fixtures/cloudtrail/stratus/README.md); the other
three were captured live in `sandbox` under `sec-stratus-runner` and sanitized
with `tools.capture.sanitize`. Only complete directories enter `make replay CAPTURE=all`.

| Capture | Expected rules | What to check |
| --- | --- | --- |
| `cloudtrail-stop` | `logging_tampering`, `unusual_api_call` | Successful trail changes |
| `org-trail-stop-denied` | `logging_tampering`, `unusual_api_call` | Manual denied organization trail stop |
| `ec2-get-password-data` | `discovery_burst`, `unusual_api_call` | Denied burst from a child session |
| `iam-backdoor-user` | `unusual_api_call` | High severity IAM operation |
| `s3-backdoor-bucket-policy` | `unusual_api_call` | High severity bucket policy change |

The runner uses assumed roles, so rule fixtures cover `root_account_use`
without requiring root access. Synthetic logins and fixtures control failure
counts for `brute_force_burst` and geographic distances and timing for
`impossible_travel`. Fixtures provide the key history and location data for
`key_used_from_new_place` and the separate GuardDuty finding required by
`guardduty_correlation`.

## Privacy

Use `--mapping /private/path` or `MAPPING` with a private JSON file containing
a salt and exact replacements. Keep it outside the capture set. Map real
accounts, organization, Identity Center identifiers, names, addresses, emails
and resource identifiers to the documented fixture values. The sanitizer
pseudonymizes identifiers consistently and checks protected fields and
timestamps before publishing records. Use non-sensitive manifest labels.
Review free text and resource names manually and run the privacy and capture
tests before committing. Never commit delivery metadata, mapping files or
unmapped output. The default destination, `captures/<name>/`, requires a
mapping unless the directory ends in `-private`. For raw collection, use
`--out /private/path/run` or `make capture OUT=/private/path/run ...` to set
the exact destination outside `captures/`. Mapped captures and all captures
under `captures/` must pass the manifest privacy check before publication.
Batch replay skips directories ending in `-private`.
