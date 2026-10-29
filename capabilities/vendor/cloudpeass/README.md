# Vendored CloudPEASS AWSPEAS

Provenance:

- Upstream source: `references/CloudPEASS-main/` (read-only research corpus, not a
  build or runtime dependency of this repository).
- Copied: `AWSPEAS.py`, `requirements.txt`, and only the `src/` modules AWSPEAS
  imports (directly or transitively): `src/CloudPEASS/{cloudpeass,
  permission_risk_classifier, risk_rule_updates}.py`, `src/CloudPEASS/risk_rules/aws.yaml`,
  `src/aws/{awsbruteforce, awsmanagedpoliciesguesser}.py`, and
  `src/sensitive_permissions/aws.py` (the classifier's fallback source).
- Vendored on 2026-10-30 for ticket 15 (`aws-enum`).

Invocation model:

- `AWSPEAS.py` is run as a separate Python process by `server/cloudenum_aws_capabilities.go`.
  It is never linked, imported, or compiled into the Go binary, and nothing here is
  loaded at build time.
- Python dependencies are the upstream `requirements.txt` (boto3, botocore,
  requests, colorama, tqdm, PyYAML). A missing import makes the adapter skip the
  AWSPEAS stage with a note; it never fails the whole tool run.
- Do not edit these files in place. Re-copy from the reference corpus if upstream
  changes and record the new provenance here.

## GCP addition (ticket 17, 2026-10-30)

- Copied: `GCPPEASS.py`, `src/gcp/{client,definitions}.py`,
  `src/sensitive_permissions/gcp.py`, and
  `src/CloudPEASS/risk_rules/gcp.yaml` from the same read-only corpus.
- `GCPPEASS.py` is run as a separate Python process by
  `server/cloudenum_gcp_capabilities.go`; it is never imported or compiled into
  the Go binary. `requirements.txt` already lists `google-auth`, the only
  dependency the vendored GCP modules add.
- No GCP credential, access token or service-account key is ever stored here.
