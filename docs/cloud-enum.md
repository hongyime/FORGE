# Cloud enumeration adapters (AWS, Azure, GCP)

Status: implemented. This note extends `docs/phase5-cloud-enum-design.md`, which
documents the AWS adapter. Azure and GCP use the same external-binary pattern;
no cloud SDK is compiled into FORGE.

## 1. Authorization and provenance

The operator authorized multi-cloud enumeration on 2026-10-29 (GAP-33). The
CloudPEASS reference contributes design only: no code is copied, and no
LICENSE/NOTICE text is retained. AWS remains the existing `aws-enumerator`
wrapper and is not duplicated here.

## 2. Adapters

| Adapter | Binary (PATH) | Path override setting | Credential setting |
|---|---|---|---|
| AWS | `aws-enumerator` | `aws_enumerator_path` | `aws_enum_creds` |
| Azure | `azure-enumerator` | `azure_enumerator_path` | `azure_enum_creds` |
| GCP | `gcp-enumerator` | `gcp_enumerator_path` | `gcp_enum_creds` |

Each adapter is optional. Discovery uses `exec.LookPath`; an explicit path
setting wins when present and must resolve to an existing file. Missing
binaries are a probe hint, never a startup failure.

## 3. Readiness probe

`cloudEnumProbe`, `azureEnumProbe` and `gcpEnumProbe` report three independent
facts:

- `present` -- the binary was found;
- `supported` -- this build has an adapter for it;
- `ready` -- credentials are configured and complete.

`GET /api/system/cli/discover` includes these rows under
`cloud_enumerators`, next to the agent CLI report. Hints name the missing
setting and never echo child output or credential values.

## 4. Credentials

Credentials are stored only through the sealed settings helper
(`server/vault.go`): AES-256-GCM with a 0600 key at `data/vault.key`. The
stored value is `enc:` + base64(nonce|ciphertext). A legacy plaintext JSON row
is migrated to sealed form on its first read. The settings API and the probe
expose presence booleans only; masked views keep a short prefix for operator
identification.

- Azure fields: `tenant_id`, `client_id`, `client_secret`, optional
  `subscription_id`.
- GCP fields: `access_token`, optional `project_id`.

`PUT /api/settings` accepts `azure_enum_creds` and `gcp_enum_creds` as JSON
objects. `null` leaves the stored value untouched, `""` clears it, and an
already-sealed value is stored verbatim. Incomplete payloads return 400.

## 5. Process discipline

`runEnumBinary` is the shared driver for every adapter:

- argv arrays only -- no shell interpolation;
- strict env whitelist: cloud credentials plus a minimal system base set
  (`PATH`, `HOME`, `TEMP`, ...); FORGE secrets (LLM keys, JWT, admin password,
  proxies) are never forwarded;
- bounded output: 1 MiB stdout, 64 KiB stderr;
- a 10 minute ceiling per run, with request-context cancellation propagated;
- cancellation kills the process tree (Windows `taskkill /T /F`, direct kill
  elsewhere).

Azure injects `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` and
`AZURE_SUBSCRIPTION_ID`. GCP injects `CLOUDSDK_AUTH_ACCESS_TOKEN`,
`GOOGLE_CLOUD_PROJECT` and `CLOUDSDK_CORE_PROJECT`.

## 6. Tools

`azure_enum` and `gcp_enum` mirror `aws_enum`: required `services`
(comma-separated or `all`) and optional `speed` (`slow`, `normal`, `fast`).
They are host tools seeded into the `tools` table with the default binding
`worker`; ToolResolve drops them for unbound agents. Results stay in the
workspace evidence chain and are summarized with
`provenance=azure-enumerator` or `provenance=gcp-enumerator`.

## 7. Threat model

Enumeration is read-only (Get/List/Describe-style calls). Results are never
uploaded to a third party. The trust boundary is the child process env:
credentials are injected only at start time and are not part of the tool
parameters, agent context, logs, or model-call records. Audit lines record the
adapter and outcome, not credential values.

## 8. Tests

`server/cloudenum_multicloud_test.go` uses the test binary as a fake
enumerator and covers:

- three-state probes for Azure and GCP;
- sealed credential round-trip, no plaintext row after write or legacy read;
- env whitelist rejecting FORGE secrets and parent cloud credentials;
- argv passed verbatim with no shell;
- timeout killing the process tree;
- worker binding and ToolResolve gating;
- probes present in the CLI discovery response.

Run:

```sh
go test ./server/ -run 'CloudEnum|Cloud' -count=1
```
