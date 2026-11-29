# Bring-your-own LLM authentication design

Status: implemented for direct Claude, Codex, Gemini, and Copilot OAuth
profiles. OpenCode, Pi, Antigravity (AgY), and Kiro remain host-CLI profiles
until their full provider contracts have stable fixtures.

## Decision

FORGE uses the operator's own provider identity. An already-authenticated host
CLI remains the preferred path for adapters without a stable direct protocol.
Claude, Codex, Gemini, and Copilot may instead use explicit FORGE-managed OAuth
profiles. API-key profiles remain an explicit alternative. A provider account
must never be inferred from a binary being present, and a raw CLI token must
never enter FORGE's database, logs, prompts, exports, or diagnostics.

This follows the operating model documented by T3 Code at commit
`6c9adfb2739205244b84e607736f6fd8b4611e69`: its provider control plane uses
an authenticated CLI or a provider-specific sign-in flow in the selected
environment, then drives that provider under the account's own subscription or
quota. Relevant source documentation is
[`providers-codex.md`](https://github.com/pingdotgg/t3code/blob/6c9adfb2739205244b84e607736f6fd8b4611e69/docs/user/providers-codex.md),
[`providers-claude.md`](https://github.com/pingdotgg/t3code/blob/6c9adfb2739205244b84e607736f6fd8b4611e69/docs/user/providers-claude.md),
[`providers-opencode.md`](https://github.com/pingdotgg/t3code/blob/6c9adfb2739205244b84e607736f6fd8b4611e69/docs/user/providers-opencode.md),
and [`environment-auth.md`](https://github.com/pingdotgg/t3code/blob/6c9adfb2739205244b84e607736f6fd8b4611e69/docs/internals/environment-auth.md).

## What FORGE already has

The existing `llm_profiles` model is the correct integration point. It already
has a `kind=cli` variant, `cli_adapter`, `cli_exe_path`, and `cli_home` fields;
CLI profiles are rejected if they carry an HTTP API key. The `agent/cli`
adapters use argv rather than a shell, strip ambient API-key and FORGE
variables, have a bounded runner, and persist provider thread anchors. The UI
can discover and probe installed CLIs. The model must extend those surfaces,
not create a second provider configuration system.

The current gap is identity and operational truth: a CLI profile does not say
which user-owned credential source it uses, when that source was last verified,
which account was selected, or whether a failed process was an authentication,
quota, cancellation, or host-resource failure. CLI calls also need to feed the
same bounded usage ledger as HTTP calls without inventing token or cost values.

## Authentication model

Each profile gains an explicit, non-secret credential source:

| Source | Owner action | What FORGE stores | What the adapter uses |
| --- | --- | --- | --- |
| `cli_login` | Sign in on the host with the provider's CLI. | Adapter, executable path, isolated config/home reference, masked account label or fingerprint, verification time and status. | The CLI's own read-only credential store. |
| `oauth` | Complete an explicit provider/device/browser flow. | Provider instance and encrypted refresh-token reference only. | A provider-owned token store, never an environment variable or prompt. |
| `api_key` | Paste a key into the existing HTTP-profile flow. | The existing secret field and masked hint. | The HTTP adapter only. |

`cli_login` is the default where a supported CLI exists. Login is always an
operator action on the host, never started by a background health check. The
user chooses an account-specific configuration directory; separate accounts
must use separate directories. For example: `CODEX_HOME` for Codex and
`CLAUDE_CONFIG_DIR` for Claude. OpenCode keeps its own configured auth store.
FORGE records the directory reference, never scans or parses the token file.

The container receives only the selected credential directory or file as a
read-only mount, plus the selected executable. It must not receive the current
broad home/config mounts. A per-adapter mount manifest is reviewed with the
profile and is the only source of credential material in a CLI child process.

## Provider mapping

| Provider route | Operator sign-in | FORGE execution and account attribution |
| --- | --- | --- |
| Codex | `codex login`, optionally under a selected `CODEX_HOME`. | A direct OAuth profile is supported; the selected host CLI remains an explicit alternative. |
| Claude Code | `CLAUDE_CONFIG_DIR=<dir> claude auth login`. | A direct OAuth profile is supported; the selected host CLI remains an explicit alternative. |
| Gemini | The provider's explicit OAuth enrollment. | A direct OAuth profile is supported. |
| Copilot | The provider's explicit OAuth enrollment. | A direct OAuth profile is supported. |
| OpenCode | `opencode auth login`. | Run the configured OpenCode instance and retain only its account/provider label. It may itself route to a user-selected upstream. |
| Pi | `pi` login flow. | Run the configured Pi instance; its provider selection remains adapter-owned. |
| Antigravity | Explicit Google sign-in or an explicit enterprise/API-key method. | Treat the native agent as the token owner; browser callbacks are tied to one pending enrollment and account confirmation, not a successful HTTP callback alone. |
| Future CLI adapters (Cursor Agent, Grok, fx) | Their documented local login command. | Add an adapter only after it has a non-interactive readiness probe, bounded runner, cancellation, secret masking, and usage/error mapping. |

### Kiro CLI decision (T1, 2026-11-27)

The non-secret host-store inspection found only the SQLite table names
`auth_kv`, `conversations`, `conversations_v2`, `extracted_kas_versions`,
`history`, `migrations`, `pinned_bin_versions`, and `state`; no rows or token
material were read. `kiro-cli whoami` completed within the bounded readiness
check with its output suppressed. Its local help documents Builder ID, social,
and Identity Center device-flow login, but exposes no stable direct OAuth
refresh or chat API contract; static binary inspection exposed no endpoint
identifiers. Decision D1: retain Kiro as a host-CLI provider. Its read-only
`data.sqlite3` mount must be copied into the per-turn runtime, rather than
adding a direct-OAuth route in T4.

### Direct OAuth operation

Direct OAuth enrollment is an explicit authenticated management action. The
operator completes the provider's browser or device flow, then enrolls only
that provider's completed token bundle for Claude, Codex, Gemini, or Copilot.
FORGE encrypts the bundle at rest and never returns it through an API, log,
prompt, export, or diagnostic. Every verification and task preflight uses a
small live probe. An expired or rejected OAuth profile reports a re-login
error and never falls through to an API-key or CLI profile.

No prompt, model call, or provider refresh is permitted merely to discover
credentials. Discovery establishes binary/version/config presence. An explicit
"Verify account" action may run one tightly bounded, read-only model turn;
the resulting success, failure class, timestamp, account label/fingerprint,
and reset hint are retained, but neither prompt content nor secret-bearing raw
output is retained.

## Dispatch, health, and usage

Profile selection remains unchanged: task binding first, then conversation
binding, then the ordered pool. `cli_login` profiles participate in that same
pool. A profile is dispatchable only after its latest explicit verification is
successful or the operator knowingly accepts an unverified profile. It is not
silently replaced by a central key.

Every CLI attempt writes one redacted `llm_record` equivalent with profile ID,
credential-source ID, adapter, model, task/session ID, timestamps, duration,
native thread ID when available, result, and normalized error class. Provider
usage values are recorded only when the native protocol reports them. Otherwise
token count and cost are `unknown`; local call count and duration remain useful,
and subscription quota is explicitly not represented as an API-key balance.

Failures are classified before the breaker is updated: `auth`, `quota`,
`rate_limit`, `adapter_incompatible`, `canceled`, `timeout`, and
`host_resource`. A process killed by cgroup OOM is `host_resource`, not an
invalid CLI credential. This avoids marking a valid account unhealthy during a
host incident and gives the operator a precise remediation.

## Security and lifecycle constraints

- Login, logout, account change, and OAuth enrollment are explicit authenticated
  operator actions. Health checks do not open browsers or launch interactive
  login flows.
- Credentials live with the provider CLI or a dedicated encrypted token store;
  they never enter task context, `llm_records`, diagnostics, or the web API.
- Provider child environments stay allowlisted. FORGE secrets, database DSNs,
  and ambient API keys are stripped.
- Sign-out first stops admission and active processes for that profile, then
  clears account metadata and mounts. Cached model lists do not prove access.
- Every provider process has a concurrency limit, timeout, output bound,
  process-group cleanup, and a resource-failure classification. This is
  essential before enabling automatic retry/failover.

## Implementation plan

0. **Stabilize the runtime first.** Do not change provider auth while the
   container is cgroup-OOM-killing provider processes. Capture the process and
   retry cause, restore bounded execution, then prove a CLI call inside the
   container.
1. **Credential-source metadata.** Extend `db.LLMProfile` and its API/UI with
   `credential_source`, an opaque source reference, masked account label,
   verification state, verification timestamp, and last normalized failure.
   Preserve the existing profile/task/conversation/pool precedence. Migration
   defaults existing CLI profiles to `cli_login` with an unverified state; it
   must not copy credentials.
2. **Narrow mount and source registry.** Replace broad credential-directory
   mounts with adapter-specific read-only mounts selected from a small registry.
   Map a profile's source to the correct provider environment variable
   (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, or adapter equivalent).
3. **Explicit enrollment and verification UI.** Add authenticated actions to
   show the provider's login command, refresh non-secret status, run an
   opt-in bounded verification turn, and show the account and quota/error
   state. Do not implement browser/OAuth enrollment until its token-store
   contract and callback ownership are reviewed.
4. **Truthful CLI ledger and breaker mapping.** Persist redacted CLI attempts
   and distinguish host resource failures from provider credential/quota
   failures. Update dashboard usage to display unknown token/cost values
   honestly.
5. **Add providers one at a time.** Codex is the acceptance path, then Claude
   and OpenCode. Each adapter gets fixtures for login failure, malformed native
   output, cancellation, timeout, quota, secret masking, and cache invalidation.

## First code change after approval

Add step 1 only: the non-secret credential-source and verification metadata to
the existing profile model, migration, profile API, and settings form. Include
focused database and API tests proving that a CLI profile cannot persist an API
key or credential path contents, and that existing profiles retain their
current routing behaviour. Do not alter the pool order, reset breakers, mount
credentials, or issue a live provider call in that change.

The immediate Codex profile already exists, and a host-side authenticated
Codex turn succeeds. Wiring it into the currently OOMing container would not
be a safe first step: its child processes are being killed and would produce a
false authentication failure. Runtime stabilization and an in-container
verification are prerequisites to activating that profile.
