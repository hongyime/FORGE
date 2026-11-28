# FORGE CLI Provider Integration Design: Codex

Status: design record. It documents approved decisions for the first local CLI provider
adapter and does not authorize importing reference-project code.

## Design

Codex is an explicit provider type alongside HTTP-compatible providers. The adapter
extends the existing `llm_profiles` configuration model and implements the normal
provider streaming and completion interfaces, so task, conversation, configuration,
and failover precedence remain unchanged.

The adapter invokes `codex exec` with argument arrays, bounded standard streams, a
credential-safe environment allowlist, and process-tree cancellation. It never stores
or returns raw credentials. Readiness is reported as three independent facts: command
present, adapter supported, and account/model ready. A binary on PATH never implies a
logged-in account.

## Required behavior

- Support one-shot execution and resumable sessions without shell interpolation.
- Classify command-not-found, authentication, malformed output, cancellation, and
  timeout failures consistently with other providers.
- Mask secrets in probes, logs, events, and diagnostics.
- Preserve task and conversation bindings across retries and failover.
- Add focused tests for lifecycle, errors, cancellation, timeout, secret masking, and
  cache invalidation.

## Boundaries

No reference source is a runtime dependency. Any authorized reuse must preserve the
required license and notice text. This integration adds no scope bypass, approval
exception, target traffic, or credential-export path.
