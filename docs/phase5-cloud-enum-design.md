# FORGE Integration Design: Cloud Enumeration (Phase 5)

Status: implemented on 2026-10-24 in `server/cloudenum.go`.

The `aws_enum` host tool wraps an externally installed aws-enumerator binary. It uses
argument arrays instead of a shell, bounded output, context cancellation, and a strict
environment allowlist. Readiness is reported independently as present, supported, and
ready. Credentials are encrypted at rest, exposed only as hints, and never enter agent
tool output or LLM records.

The integration is limited to owner-authorized cloud targets. It does not integrate
CloudPEASS or bf-aws-permissions. Tests cover successful execution, failures, timeouts,
shell avoidance, and secret masking.
