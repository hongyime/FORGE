---
name: sandbox-detection-recipes
description: "Authorization-gated methodology for recognizing sandbox, VM, emulator, and anti-fraud environments during authorized testing, ending in a planner hand-off rather than evasive action."
---

# Sandbox Detection Recipes

## When to use

Use this pack when results from an authorized target look inconsistent with a
real user environment, or when the engagement needs to know whether a test is
running against a sandbox, emulator, or risk-control layer before drawing
conclusions. The pack only collects and interprets environment signals.

## Prerequisites and authorization gate

- The operator must have an explicitly authorized target scope. Do not probe
  anti-fraud or identity systems outside that scope.
- The guard/intercept approval gate applies to every command. Denied approval is
  final.
- Steps marked `needs_llm: true` are handed to the planner and are not executed
  as shell commands.
- Do not attempt to defeat a sandbox or risk-control system; classify it and let
  the planner decide.

## Methodology

1. Confirm the authorized scope and the exact endpoints or hosts being tested.
2. Establish a network baseline: DNS answers, edge IPs, and TLS certificate
   issuer for the in-scope name.
3. Capture benign response metadata: status codes, headers, cookie names, and
   redirect behavior.
4. Compare those signals with the expected production behavior for the asset
   type (web app, API, mobile backend).
5. Note environment indicators that are observable without evasion: unusual
   latency, generic TLS certificates, proxy IP ranges, and cloned error pages.
6. Decide whether the evidence supports "sandbox/emulator suspected",
   "risk-control layer suspected", or "no signal", and state confidence.
7. Hand the assessment to the planner with a `needs_llm` step; the planner
   decides what, if anything, is authorized next.
8. Record the signals and the confidence level as evidence.

## Safety limits

- Read-only observation only: DNS, HTTP headers, status codes, TLS metadata.
- No fingerprinting payloads, no environment-escape attempts, no device or
  identity spoofing.
- No writes, no account creation, no authentication attempts, no CAPTCHA
  solving.
- Keep request volume low and never touch systems outside the authorized scope.

## Placeholders

- `{domain}` -- an in-scope registrable domain.
- `{url}` -- an in-scope URL.

## Provenance

- Reference corpus: collection 02 reports on credential stuffing and financial anti-fraud controls.
