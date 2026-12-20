# Diagnosis: live-QA preflight runner and tool failures

Date: 2026-12-20 | Repo: `/home/bryan/Projects/FORGE` | Status: CONFIRMED

## Symptom Contract

Expected: W4-04 preflight admits a final live-QA wave.

Observed: the runner and binary checks fail; VPN is intentionally not probed.

Scope: the current host/user (`bryan` on `prawn-l390`).

Repro: `./scripts/live-qa-preflight.sh` exits 1.

## Evidence

1. `cmd/forge-work/preflight.go:72-78` fails the Runner check unless `FORGE_LIVE_QA_RUNNER == "1"` and skips VPN in that state.
2. `cmd/forge-work/preflight.go:175-185` requires `nuclei`, `ffuf`, `masscan`, and `nmap` via `exec.LookPath`.
3. The observed PATH includes `~/go/bin`, `/usr/local/bin`, `/usr/local/sbin`, and `/opt` was searched; `which -a` and version commands found no `nuclei`, `ffuf`, or `masscan`.
4. Shell-traced preflight reports exactly `FORGE_LIVE_QA_RUNNER is not 1` and `missing from PATH: nuclei, ffuf, masscan`; targets and PostgreSQL pass.
5. `docs/live-qa-runner.md:15-27` requires explicit operator approval with a safe management path, those four tools, reachable campaign PostgreSQL, and then the attestation marker.

## Root Cause

This host is currently an unapproved live-QA runner and lacks three required host binaries. The preflight therefore fails closed before it checks VPN; this is intended behavior, not a code defect.

## Minimum Remediation

The operator must approve a host with a management path that survives device-wide NordVPN, install `nuclei`, `ffuf`, and `masscan` there (with `nmap` already present here), verify its campaign PostgreSQL access and target feed, then intentionally invoke `FORGE_LIVE_QA_RUNNER=1 ./scripts/live-qa-on-runner.sh`. No gate bypass or application edit is required.

## Verification Plan

On the approved runner, run the documented command without preflight bypass flags; continue only when it prints `Preflight: OK`.
