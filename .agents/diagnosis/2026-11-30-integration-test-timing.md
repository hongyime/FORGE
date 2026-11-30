# Diagnosis: external integration test timing

Date: 2026-11-30 | Repo: FORGE | Status: CONFIRMED

## Symptom Contract

| Field | Windows LOLBins | Scanner proxy |
|---|---|---|
| Expected | Each read-only discovery recipe reaches its handoff. | Both scanner requests persist an exchange. |
| Observed | `lolbin-mshta` exceeded the 10-second test context once. | The test observed two TLS ClientHellos but only one persisted exchange. |
| Scope | Intermittent attached-runner timing. | Reproduces locally when both scanners are installed. |
| Repro | Full suite failed once; isolated `mshta` rerun passed in 2.40 seconds. | `go test -count=1 -v ./traffic -run '^TestInstalledScannersUseRecordingProxyPersona$'` fails. |

## Evidence

1. The Windows harness wraps each remote command with `timeout 3`, uses an SSH connect timeout of 5 seconds, and gives the complete recipe only 10 seconds in `agent/recipes/lolbins_windows_integration_test.go`.
2. The isolated Windows `mshta` rerun passed, proving the recipe and runner are valid but its prior failure was timing-sensitive.
3. The scanner test receives two target TLS ClientHellos before querying SQLite, so both requests reached the proxy and target.
4. Capture persistence is asynchronous: `Traffic.enqueueCapture` sends flows to a background writer, while the scanner test queries SQLite immediately.
5. `TestProxyPresentsChromeClientHello` already polls SQLite for a recorded exchange after proxy traffic, establishing the local working pattern.

## Root Cause

The scanner assertion races the intended asynchronous capture pipeline. The Windows harness has an outer deadline too close to its SSH and remote-command budgets, so ordinary runner latency can cancel a read-only command before the recipe reaches its handoff.

## Fix Options

| Option | Changes | Risk | Recommendation |
|---|---|---|---|
| Poll for persisted scanner exchanges and enlarge the Windows outer deadline | Test harness only | Low; preserves production behavior and bounded execution | Use |
| Make capture synchronous or remove remote bounds | Production behavior / safety limit | High | Reject |

## Verification Plan

1. Add a bounded polling assertion for the two SQLite exchanges.
2. Give each Windows recipe enough bounded time for SSH setup plus the existing three-second remote command cap.
3. Run both isolated tests, then the full Go suite.

## Recurrence Guard

Integration tests that observe an asynchronous store must wait on its observable persisted state; attached-runner tests must budget outer contexts above their nested connection and command limits.
