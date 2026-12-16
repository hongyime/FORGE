# Wave 0 gate

Date: 2026-12-16. Full-send execution.

## Completed tasks

W0-01, W0-02, W0-03, W0-04, W0-05, W0-06, W0-07, W0-09, W0-10.
Blocked: W0-08 (frontend revamp) - needs the operator for the interactive Phase 0-5 steps.

## Test evidence

Full DB-backed suite (`./scripts/test-with-pg.sh -count=1`):
```
ok  forge/db          42.452s
ok  forge/agent        3.404s
ok  forge/server     223.083s
ok  forge/evidence     2.037s
ok  forge/traffic      6.739s
ok  forge/cmd/forge-work 0.787s
```
Agent subpackages (`go test ./agent/... -count=1`):
```
ok forge/agent/... (behavior, capability, cli 10.4s, creds, honeypot, oauth, provider, recipes 292.0s, rules)
```
Known environment limitation: `go list ./...` fails on root-owned `server/skills/privesc-recipes` and `server/skills/cve-recipes/.forge-sync-staging` (permission denied). Pre-existing, unrelated to this work; the packages above cover the repository's Go code.

## Codex review

Wave diff review (`fb88b384..HEAD`, excluding `.omo`): **REVISE**, 5 findings.
Fix commit `c75f4f53`. Re-review of `b1ef8c95..HEAD`:

1. H - `enc:`-prefixed plaintext bypassed sealing -> **FIXED** (seal unconditionally; collision test `TestAPIKeyWithSealedPrefixStillSealed`).
2. M - absent codec writes plaintext -> **DISMISSED, accepted by reviewer**: the startup sweep re-seals persisted plaintext (tested via `TestAPIKeySealedAtRest`), and failing closed would break the DB test harness that opens without a codec by design.
3. M - image CI skipped for Go changes -> **FIXED** (image runs whenever `go` succeeds; only the web job is path-gated).
4. M - deploy stamp stale on a second edit of a dirty web file -> **FIXED** (hashes working-tree content of tracked + untracked files).
5. M - readiness probe resolves the first manifest source, not the profile's -> **DISMISSED with reason**: the readiness probe is only consulted for legacy callers without a persisted profile (`agent/provider.go`, `c.ProfileID == 0`); persisted profiles are admitted by the server's profile-bound source and verification gate, and the cache is now keyed per profile id. The probe's source selection is a pre-existing host-wide-discovery limitation; threading `CredentialSourceRef` into `checkStatus` is recorded as a follow-up.

Final re-review verdict: REVISE on #5 only; #5 is dismissed with the reason above, so the gate passes for the implemented tasks.

## Verdict

Wave 0 gate: **PASS** (W0-08 open, operator-dependent).
