# Tactical coverage waves 1-3

Date: 2026-11-22. No target names, addresses, or scan output.

## What landed

- Persisted ladder iterations and a deduped candidate queue. Report either
  starts the next in-scope scope/recon pass or records `campaign exhausted`.
  The planner is not started to choose that next target.
- Persisted tactical states: evade, privesc, persist, pivot, exfiltrate.
- Exploit attempts are recorded. Up to four recipes run. A total failure
  reopens enumerate and vuln at most twice.
- CVE recipes are selectable only after id, authorization, finding match, and
  destructive-command checks.
- Evasion posture records proxy and uTLS/Firefox only when a proxy is actually
  configured.
- Recon contract fact: DNS, TLS SAN, OSINT hosts, IP/ASN database status.
- OS-filtered privesc and LOLBins selection, bound 64, not a file-order eight.
- `persist-run-key` plus validated command variables. SAML forge only with
  credential-access approval and typed inputs; stored fact is a sha256 and length.
- Evidence manifest of handles, then the existing task-archive queue after the
  task is terminal.

## Commands

- `./scripts/test-with-pg.sh -count=1 -timeout 240s -run 'Test(CampaignDequeues|CampaignResumes|CampaignCancel|TacticalSkip|ExploitHillClimb|IntakeTypedTarget|TypedPostChain|TypedLadderEmits|TypedLadderTerminates|Persistence)'` -- PASS (server package).
- `go build -o /tmp/forge ./cmd/forge` -- PASS.
- `cd web && npm ci && npm run test && npm run check && npm run build:static` -- PASS (85 tests, Biome clean, 24 static pages).
- `./scripts/live-qa-preflight.sh` on this host -- FAIL closed on the runner check. VPN was not probed. No target traffic.

## Not claimed

Full `go test ./...` on this machine still fails in `forge/agent` and
`forge/agent/recipes` because gitignored `lolbin-*.exe.yaml` files under
`skills/cve-recipes/recipes` are not kebab-case. That is outside this change.
A synthetic campaign test in the same full run died with SQLSTATE 57P01 while
another Postgres reset was in progress; it was not re-run as a product failure.
