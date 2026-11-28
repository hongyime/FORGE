# Issues - lessons-learned-fixes

Problems and gotchas encountered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---

## Task 5
- Shared worktree carried other tasks' uncommitted edits in `server/server.go` (vault/AWS creds), `server/cloudenum.go`, new `server/feed/`, `server/vault*.go`. Committed only task-5 hunks; left the rest unstaged.

## F3 real manual QA (2026-10-29)
- The F3 QA script's login payload `{"password":"forge12345"}` returns 401; the product requires `{"username":"FORGE","password":...}` (server/auth.go:659, web login page sends "FORGE"). QA-script defect, not a code regression.
- F3 expected GET /api/tunnel/ws to be 404 unauthenticated; it is 401 (requireAuth wraps /api/*) and 404 only when authenticated, which is exactly what server/tunnel_route_test.go and plan IS-10 specify. Tunnel is disabled by default as intended.
- A duplicate F3 run held 127.0.0.1:18787 and container forge-f3-pg (55499) during verification; re-ran isolated on 18788/55599 and cleaned up both runs afterwards.
- Pre-existing untracked `server/feed/targets.txt` remains in the worktree (not produced by this QA run; created 16:19 by the concurrent run).

## 2026-10-29 -- execution issues (resolved / carried)
- RESOLVED: TestSchedulerFindingClaimsExactlyOnce was order-dependent (leaked schedulers from tests passing context.Background() advanced last_finding_id). Fixed by cancelling every test server ctx (todo 38); full suite passed twice.
- RESOLVED: control-node local launch (F2 blocker) -- fixed in 83af4265.
- CARRIED (known limitation): Docker image build and `nuclei -validate` are statically proven only; no image build/scan was run.
- CARRIED: distributed mode never exercised with a real Redis across two hosts; tests use a fake queue + shared Postgres.
- PRE-EXISTING (unrelated): agent/cli TestSmartPS1ShimResolvesToNodeTarget / TestSmartCmdShimResolvesToNodeTarget fail on Linux; untouched by this branch.
- PRE-EXISTING (unrelated): `npm run check` fails only on web/package.json Biome formatting; package.json untouched.
