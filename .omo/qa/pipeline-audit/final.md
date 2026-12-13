# T-16 final verification — pipeline audit fixes

Date: 2026-12-13 (Asia/Singapore). Code base: 06749368. Deployed revision:
ae5d71c11ee0e91a98c4c5fb5c5cc2bff175c079 (this file's docs commit follows;
no functional change after deployment).

## Tickets
- T-01 done: irreversible drops persist on intake failure; selected lines retained (mixed valid/unresolvable VPN-down test passes).
- T-02 done: 2s,4s,8s,16s,32s,60s backoff on intake HTTP failure only; success resets; throttled failure logging.
- T-03 done: scripts/forge-compose.sh resolves/validates NORDVPN_GID (env > literal .env > getent), compose interpolates required value fail-closed, deploy script shares resolver, boot probe logs sanitized VPN state. Shell test PASS; compose config renders gid 985 from operator .env.
- T-04 done: authenticated telemetry gains vpn_state/vpn_checked_at (30s cache), last_successful_feed_intake_at (null when none), consecutive_intake_failures, last_intake_failure_class. /api/health unchanged (regression tests).
- T-05 done: campaign_work_items.last_error (+ ALTER IF NOT EXISTS); admission failure sets done/attempts+1/last_error atomically; terminal release records no error; attach clears it.
- T-06 done: status=running persisted at actual start (post preflight+capacity); first_run_at untouched (timeout-only; nil preserved in test).
- T-07 done (sanitize + trace): rejected.log appends pass sanitizeFeedRejectionReason; raw 40P01 text maps to intake_error. No retry added: no reproduced 40P01 transaction (see deadlock-trace.md).
- T-08 done: scripts/ops-pipeline-probe.sh + fake-dependency test PASS (healthy/host-timeout/401/disconnected/streak/stale/missing/grace/token; banned nordvpn/docker/tailscale never called).
- T-09 done (diagnosis): retention classified `storage/database changed` for pre-2026-12-12T14:37Z history (volume creation instant); code search found only correct 7-day purge. No code change. D-01 remains an operator decision (recommendation recorded).
- T-10 done (measurement): not enough data (<24h, 8 tasks). No capacity change.
- T-11/T-15 done: dead claim path + test-only constants removed (dead-code.md).
- T-12 done: heartbeat default/fallback 600; idempotent repair of <600; >600 unchanged (db tests pass).
- T-13 done: 24h cross-producer DNS-negative cache via target_leases kind=dns_negative; ClaimTargetLease consults it; required shortcut comment present; expiry tested.
- T-14 done (code trace): SSH via foothold flows, RDP via service-dispatch-rdp — both existing and tested. No new path. Outcome SQL recorded in service-enrollment.md.
- O-01 done (diagnosis): host->bridge hop fails while VPN connected; in-container healthy. No allowlist/firewall/VPN change made. Operator decision still required for host-port access (allowlist would bypass VPN).
- O-02 blocked (correctly not run): live-qa-preflight FAIL (FORGE_LIVE_QA_RUNNER not 1; nuclei/ffuf/masscan missing on host PATH). Targets PASS (1184).
- D-01 operator gate: not taken by agent.

## Commands and results
- bash scripts/test-forge-compose.sh — PASS
- bash scripts/test-ops-pipeline-probe.sh — PASS
- Focused PG tests (in-container network; host->bridge blocked by O-01):
  db lease/DNS/heartbeat/schema PASS; server feed/telemetry/boot/admission/
  campaign PASS (35 tests in the targeted run).
- Full PG suite (./... in container network): all packages PASS except
  TestMITREMappingCoversCVERecipes and TestOutcomeGuards/no_new_tool...,
  both failing only on `git ls-files` exit 128 (container dubious
  ownership); both PASS on host.
- Full hermetic suite (host, test-clean-env): timed out at 30m in
  forge/server. Stack dump shows tests queued behind disposable-DB helpers
  deriving a DSN via docker inspect to the unreachable bridge IP — the
  pre-existing O-01 host condition, in untouched test-helper paths. The same
  server suite passes completely when a reachable test DB is provided (above).
  Recorded as environment limitation, not a code failure.
- go vet ./server ./db — clean. go build ./cmd/forge — PASS.
- web: npm run check PASS (1 pre-existing warning), npm run test PASS,
  npm run build:static PASS (host SWC binding cache needed a 0755 cache dir).
- git diff --check over the three fix commits — clean.

## Deployment (live verification)
- Built candidate image at ae5d71c1 (labelled), tagged previous forge:local
  as rollback, adopted candidate, recreated only the forge service via
  scripts/forge-compose.sh. Postgres container/volume untouched.
- docker compose ps: forge Up (healthy), postgres Up (healthy).
- In-container GET /api/health: 200 {"ok":true,"version":"ae5d71c1..."} —
  small liveness-only payload, no VPN/target/task fields.
- Boot log: `[vpn] boot probe: connected`.
- Unauthenticated telemetry: 401 {"error":"authentication is required"}.
  Authenticated telemetry fields are covered by endpoint unit tests; no
  admin credential is present in container env to mint a live token here.
- Data preserved across recreate: tasks=8 before and after; server_logs
  grew (17,736 -> 17,850); campaign_work_items.last_error present;
  tasks.plan_heartbeat_seconds min=600, none <600.
- Host http://127.0.0.1:8787 still times out while NordVPN is connected
  (O-01). The live system is serving correctly inside the container and via
  Docker health; host-published access awaits the operator allowlist
  decision. scripts/ops-pipeline-probe.sh on this host currently reports
  the missing-jq prerequisite correctly.
- feed/targets.txt (1185 lines at deploy time; 1184 non-empty per
  preflight) and feed/scope.txt untouched throughout.
