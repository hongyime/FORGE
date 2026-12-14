# P0 observation checkpoint-000 (window start)

- window_start (UTC): 2026-12-14T13:24:12Z
- window_end (UTC): 2026-12-15T13:24:12Z
- build_sha (deployed binary, from /api/health version): 1b572136fc9f480b181a437f51db66b1c6d0d2b7
- observer_build_sha_note: sidecar git rev-parse reported `unknown` (workspace ownership in container); deployed SHA above is authoritative. Observer script change 7d6a1e0f is tooling-only, not in the binary.
- inside_compose_network_probe_command: `docker run -d --name forge-observe --restart unless-stopped --network forge_default -v $PWD:/work -w /work -e FORGE_OBSERVE_BASE=http://forge-forge-1:8787 golang:1.27-bookworm sh scripts/observe-run-contract.sh 86400 300`
- sample_interval_s: 300
- source: inside-compose-network, tokenless (GET /api/system/run-metrics exempt; bounded aggregates only). Timeline remains authenticated.

## Sample 1

- health=ok run_metrics=ok pass=1 fail=0 skip=0

## Pre-window live snapshot (13:09–13:27Z, for triage baseline)

- Crons trailing 24h: kev 10 no_op, lolbas 10 no_op, nuclei-templates 10 validated, gtfobins 6 no_op + 4 failed (transient fetch timeouts to codeload.github.com; self-recovers hourly).
- Last hour: kev no_op, lolbas no_op, nuclei validated, gtfobins failed (transient).
- Selfscan loop: cycles completed 10:24Z, 12:22Z (100k candidates, matches=0, confirm killed at budget with partials kept).
- Campaign loop: 2 tasks running; stale-lease requeue observed 12:41Z.
- Phase attempts trailing 24h: 1018 completed, 4 running at snapshot; last hour 121 completed, 8 running (in-flight).
- VPN: Connected (sg672.nordvpn.com). Host port 8787 unreachable from host (known O-01); in-network health OK.

## Checkpoint schedule

Hourly operator spot-checks (container health, nordvpn status, observer tail,
sync_runs/phase_attempts/tasks 1h counts, selfscan+campaign log lines).
Append checkpoint-NNN.md per check. Verdict at window close per
observation-template.md using exact-window SQL denominators.
