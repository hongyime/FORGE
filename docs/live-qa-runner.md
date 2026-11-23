# Approved live-QA runner

NordVPN is device-wide on Linux. A host may run live validation only when the
operator has explicitly approved it and confirmed its management path remains
safe while the VPN is connected. A dedicated runner is preferred, but the
production host may be approved when it meets that condition.

`forge-work preflight` refuses to probe NordVPN unless
`FORGE_LIVE_QA_RUNNER=1`. `scripts/live-qa-on-runner.sh` exits before preflight
when that variable is unset; the marker is an operator designation, not a
bypass.

## Runner setup

1. Use a host with a management path that will remain available while NordVPN
   owns the default route (a second NIC, console, or out-of-band session).
   Confirm this before approving the host.
2. Install `nuclei`, `ffuf`, `masscan`, and `nmap` on the runner.
3. Point the runner at the same PostgreSQL the campaign uses, without printing
   the DSN. `docker exec forge-postgres-1 pg_isready` must succeed there.
4. Copy the operator target list to the runner's `feed/targets.txt`. Do not
   commit that file.
5. On the approved runner, verify NordVPN yourself, then:

```sh
FORGE_LIVE_QA_RUNNER=1 ./scripts/live-qa-on-runner.sh
```

6. Start a bounded validation wave only after that command prints `Preflight: OK`
   with no `--allow-no-vpn` or `--allow-empty-targets`. If it fails, disconnect
   NordVPN on the runner and record the failed check. Do not send target traffic.
