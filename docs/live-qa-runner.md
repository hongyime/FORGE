# Dedicated live-QA runner

NordVPN on Linux is device-wide. Connecting it on the primary development host
changes the default route and has already broken that host's RDP/SSH path.
Live validation therefore runs only on a separate machine.

## What this host must not do

- Do not run `nordvpn connect` here.
- Do not add SSH, RDP, or management-subnet allowlists to make a host-wide
  tunnel usable. That still captures matching traffic in both directions.
- Do not start a final validation wave from this checkout.

`forge-work preflight` refuses to probe NordVPN unless `FORGE_LIVE_QA_RUNNER=1`.
`scripts/live-qa-on-runner.sh` exits before preflight when that variable is unset.

## Runner setup

1. Use a machine whose management path is not the interface NordVPN will own
   (a second NIC, a console, or an out-of-band session). Confirm you can still
   log in after a manual `nordvpn connect` on that machine only.
2. Install `nuclei`, `ffuf`, `masscan`, and `nmap` on the runner.
3. Point the runner at the same PostgreSQL the campaign uses, without printing
   the DSN. `docker exec forge-postgres-1 pg_isready` must succeed there.
4. Copy the operator target list to the runner's `feed/targets.txt`. Do not
   commit that file.
5. On the runner, connect NordVPN yourself, then:

```sh
FORGE_LIVE_QA_RUNNER=1 ./scripts/live-qa-on-runner.sh
```

6. Start a bounded validation wave only after that command prints `Preflight: OK`
   with no `--allow-no-vpn` or `--allow-empty-targets`. If it fails, disconnect
   NordVPN on the runner and record the failed check. Do not send target traffic.
