# Approved live-QA runner

Live QA on this host uses the `forge-vpn-tunnel` Gluetun sidecar. FORGE and
target-facing QA commands enter its Docker network namespace; the host default
route, DNS, SSH, and other services never enter the VPN. Gluetun's firewall is
enabled and the runner fails closed if its healthy WireGuard interface or
namespace-local DNS disappears.

`forge-work preflight` refuses to probe a VPN unless the runner is explicitly
attested. On this host it checks the sidecar's health, `tun0`, local DNS, and a
public egress IP distinct from the host. This is an actual tunnel check, not an
attestation bypass.

## Runner setup

1. Keep the external WireGuard environment at
   `~/.config/forge/vpn/wireguard.env`, mode `0600`, owned by the runner user.
   It contains `WIREGUARD_PRIVATE_KEY=...`; it is never stored in the repo.
2. Attest this host at `~/.config/forge/live-qa-runner.env`, mode `0600`:

```sh
FORGE_LIVE_QA_RUNNER=1
```

3. Install `nuclei`, `ffuf`, `masscan`, and `nmap` on the runner. `masscan`
   needs only `cap_net_raw,cap_net_admin` on its binary.
4. Point the runner at the same PostgreSQL the campaign uses, without printing
   the DSN. `docker exec forge-postgres-1 pg_isready` must succeed there.
5. Copy the operator target list to the runner's `feed/targets.txt`. Do not
   commit that file.
6. Verify the isolated runner:

```sh
./scripts/forge-vpn-qa.sh status
./scripts/forge-vpn-qa.sh kill-switch-test
```

`kill-switch-test` brings only `tun0` down, proves a namespace request cannot
egress, then restarts only the sidecar and reruns preflight. It never changes a
host route, host DNS, or host firewall.

Start a bounded validation wave only after `status` prints `Preflight: OK` with
no `--allow-no-vpn` or `--allow-empty-targets`. Run every target-facing command
through the namespace wrapper, for example:

```sh
./scripts/forge-vpn-qa.sh exec nuclei -l /operator-private/in-scope-targets.txt -rl 5
```

`up` and `down` affect only the Gluetun sidecar; Docker's `restart:
unless-stopped` makes the sidecar resume after host boot. If any check fails,
do not send target traffic; record the failed check and repair the isolation.
