# Diagnosis: Live-QA preflight and VPN/Tailscale connectivity

Date: 2026-11-08 | Repo: `/home/bryan/Projects/forge` | Status: CONFIRMED

## Symptom Contract

- **Expected:** Forge can be restarted only after the mandatory live-QA preflight passes, while the operator's Tailscale/RDP access remains available.
- **Observed:** The reported preflight failure listed disconnected NordVPN and missing `masscan`; the current host state has both prerequisites restored, but Tailscale is offline while NordLynx is active.
- **Scope:** Host-level networking and tooling; the repository preflight itself is currently passing.
- **Onset:** Reported before this investigation; exact first occurrence is unavailable.
- **Repro:** `./scripts/live-qa-preflight.sh` and the host network diagnostics below.

## Evidence

1. `./scripts/live-qa-preflight.sh` reports `Preflight: 4 passed, 0 failed, 0 skipped` and passes VPN, targets, binaries, and PostgreSQL checks.
2. `command -v masscan` resolves to `/usr/bin/masscan`; `nuclei` and `ffuf` also resolve from `/home/bryan/go/bin`.
3. `nordvpn status` reports `Status: Connected`, server `sg692.nordvpn.com`, technology `NORDLYNX`.
4. `tailscale status` reports this host `prawn-3410` as `offline` and warns it cannot connect to the Tailscale coordination server.
5. `tailscale netcheck` reports `UDP: false`, no IPv4 address, and `Nearest DERP: unknown (no response to latency probes)`.
6. `nordvpn settings` reports NordVPN Firewall enabled and NordLynx routing enabled; auto-connect is disabled, Tailscale's `100.64.0.0/10` subnet and UDP/TCP port `41641` are allowlisted.
7. `tailscaled` is active and enabled, and local RDP is listening on `*:3389`; therefore the remaining failure is upstream Tailscale reachability, not a stopped service or absent RDP listener.
8. Forge's container and `forge-postgres-1` are healthy, but no host listener exists on `127.0.0.1:8080`; this does not prevent the preflight from passing and is separate from the reported VPN/tooling gate.
9. `tailscale ping 100.84.195.24` times out repeatedly, confirming that peer reachability is currently unavailable rather than merely a stale status display.

## Root Cause

The original mandatory preflight failure was environmental: the host temporarily lacked a connected NordVPN session and/or could not resolve `masscan` on `PATH`. Those conditions are no longer present. The separate access-risk is that NordVPN's active NordLynx firewall/routing path is preventing Tailscale from reaching its coordination/DERP endpoints (`UDP: false`, no DERP), even though the Tailscale daemon and RDP listener are running.

## Why It Was Not Obvious

The Forge preflight checks only the VPN provider, target feed, required binaries, and PostgreSQL. It does not check Tailscale coordination or RDP reachability, so it can pass while remote access is degraded. Also, `masscan` is now installed and the VPN is now connected, so rerunning the preflight no longer reproduces the reported failure.

## Fix Options

| Option | Changes | Risk | Recommendation |
|---|---|---|---|
| A | Leave the network unchanged; do not reconnect or restart VPN automatically; use the already-passing preflight. | Lowest; no further RDP disruption. | Immediate safe state; selected for this run. |
| B | Change NordVPN firewall/routing or add more allowlists for Tailscale control/DERP traffic. | Could expose traffic or alter the route and still disrupt RDP. | Do only with an explicit maintenance window and rollback plan. |
| C | Extend the Forge preflight with a non-mutating Tailscale/RDP warning check. | Low runtime risk, but it changes the acceptance gate and host assumptions. | Consider separately; not required to restore the reported preflight. |

## Verification Plan

1. Run `./scripts/live-qa-preflight.sh`; require all four checks to pass.
2. Confirm `masscan`, `nuclei`, and `ffuf` resolve from `PATH`.
3. Confirm `nordvpn status` remains connected without issuing a connect/disconnect command.
4. Confirm `tailscaled` remains active and RDP continues listening on port 3389.
5. Do not restart Forge or mutate VPN settings until Tailscale reachability is restored or a safe maintenance window is approved.

## Recurrence Guard

The repository preflight should remain non-mutating and should not automatically connect NordVPN. A future host preflight may report Tailscale/RDP health separately, but it should not change VPN state or restart services.
