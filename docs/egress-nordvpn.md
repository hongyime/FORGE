# Egress: NordVPN tunnel + the FORGE egress gate

FORGE never starts, stops, or configures a host VPN. The operator owns the
tunnel; FORGE only verifies that campaign admission is not leaking out of the
operator's direct residential address.

## 3-command tunnel setup (NordVPN Linux CLI)

```sh
nordvpn login
nordvpn set killswitch on
nordvpn connect
```

Optionally pin DNS so queries do not leak outside the tunnel (recommended):

```sh
nordvpn set dns 1.1.1.1
```

These commands and the DNS syntax are the NordVPN Linux CLI help documented at
<https://support.nordvpn.com/hc/en-us/articles/20196094470929-How-to-install-the-NordVPN-app-on-Linux-distributions>
(`nordvpn login`, `nordvpn connect`, `nordvpn set killswitch on`,
`nordvpn set dns 1.1.1.1`).

## Why the tunnel and the proxy are different paths

- The NordVPN tunnel is a host-level route. Every process on the machine --
  including raw-socket tools such as nmap, sqlmap, hydra and nuclei -- leaves via
  the tunnel.
- FORGE's `global_proxy` / `web_search_proxy` settings are SOCKS5/HTTP proxy
  settings consumed by HTTP-ish paths only (the Bash tool's proxy environment,
  WebFetch, and recipe proxy transports). A tool that ignores proxy environment
  variables is not covered by these settings; it is covered by the tunnel.

Use the tunnel as the primary egress path and treat the proxy settings as a
secondary layer for HTTP-shaped tooling.

## Egress gate modes

`FORGE_EGRESS_GATE` selects the mode (`off`, `warn`, `enforce`); the persisted
`egress_gate` setting is the durable equivalent. The default is `warn`.

- `off` -- no probe is made.
- `warn` -- the gate probes `https://api.ipify.org?format=json` (5 s, no
  retries), and a second probe through the configured proxy when one is set.
  Failures and baseline matches record `kind=egress_warn` with a hashed IP (or
  the `unavailable` marker) and admission continues.
- `enforce` -- refuses when the direct probe equals
  `FORGE_EGRESS_RESIDENTIAL_BASELINE` (the tunnel is down and traffic would leak)
  even with the tunnel attestation set. Otherwise it requires either an effective
  proxy (proxy IP differs from the direct IP) or the explicit operator
  attestation:

  ```sh
  export FORGE_EGRESS_TUNNEL_OK=1
  ```

  The attestation is recorded as `kind=egress_tunnel_ok` and re-verified on every
  admission. `FORGE_EGRESS_ALLOW_DIRECT=1` is the last-resort off-ramp and only
  admits when no proxy and no tunnel attestation are configured; it never
  overrides a baseline match.

Set `FORGE_EGRESS_RESIDENTIAL_BASELINE` to the operator's direct residential IP.
It is strongly recommended with `enforce`: without it the gate can detect a
direct path only via the proxy/attestation checks. The gate does not classify an
exit IP's ASN; it detects direct residential egress and a down tunnel when a
baseline is configured.

No account credentials are stored in this repository, and FORGE never manages
the host VPN. See `docs/capability-program.md` for the broader autonomy
programme.

## Container group and host probe

The `forge` service runs with the host `nordvpn` group added
(`group_add`) so it can open the NordVPN socket for the connectivity probe.
The gid is host-specific: use `scripts/forge-compose.sh` (the only supported
Compose entrypoint) which resolves and validates `NORDVPN_GID` before
Compose interpolation -- exported environment first, then a literal decimal
in the compose `.env`, then `getent group nordvpn`. There is no numeric
default in `docker-compose.yml`; a direct `docker compose` run without a gid
fails closed. At boot, FORGE logs one sanitized VPN probe line
(`connected`/`unavailable`); this is observability only and never appears on
the public `/api/health` endpoint. Authenticated operators see VPN and
feed-intake freshness on `GET /api/system/campaign/telemetry`, and hosts can
check both the published port and that telemetry with
`scripts/ops-pipeline-probe.sh`.

NordVPN allowlists (split tunneling) send matching traffic outside the VPN.
Never add a Docker bridge CIDR allowlist to make a host health check pass
without an explicit operator decision: that bypasses VPN protection for the
matching traffic. See `.omo/qa/pipeline-audit/networking.md` for the
2026-12-13 diagnosis of the host-to-bridge failure.

## Automatic baseline + container-egress endgame (2026-12-14)

Host kill switch semantics: with the NordVPN kill switch **off**, a dropped
tunnel falls back to direct egress -- including container traffic, which
shares host routing (no separate network namespace). Kill switch **on**
blocks host-wide during outages, Tailscale/SSH/RDP included; that tradeoff
is an explicit operator decision, not a default.

`scripts/refresh-egress-baseline.sh` (user cron, every 15 min) keeps
`FORGE_EGRESS_RESIDENTIAL_BASELINE` in `.env` current: while the tunnel is
down it measures the public IP and, only on change, updates `.env` and
recreates the forge service (same image). While connected it no-ops -- the
home IP cannot be measured through the tunnel. Residual stale window: ISP
rotation during a long continuous tunnel session.

Structural endgame (operator decision, needs a NordVPN WireGuard private
key or OpenVPN service credentials placed in `.env` by the operator -- never
in chat or git): run a tunnel sidecar (e.g. Gluetun) as the network
namespace owner and attach the egress services (`forge`,
`selfscan-scope-refresh`) with `network_mode: service:<tunnel>`. Container
egress then fails closed by construction when the tunnel is down -- no
baseline needed, host VPN/Tailscale/SSH untouched either way. Until that
key is supplied, enforce + baseline + auto-refresh is the deployed posture.

A ready override ships at `docker-compose.tunnel.yml` (Gluetun sidecar,
ports moved to the tunnel container, `FIREWALL=on`). It is **opt-in and
untested pending credentials** -- the base compose path is unchanged and
`scripts/deploy-compose.sh` must not be used in tunnel mode (it pins the
base file); update binaries with the two-file `forge-compose.sh` command
documented in the override header.

Getting a NordVPN WireGuard private key (operator-only, ~2 minutes):

1. Log in at `my.nordaccount.com` -> NordVPN dashboard -> **Manual setup**
   (Setup instructions -> Manual setup -> WireGuard).
2. Pick a Singapore server; Nord generates a WireGuard config for it.
   Copy the `PrivateKey = ...` line. (Gluetun's NordVPN wiki documents the
   equivalent API method with a personal access token from the same
   dashboard; the generated config is the simpler path.)
3. Put it in the gitignored `.env` -- never in chat, never in git:
   `NORDVPN_WIREGUARD_PRIVATE_KEY=<key>` (optional:
   `NORDVPN_SERVER_COUNTRIES=Singapore`, `FORGE_TUNNEL_DNS=127.0.0.11`).
4. Activate: `./scripts/forge-compose.sh -f docker-compose.yml -f docker-compose.tunnel.yml up -d`
   then verify: in-container `/api/health`, DB connectivity (postgres by
   name), egress probe IP is a Nord exit, and stopping the tunnel
   container makes egress fail closed. Roll back with the base-file
   command in the override header.

Auto-connect vs kill switch (separate NordVPN settings, often conflated):
*auto-connect* only decides when the tunnel starts (boot/login); it does
not enable the kill switch. *Kill switch* decides what happens when the
tunnel drops unexpectedly: ON blocks host traffic (Tailscale/SSH/RDP
included -- the outage-incident class), OFF falls back to direct egress.
With the container tunnel, neither host setting matters to FORGE.
