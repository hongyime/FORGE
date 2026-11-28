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
