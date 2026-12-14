# P0 observation checkpoint-002 (restart on egress-enforce build)

- Previous windows aborted for deployments, samples retained:
  window1 10/10 ok (samples-window1-aborted.log),
  window2 12/12 ok (samples-window2-aborted.log, 14:10:42Z start).
- window_start (UTC): 2026-12-14T15:07:39Z
- window_end (UTC): 2026-12-15T15:07:39Z
- build_sha (deployed binary, /api/health): 34f35f9a3c990bc5abcf56a60e856dceb6e35d89
- Egress: FORGE_EGRESS_GATE=enforce + FORGE_EGRESS_TUNNEL_OK=1 (operator
  privacy directive 2026-12-14; home IP must never egress). Enforce refuses
  campaign admission when the egress probe fails or the tunnel is not
  attested/effective. FORGE never configures VPN/routes (no Tailscale/SSH/RDP
  impact; the earlier breakage was a rolled-back routing allowlist trial,
  a different mechanism). Residual limit: attestation-only enforce cannot
  detect a direct leak when the probe is reachable via the home IP; true
  leak detection needs FORGE_EGRESS_RESIDENTIAL_BASELINE=<home IP> in .env,
  supplied by the operator (not measured by toggling the VPN).

## Sample 1 (new window)

- health=ok run_metrics=ok pass=1 fail=0 skip=0
