# P0 observation checkpoint-003 (container tunnel activated; mid-window binary swap noted)

- Tunnel override activated by operator request with operator-supplied
  NordVPN WireGuard key (sg642.nordvpn.com primary; sg706/sg697 fallbacks
  documented, not used). Activation:
  `scripts/forge-compose.sh -f docker-compose.yml -f docker-compose.tunnel.yml up -d`
- Verified live after activation: Gluetun public IP 187.15.101.165
  (Singapore); FORGE `/api/health` ok from inside tunnel namespace; egress
  IP observed from forge container == tunnel exit (not residential
  baseline); PostgreSQL reachable by service name (6 tasks reloaded);
  observer samples continuous (144/144 ok at activation).
- Fail-closed property is by construction (forge + selfscan-scope-refresh
  share the tunnel netns; no route exists when tunnel is down). Not
  destructively tested (tunnel not killed in prod).
- MID-WINDOW BINARY SWAP (not by this session): window3 started on
  34f35f9a; forge:local was rebuilt to 7f1150d0 (~9h before activation,
  parallel full-send session) and reused as-is for tunnel activation with
  no rebuild by this session. HEAD has since advanced further
  (b797f587 at time of writing). Observer samples remained continuous ok.
  Verdict at close must segment by deployed SHA or restart the window
  after the parallel session lands; do not claim single-SHA evidence.
- Egress posture now: enforce + attestation + residential baseline (kept
  as belt-and-braces); host NordVPN state no longer affects FORGE egress.
