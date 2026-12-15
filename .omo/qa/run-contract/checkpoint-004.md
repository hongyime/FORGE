# P0 observation checkpoint-004 (window4: tunnel-netns observer, endpoints stored, brokers up)

- window3 stranded at 144 pass / 19+ fail after tunnel activation moved
  forge netns (samples-window3-stranded.log retained; backup also at
  ~/forge-observe-backup.log). Observer restarted per operator Option B
  into the tunnel netns (`--network container:forge-vpn-tunnel`).
- window_start (UTC): 2026-12-15T04:42:21Z
- window_end (UTC): 2026-12-16T04:42:21Z
- build_sha (deployed binary, /api/health): a9b0939231a611fed28c799251e7c3ea1f86a6a6
  (parallel session's deployed HEAD; this session deployed no new binary)
- Endpoints: NORDVPN_SERVER_HOSTNAMES in .env now lists all three
  operator-supplied Singapore endpoints (sg642 primary, sg706 + sg697
  fallbacks). Gluetun multi-hostname verified live: tunnel recreated and
  reconnected with a fresh Singapore exit IP.
- Brokers: all 6 host CLI brokers started (claude, codex, copilot,
  opencode, kiro-cli, agy) via setsid/nohup, logs under
  ~/.local/state/forge-brokers/. Initial bind failed on a root-owned
  $XDG_RUNTIME_DIR/forge dir (leftover from Dec 13); recreated bryan-owned
  0700, all six sockets now bind 0600 and are visible inside the forge
  container at /run/forge-brokers + /run/forge-agy-broker after a forge
  recreate (same image; mount inode refreshed). Persistence caveat:
  setsid processes, not systemd units — reboot/login restart required;
  per-profile verification turns in System > LLM remain an operator step.
- deploy-compose.sh now layers docker-compose.tunnel.yml automatically
  when a WireGuard key is present in env/.env (value never printed), so
  future deploys cannot silently revert forge to host routing.
- Host NordVPN: NOT uninstalled (operator question). Daemon idle/disconnected
  costs nothing, keeps a manual fallback path, and avoids firewall-rule
  cleanup risk on the Tailscale/SSH/RDP host. Revisit only after tunnel
  mode has run unattended for weeks.
- Backup pair verified present: jwt.key host file + forge-pgdata volume.
- GeoIP: no GeoLite2-City.mmdb found in checked paths; optional item skipped.

## Sample 1 (window4)

- health=ok run_metrics=ok pass=1 fail=0 skip=0
