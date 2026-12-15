# P0 observation checkpoint-005 (GeoIP real lookup landed, brokers unitized; window4 intact)

- Window4 continues on deployed binary a9b09392 (samples continuous ok
  across the geoip-env forge recreate; sample 132 at 2026-12-15T15:37Z).
  No binary deploy in this checkpoint — GeoIP code lands on main and
  activates at the post-verdict deploy so window4 stays single-SHA.
- GeoIP: placeholder Lookup replaced with real geoip2-golang reader
  (path-keyed lazy cache; city + optional ASN). Configured-but-missing
  DB now errors honestly (test updated). Real-DB gated test passes:
  8.8.8.8 -> US, ASN 15169.
- Databases: GeoLite2-City.mmdb (49MB) + GeoLite2-ASN.mmdb (8.7MB) in
  gitignored data/geoip/ (P3TERX weekly mirror of MaxMind GeoLite2;
  refresh by re-download). .env sets container paths
  /app/data/geoip/*.mmdb; compose passthrough added; forge recreated
  same-image with env live (file visible in-container).
- Brokers: systemd user units forge-broker-{claude,codex,copilot,
  opencode,kiro-cli,agy} installed (~/.config/systemd/user + repo copies
  in scripts/forge-brokers/), all enabled+active, Linger=yes so they
  start at boot. Sockets 0600 in $XDG_RUNTIME_DIR/forge, visible in
  container at /run/forge-brokers + /run/forge-agy-broker. The earlier
  setsid processes were replaced by the units. Per-profile verification
  turns in System > LLM remain an operator step.
- Deploy freeze until window4 verdict (2026-12-16T04:42:21Z): any
  redeploy splits the baseline; deploy-compose.sh is tunnel-aware, so
  the post-verdict deploy (incl. GeoIP binary) is safe when scheduled.
