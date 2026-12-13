# O-01 networking diagnosis (F-10b) - operator-only, no change made

- Date: 2026-12-13, host VPN: nordvpn status = Connected (Singapore, NordLynx)
- docker compose ps: forge-forge-1 Up (healthy), forge-postgres-1 Up (healthy); published 127.0.0.1:8787-8788
- Host hop FAILS: curl --max-time 5 http://127.0.0.1:8787/api/health -> timeout (28), 0 bytes
- Bridge hop FAILS: curl --max-time 3 http://172.18.0.3:8787/api/health -> timeout; ip route 172.18.0.3 dev br-94240bf7de20 src 172.18.0.1
- In-container hop OK: docker compose exec forge curl http://127.0.0.1:8787/api/health -> 200 {"ok":true,...}
- Conclusion: failing hop is host->Docker bridge (forge_default bridge CIDR 172.18.0.0/16, gateway 172.18.0.1). App itself healthy.
- Remediation: NO safe remediation selected by agent. A NordVPN allowlist for the bridge CIDR would send matching traffic OUTSIDE the VPN (split tunneling) - operator decision required per plan O-01. Agent ran no nordvpn allowlist, tailscale, or firewall changes.
- Rollback-safe check for operator: nordvpn status; curl host health; docker exec health. If operator adds a narrow port allowlist instead of subnet, re-test host curl + confirm target traffic still exits via VPN.
