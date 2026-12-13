# T-14 SSH/RDP enrollment trace (F-16 code portion)

Date: 2026-12-13. Method: code trace + existing test coverage. No new
enrollment path was added because both services already have deterministic,
tested routes.

## SSH (port 22)
- Intentionally absent from service-dispatch rules (documented in
  server/service_dispatch_test.go): the deterministic foothold router in
  server/foothold_flows.go sprays hydra+rockyou-class flows directly in the
  typed exploit phase. Coverage: TestSelectFootholdFlows
  (server/foothold_flows_test.go), typed exploit tests seeding
  "22/tcp open ssh" facts (server/typed_exploit_test.go:259,333).
- credential_services.go:25 registers ssh (NeedsLogin) ahead of databases.

## RDP (port 3389)
- agent/rules/service-dispatch.yaml `service-dispatch-rdp` dispatches the
  service-attack-recipes `rdp-spray` recipe (skills/service-attack-recipes/
  recipes/rdp-spray.yaml) against in-scope rdp services.
- Coverage: server/service_dispatch_test.go matrix row for rdp/3389.

## Outcome aggregation by service type (read-only query)
Facts recorded by the credential/foothold flows live in exploration_nodes
(kind + payload). Slice outcomes without exposing targets:

```sql
SELECT payload->>'kind' AS service_key, state, count(*)
FROM exploration_nodes
WHERE kind = 'fact'
  AND payload->>'kind' IN ('ssh','rdp','postgres','mysql','mongodb','redis','ftp')
GROUP BY 1, 2
ORDER BY 1, 2;
```

## Live proof (O-02)
Not run by the agent: requires `./scripts/live-qa-preflight.sh` passing with
no bypass flags. On this host the published-port check cannot pass while
NordVPN drops host-to-bridge traffic (see networking.md), so O-02 remains
operator-blocked. No live credential attempt was made.
