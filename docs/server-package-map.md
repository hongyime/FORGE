# Server package map (SRV-1 inventory, 2026-12-14)

Base: `2b55bc2a`. The `server` root package is the integration hub: it owns
HTTP routing, the Manager/Engine lifecycle, campaign scheduling, and tool
registration, and it imports `db`, `agent`, `config`, `traffic`, and the
existing subpackages. Splitting it is safe only cluster-by-cluster behind
the precedent the tree already set: extract a small interface package first
(`phase`, `autopilot`), then move implementations behind it.

## Counts

| Scope | .go files | Non-test | Test |
|---|---|---|---|
| `server/` root | 601 | 262 | 339 |
| `server/phase/` | 2 | 1 | 1 |
| `server/autopilot/` | 3 | 2 | 1 |
| `server/feedsources/` | 14 | 8 | 6 |
| `server/distributed/` | 3 | 1 | 2 |
| `server/tunnel/` | 6 | 3 | 3 |
| `server/connectors/` | 10 | 9 | 1 |
| `server/evidence/` | 2 | 1 | 1 |
| `server/bus/` | 2 | 1 | 1 |

Largest root non-test files (LOC): `server.go` 4744, `server_mgmt.go` 2928,
`manager.go` 2194, `feed.go` 1564, `engine.go` 1410,
`cloud_assessment.go` 1159, `discovery_sources.go` 1145,
`orchestration.go` 960, `canary_storage.go` 944.

## Root clusters (non-test, by filename prefix)

| Cluster | Files | Coupling | Target / order |
|---|---|---|---|
| `cloudenum*` | 13 | Tool wrappers on `*Server`; parsers pure | `server/cloud` parser core first, wrappers last |
| `task*` | 11 | Core lifecycle (`Manager`/`Engine`) | stays root |
| `typed_*` | 10 | `typedLadderRunner` already behind `phase.Phase`/`autopilot.Runner` | move behind existing ifaces after geoip |
| `campaign*` | 8 | Scheduler + DB/outbox | `server/campaign` later; needs store iface |
| `recipe*` | 7 | Recipe layer + `s.m` traffic/proxy | `server/recipelayer` needs proxy iface |
| `cloudrecon*` + `cloud*` | 10 | Cloud assessment tools, `*Server` receivers | fold into `server/cloud` |
| `k8sreview*` | 5 | Tool wrappers | `server/cloud` tail |
| `finding*` | 5 | Finding workflow over DB | stays until store iface |
| `exfil*` | 5 | Sealed exfil, key handling pure parts | `server/exfil` leaf parts first |
| `credfacts*` | 5 | Parsers pure, recording via DB | parser core to `server/credfacts` first |
| `provider*` | 4 | LLM pool/breaker over profiles | stays (pool wiring in root) |
| `ioc*` | 4 | Graph logic over DB | later |
| `bannercve*` | 3 | Parsing core pure (`parseServiceBanner`); confirm/ssh tools on `*Server` | SRV-2 candidate: `server/banner` core |
| `geoip` | 1 | Lookup pure (config path only); tool wrappers on `*Server` | SRV-2 first move: `server/geoip` (done next) |
| `ptr_correlate` | 1 | `ptrCorrelator` own receivers; `record` writes via store | SRV-2 candidate after geoip |
| `canary_storage` | 1 | `StorageClient` iface + memory/S3 clients (19 own receivers) | SRV-2 candidate: `server/storage` |

## Dependency rules for moves

- Go forbids import cycles: subpackages must never import `server` root.
  Root imports subpackages (measured references at inventory: `phase` ~35,
  `autopilot` ~16, `distributed` ~11, `feedsources` ~10, `tunnel` ~4,
  `evidence` ~4, `connectors` ~3, `bus` ~2).
- A file whose funcs are `*Server` methods or call `s.m.*`/`s.Store`
  cannot move until that surface is behind an interface in the target
  package (the `phase`/`autopilot` precedent) or the pure core is split
  from the tool wrapper (the `geoip` precedent: pure `Lookup` moves,
  `geoipTool`/`seedGeoIPTools` wrappers stay in root).
- Each move is one commit: `git mv` (or split), qualified call-site
  updates, `go vet ./server/...`, targeted tests green, no behavior change.
  Test files move with their subject only when the subject's tests are
  in-package (`package server` tests move to `package <sub>`).

## Move order

1. `geoip` pure lookup -> `server/geoip` (SRV-2, immediate).
2. `bannercve` parsing core -> `server/banner`; `ptr_correlate` core ->
   `server/ptr`; `canary_storage` clients -> `server/storage`.
3. `credfacts` parsers, `exfil` sealed-blob leaf parts.
4. `typed_*` behind `phase`/`autopilot` ifaces; `cloudenum`/`cloudrecon`
   parser cores into `server/cloud`.
5. `campaign`, `recipe`, `task`/`finding`/`ioc` last: these need store and
   engine interfaces in the target packages first.
