# F3 -- Real manual QA

Environment: Windows 11, `forge` binary built with `-tags embedui` (frontend embedded), PostgreSQL 16 in container `forge-pg-test`, server on `127.0.0.1:8799`, Chromium 1243 (headless) driven through `playwright-core`.

## 1. Full Go suite -- fresh database

A first full run against the long-lived dev DB produced 6 failures; each passes in isolation, and the whole suite is green on a **fresh** database. That proves the failures were accumulated dev-DB state, not regressions from this plan.

```
docker exec forge-pg-test psql -U forge -d forge -c "CREATE DATABASE forge_verify;"
FORGE_PG_DSN=postgres://forge:forge@127.0.0.1:5432/forge_verify?sslmode=disable go test -p 1 ./...
```

Result (**SUITE EXIT=0**), every package ok:

```
ok forge/agent  ok forge/agent/cli  ok forge/agent/creds  ok forge/agent/honeypot
ok forge/agent/recipes  ok forge/agent/rules  ok forge/cmd/forge  ok forge/config
ok forge/db  ok forge/enrich  ok forge/evidence  ok forge/guard  ok forge/intercept
ok forge/llmpool  ok forge/llmrec  ok forge/mcphttp  ok forge/notify  ok forge/report
ok forge/server  ok forge/sidequestion  ok forge/traffic
```

Artifact: `.omo/qa/F3-fresh-db.txt`

Dev-DB rerun (contaminated) artifact, kept for transparency: `.omo/qa/F3-full.txt`

## 2. Web gates

| Command | Result |
|---|---|
| `npm run check` | exit 0 -- 0 errors, 117 warnings (baseline 124, so warnings **decreased**) |
| `npm run check:i18n` | exit 0 -- all 5 locales match (2628 keys) |
| `npm run test` (vitest) | exit 0 -- 7 files, 29 tests passed |
| `npm run build:static` | exit 0 |
| `bash scripts/verify-protected-files.sh` | exit 0 |

Artifact: `.omo/qa/F3-full.txt`

## 3. Live API QA (seeded task 65)

```
GET /api/tasks/65/ioc-graph?hops=3   (Bearer JWT)
nodes=11 edges=14 rejected=1
types=[account,asn,domain,email,hash,ip,org,task,tls_cert,url]
```

IS-4 / IS-5 probes:

```
duplicate example.com domain nodes = 1   (Example.COM + example.com collapsed)
CDN node in nodes = 0
CDN node in rejected = 1                 (assets.cloudfront.net -> cdn_or_shared_host)
edges with evidence ref = 14
nodes with first/last seen = 11
```

Artifacts: `.omo/qa/14-ioc.json`, `.omo/qa/14-dup.txt`

Other endpoints:

- `GET /api/tasks/65/case` -> timeline rows carry `id` (and `tool`) -- `.omo/qa/15-case.json`
- `GET /api/tasks/65/evidence/file?path=scans%2Flogin.txt` -> `200`, 66 bytes, `text/plain`, `nosniff` -- `.omo/qa/18-file.bin`
- `GET ...?path=..%2F..%2Fetc%2Fpasswd` -> **400** -- `.omo/qa/18-traversal.txt`

## 4. Browser QA (real embedded UI, real login, real backend)

Script: `.omo/qa/_browser.js` (playwright-core against the embedded UI). Login used the real form (password + terms checkbox + submit); redirect landed on `/function/tasks`.

| Screenshot | Observable |
|---|---|
| `login.png` | login page renders; no logo image |
| `2-sidebar.png` | brand is **text only** ("FORGE"); no logo raster; nav = Dashboard, Tasks, Findings, Traffic, Assets + LLM, Agents, MCP, Skills, Tools, Notifications, Logs, System settings. **No** Chat/Commands/LLM Records/Sync/Workspace/Intercept/Asset-intercept |
| `3-nav.png`, `4-sidebar.png` | same nav, wider capture |
| `5-tabs.png` | task tabs = Sessions, Overview, Exploration path, Broadcast, Findings, Retests, Test assets, Asset coverage graph, **IOC Graph**, Report, Case. **No intercept tab** |
| `16-ioc-graph.png` | force graph renders 11 colored nodes; edges carry rotated `relation NN%` labels; legend "Entity types" with per-type counts; "Excluded pivots (1)" panel |
| `16-empty.png` | empty state on a task with no entities (no crash) |
| `17-case.png` | case tab with pivot-chain table, evidence table, UTC timeline |

Visual verification was performed by inspecting the images (not by trusting filenames); the findings above are what the screenshots show.

## 5. Cleanup

Server process, QA data dir, screenshots and helper scripts are under `.omo/qa/` (gitignored). The postgres test container and the `forge_verify`/`forge_schema_fresh` databases are QA-only resources and are removed after this run.
