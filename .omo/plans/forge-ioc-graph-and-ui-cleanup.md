# forge-ioc-graph-and-ui-cleanup - Work Plan

## TL;DR (For humans)
You'll get (1) the AGENTS.md rule you voided removed (with the protected-files manifest re-hashed), (2) a lean console: logo + chat + dormant approval UI + secondary views stripped from the nav and routes, (3) a full Maltego-style IOC graph -- typed/colored/iconified nodes, edges labeled with relation + confidence, first/last-seen, canonicalization, CDN/shared-hosting exclusion, rejected-pivot recording, and click-through links to the supporting evidence/activity row -- backed by new local evidence extraction plus RDAP/whois enrichment for ASN/org + registrar and target TLS-cert capture.

Why this approach: the IOC graph is the product's "investigation" surface, so it gets a real node-link canvas reusing the already-installed `@antv/g6` (same engine as the coverage graph -- no new dependency). Data for the missing entity types is added at the source (enrich + evidence), not faked in the UI.

What it will NOT do: it will not touch the backend guard/intercept audit API (only its dormant UI), will not remove the task "sessions" tab or the task-scoped chat API (that's how you watch agents work), will not add paid third-party services, and will not edit `references/`.

Effort: XL (multi-session; 19 implementation todos + 4 final verifiers).
Risk: medium -- wide frontend route removal with cross-links, plus new DB tables and outbound RDAP/whois (gated, rate-limited).
Decisions: RDAP/whois allowed (owner). UI removal = chat + logo + intercept + asset-intercept + commands + llm-records + sync + workspace (owner delegated "everything that makes sense"; everything else is kept).

## Scope

### Affected user and ideal state
Affected user: **Bryan (the operator)** -- drives FORGE from the dashboard, watches tasks run, investigates findings, and pivots through discovered entities. Secondary: **the downstream worker agent** that executes this plan with zero interview context.

Ideal state (IS) rows:
- IS-1: Sidebar shows only working surfaces -- no "对话/chat", no logo image, no foreign brand, no dormant approval or secondary links.
- IS-2: IOC view renders a Maltego-style graph -- typed/colored/iconified nodes, edges labeled relation + confidence, bounded expansion.
- IS-3: Every edge links back to its supporting evidence file / activity row (click-through).
- IS-4: Entities carry first/last-seen timestamps and are canonicalized (no duplicate domain/IP/hash variants).
- IS-5: CDN/shared-hosting nodes excluded by default; rejected pivots recorded and viewable (why an entity did not expand).
- IS-6: AGENTS.md no longer forbids deleting LICENSE/NOTICE/provenance files; `policy/protected-files.sha256` stays consistent.
- IS-7: No regression -- `go build`, `go vet`, full Go suite, `npm run check` (0 errors), `npm run test`, `npm run build:static` all green; other pages unaffected.

Gap (GAP) rows (difference from today):
- GAP-1 (->IS-1): logo.png/logo.svg rendered at `app-sidebar.tsx:45`, `(auth)/login/page.tsx:100`, `(auth)/setup/page.tsx:77`; chat + 6 other nav entries exist in `sidebar-items.ts`.
- GAP-2 (->IS-2): case-tab renders a flat pivot-chains table, no graph canvas.
- GAP-3 (->IS-3): IOC edge `evidence` is a bare prefix ("asset:<id>" / "evidence:<hash>"); timeline has no activity id; no file open link.
- GAP-4 (->IS-4): `ioc_graph.go` has no first/last-seen, no canonicalization; `QueryByTask` SELECT omits `created_at`.
- GAP-5 (->IS-5): no CDN/shared-hosting exclusion; no rejected-pivot storage.
- GAP-6 (->IS-6): AGENTS.md line 72 still present.
- GAP-7 (->IS-7): full P11-6 taxonomy has no data source (enrich does DNS + HTTP title only; no whois/RDAP, no TLS cert capture, no email/account extraction).

### Must have
- Remove AGENTS.md line 72 and recompute its hash in `policy/protected-files.sha256`.
- Remove the logo image from all three render sites and delete `web/public/logo.png` + `web/public/logo.svg`.
- Remove nav entries + routes + mock handlers + i18n keys for: chat, commands, llm-records, sync, workspace, intercept, asset-intercept.
- Add `ioc_entities` and `ioc_rejected_pivots` tables; populate cert/ASN/org/registrar/email/account via enrich + evidence extraction + RDAP/whois.
- Maltego-inspired IOC graph (typed/colored/iconified nodes, labeled edges with confidence, click-to-pivot, first/last seen, evidence link) + case-tab click-through.
- Canonicalization, CDN/shared-hosting exclusion, rejected-pivot recording, explicit evidence references.

### Must NOT have
- Do NOT remove the task "sessions" tab, the task-scoped `/api/tasks/{id}/chat*` API, or the transcript/activity view -- that is how the operator watches agents work.
- Do NOT remove the backend guard/intercept audit API or its DB tables (only the dormant UI).
- Do NOT add any paid third-party service or SaaS dependency (RDAP/whois is a public protocol over stdlib HTTP).
- Do NOT edit `references/`, `LICENSE`, `NOTICE`, or `.agents/*`.
- Do NOT weaken or delete existing tests to make the build pass.
- Do NOT rename the entity graph into the asset graph -- IOC entities live in a new `ioc_entities` table, not as asset rows.

## Verification strategy
- Backend: `go build ./...`, `go vet ./...`, `go test -p 1 ./...` green; focused `go test ./server -run 'IOC|Canonical|CDN'`; live curl of `GET /api/tasks/{id}/ioc-graph` against a seeded DB (postgres container) asserting nodes/edges include cert/ASN/email + first/last seen + excluded CDN node recorded as rejected.
- Frontend: `npm run check` (0 errors; the 124 pre-existing warnings must not grow), `npm run test`, `npm run build:static`, `npm run check:i18n`; browser QA of the sidebar (no logo, no removed entries) and the IOC graph tab (nodes render, node click opens sheet, evidence link works).
- Protected files: `bash scripts/verify-protected-files.sh` exits 0 after the AGENTS.md edit.

## Execution strategy
Four waves, in order. Within a wave, independent todos may run in parallel; later waves depend on earlier. No subagents (owner instruction) -- all work done inline.

- **Wave 1 (docs + UI cleanup):** todos 1-6. Independent of the backend; can land first and be committed separately.
- **Wave 2 (IOC backend):** todos 7-15. Depends on nothing from Wave 1; builds the data + graph engine.
- **Wave 3 (IOC UI):** todos 16-19. Depends on Wave 2 (endpoint + edge payload shape).
- **Final verification wave:** F1-F4, after all todos, run in parallel, ALL must approve.

Dependency matrix: 2<-(none) . 3,4,5<-(nav definition in todo 2's neighbor) . 6<-3,4,5 . 7<-none . 8<-7 . 9,10<-none . 11,12,13<-7,8 . 14<-8,9,10,11,12,13 . 15<-none . 16,17,18<-14,15 . 19<-16,17,18.

## Todos

### Wave 1 -- docs + UI cleanup

- [x] 1. Remove the voided AGENTS.md rule and re-hash the protected-files manifest
  - References: `AGENTS.md` line 72 (`不要删除 LICENSE,NOTICE,溯源或贡献历史文件`); `policy/protected-files.sha256` (hash `dbd3b49b...` for AGENTS.md); `scripts/verify-protected-files.sh`.
  - Acceptance criteria: AGENTS.md no longer contains that line; `bash scripts/verify-protected-files.sh` exits 0; the manifest's AGENTS.md hash equals `sha256sum AGENTS.md`.
  - QA (happy): `sha256sum AGENTS.md` output matches the manifest line; `bash scripts/verify-protected-files.sh; echo $?` -> `0`. Evidence path: `.omo/qa/1-verify-protected.txt`.
  - QA (failure): temporarily append a marker line to AGENTS.md, run verify -> exits non-zero, then revert. Evidence path: `.omo/qa/1-verify-fail.txt`.
  - Commit: `docs(agents): drop the license/notice/provenance preservation rule`.
  - Recommended task executor category: quick (single-file edit + hash recompute).

- [x] 2. Remove the logo/brand images from all surfaces
  - References: `web/src/app/(main)/_components/sidebar/app-sidebar.tsx:45`; `web/src/app/(auth)/login/page.tsx:100`; `web/src/app/(auth)/setup/page.tsx:77`; files `web/public/logo.png`, `web/public/logo.svg`.
  - Acceptance criteria: no `<img src="/logo...">` remains in `web/src`; sidebar shows `APP_CONFIG.name` text (optionally a lucide icon); both public files deleted; grep for `logo.png|logo.svg` returns no render sites.
  - QA (happy): `npm run build:static` exits 0; browser: sidebar shows "FORGE" text with no image, login/setup pages render with no image. Evidence path: `.omo/qa/2-sidebar.png`.
  - QA (failure): grep for `/logo.png` in `web/src` returns only nothing; if any remains, fix and re-grep. Evidence path: `.omo/qa/2-grep.txt`.
  - Commit: `refactor(web): remove logo images, show text brand`.
  - Recommended task executor category: quick (3 small edits + 2 file deletions).

- [x] 3. Remove the standalone chat page and repoint its references
  - References: nav entry `web/src/navigation/sidebar/sidebar-items.ts:70`; route `web/src/app/(main)/chat/page.tsx`; cross-links `web/src/components/finding-retest-panel.tsx:86,135`, `web/src/app/(main)/function/findings/_components/findings-table.tsx:281`, `web/src/components/approval-records.tsx:74`; mock handlers `web/src/lib/mock/handler.ts` (`/chat`, `/chat/mentions`); client methods in `web/src/lib/api.ts` (conversation create/list/send only -- keep task-scoped `chatStatus`/`stopChat`).
  - Acceptance criteria: `/chat` nav entry and page dir removed; every `/chat?c=` or `/chat` href is removed or repointed to the owning task's sessions tab (`/function/tasks/detail?id=<task>&tab=sessions`); `api.ts` drops only the global conversation methods; `npm run check` 0 errors.
  - QA (happy): `npm run build:static` 0; browser: sidebar has no 对话 entry; findings retest "view session" navigates to the task sessions tab. Evidence path: `.omo/qa/3-nav.png`.
  - QA (failure): `npm run check` catches an unresolved `/chat` import/href (route no longer exists) -> fix until 0 errors. Evidence path: `.omo/qa/3-check.txt`.
  - Commit: `refactor(web): remove global chat page, repoint conversation links`.
  - Recommended task executor category: visual-engineering (multi-file frontend route removal with cross-links).

- [x] 4. Remove the secondary nav pages (commands, llm-records, sync, workspace)
  - References: `sidebar-items.ts:74,75,77,78`; route dirs `web/src/app/(main)/function/{commands,llm-records,sync,workspace}/page.tsx`; any imports/links to `/function/commands`, `/function/llm-records`, `/function/sync`, `/function/workspace` (grep first); mock handlers for those paths.
  - Acceptance criteria: nav entries removed; page dirs deleted; `grep -rn "/function/(commands|llm-records|sync|workspace)" web/src` returns no render sites; build/check green.
  - QA (happy): `npm run build:static` 0; sidebar shows only dashboard/tasks/findings/traffic/assets in the 功能 group. Evidence path: `.omo/qa/4-sidebar.png`.
  - QA (failure): `npm run check` reports unresolved links/imports -> fix until clean. Evidence path: `.omo/qa/4-check.txt`.
  - Commit: `refactor(web): remove secondary operator views`.
  - Recommended task executor category: visual-engineering.

- [x] 5. Remove the dormant approval UI (intercept + asset-intercept) and dead approval components
  - References: `sidebar-items.ts:91,92`; route dirs `web/src/app/(main)/system/intercept/{page.tsx,assets/page.tsx}`; task-detail `web/src/app/(main)/function/tasks/detail/page.tsx` (intercept tab + `TAB_VALUES` + `interceptPendingCount`), `_tabs/intercept-tab.tsx`; dashboard links `web/src/app/(main)/dashboard/page.tsx:1213,1225` (`/system/intercept/approvals`); components `web/src/components/approval-records.tsx`, `web/src/components/approval-execution-focus.tsx` -- delete ONLY after verifying they become unreferenced (remaining refs in `sessions-tab.tsx`, `transcript.tsx`, `notify/_components/stat-tile.tsx` must be handled: keep the transcript's inline approval rendering or stub it, do not break sessions-tab).
  - Acceptance criteria: no nav/tab/page for intercept; `grep -rn "intercept" web/src` returns no user-facing route/tab (backend API refs in `lib/api.ts` may remain if harmless, else remove); sessions-tab still renders; build/check green.
  - QA (happy): `npm run build:static` 0; browser: task detail has no "拦截" tab, system group has no 拦截规则/资产拦截. Evidence path: `.omo/qa/5-tabs.png`.
  - QA (failure): `npm run check` + `npm run test` catch dangling imports of deleted components -> fix until green. Evidence path: `.omo/qa/5-check.txt`.
  - Commit: `refactor(web): remove dormant approval UI surfaces`.
  - Recommended task executor category: visual-engineering.

- [x] 6. Prune i18n keys and mock data for removed routes, then verify the frontend
  - References: `web/src/i18n` (chat/intercept/secondary-view namespaces); `web/src/lib/mock/handler.ts`; `npm run check:i18n` script; `npm run check` (124 pre-existing warnings must not grow).
  - Acceptance criteria: `npm run check:i18n` exits 0; removed namespaces don't leave broken keys; `npm run check` 0 errors and <=124 warnings; `npm run test` 29-> (may drop if tests referenced removed pages) passes; `npm run build:static` 0.
  - QA (happy): run all three scripts, capture exit codes. Evidence path: `.omo/qa/6-web.txt`.
  - QA (failure): a stale key/reference fails `check:i18n` -> remove and re-run. Evidence path: `.omo/qa/6-i18n.txt`.
  - Commit: `chore(web): prune i18n and mocks for removed routes`.
  - Recommended task executor category: quick.

### Wave 2 -- IOC backend

- [x] 7. Add `ioc_entities` and `ioc_rejected_pivots` tables to the embedded schema
  - References: `db/schema.sql` (idempotent, go:embed applied on boot; assets table at ~line 70-103 shows the column/index style); `db/assets.go` for scan style.
  - Acceptance criteria: `CREATE TABLE IF NOT EXISTS ioc_entities(id bigserial pk, task_id bigint, type text, value text, canonical text, raw_value text, first_seen timestamptz, last_seen timestamptz, attrs jsonb default '{}', source text, source_ref text, confidence double precision default 0, created_at timestamptz default now(), unique(task_id,type,value))` + index on `(task_id,type)`; `ioc_rejected_pivots(id, task_id, entity_type, entity_value, reason, created_at, unique(task_id,entity_type,entity_value))`. Boot applies cleanly on a fresh DB.
  - QA (happy): `go test -p 1 ./db/...` green (schema applied in test harness); `psql \d ioc_entities` shows columns. Evidence path: `.omo/qa/7-schema.txt`.
  - QA (failure): boot against an existing DB runs the idempotent DDL without error (no duplicate-table). Evidence path: `.omo/qa/7-idempotent.txt`.
  - Commit: `feat(db): add IOC entity and rejected-pivot tables`.
  - Recommended task executor category: unspecified-high (SQL + Go schema test).

- [x] 8. Add store methods for IOC entities and rejected pivots
  - References: `db/assets.go` (UpsertXxx style, `normalizeTaskAssetIDs`, tx usage); `db/exploration.go` (activity scan style).
  - Acceptance criteria: `UpsertIOCEntity(taskID, type, value, canonical, firstSeen, lastSeen, attrs, source, sourceRef, confidence)`, `ListIOCEntities(taskID, type, limit)`, `RecordRejectedPivot(taskID, type, value, reason)`, `ListRejectedPivots(taskID)`. Idempotent upsert (bump `last_seen`, keep earliest `first_seen`).
  - QA (happy): focused `go test ./db -run IOC` green. Evidence path: `.omo/qa/8-db.txt`.
  - QA (failure): duplicate upsert does not create a second row (unique constraint honored). Evidence path: `.omo/qa/8-dup.txt`.
  - Commit: `feat(db): IOC entity + rejected-pivot store methods`.
  - Recommended task executor category: unspecified-high.

- [x] 9. Canonicalization helpers
  - References: `server/ioc_graph.go` (current builder); `golang.org/x/net` v0.61.0 in go.mod (use `idna`); `net.ParseIP`, `net/url`.
  - Acceptance criteria: `canonDomain` (lowercase, trim, strip trailing dot, idna ASCII, keep full label -- do not strip www unless it is a dedupe-only key), `canonIP` (`net.ParseIP(...).String()`), `canonHash` (lowercase hex), `canonURL` (parse, lowercase scheme+host, keep path), `canonEmail` (lowercase domain part, keep local part). Unit-tested.
  - QA (happy): `go test ./server -run Canon` green. Evidence path: `.omo/qa/9-canon.txt`.
  - QA (failure): `canonIP("2001:0db8::1")` returns `2001:db8::1`; `canonDomain("WWW.Example.COM.")` returns `www.example.com`. Evidence path: `.omo/qa/9-fail.txt`.
  - Commit: `feat(ioc): canonicalization helpers`.
  - Recommended task executor category: quick.

- [x] 10. CDN / shared-hosting deny-list and exclusion helper
  - References: `server/ioc_graph.go`; config surface pattern in `db/config.go`.
  - Acceptance criteria: a static map of CDN/hosting domains/orgs (cloudflare, akamai, fastly, amazonaws, cloudfront, googleusercontent, github.io, netlify, vercel, herokuapp, azurewebsites, msedge, incapsula, imperva, sucuri, stackpath, alicdn, qiniu) with a `isCDNOrSharedHost(domain, org, asn) bool` helper; a config override list (e.g. `FORGE_IOC_CDN_ALLOW` or config.json `ioc_cdn_exclude` extra entries). Excluded entities are still recorded as rejected pivots, not silently dropped.
  - QA (happy): `go test ./server -run CDN` green; a `cdn.example.com` (CNAME->cloudflare) entity is excluded and recorded. Evidence path: `.omo/qa/10-cdn.txt`.
  - QA (failure): a non-CDN domain is NOT excluded. Evidence path: `.omo/qa/10-neg.txt`.
  - Commit: `feat(ioc): CDN/shared-hosting exclusion list`.
  - Recommended task executor category: quick.

- [x] 11. TLS certificate capture in enrich
  - References: `enrich/enrich.go` (`doHTTP`, `buildClient` uses InsecureSkipVerify + proxy -- note: proxy MITM hides the real cert, so cert capture must use a DIRECT `tls.DialWithDialer` to the target, not the proxied client).
  - Acceptance criteria: new `ProbeTLS(id, host)` job does `tls.Dial` to `host:443` (5s timeout, `InsecureSkipVerify=true` but read `PeerCertificates`), extracts subject CN, issuer CN, DNSNames (SAN), NotBefore/NotAfter, SerialNumber, FingerprintSHA256; writes an `ioc_entities` row `type='tls_cert'`, `value=fingerprint`, `attrs` = the cert fields, `source='tls'`, `source_ref=host`, confidence 0.95. Gated by RoE like HTTP probe.
  - QA (happy): live: `go test ./enrich -run TLS` green; against a local TLS listener, the entity is written with SAN populated. Evidence path: `.omo/qa/11-tls.txt`.
  - QA (failure): a non-443/no-TLS host records a rejected pivot (reason `tls_unavailable`), does not crash the worker. Evidence path: `.omo/qa/11-neg.txt`.
  - Commit: `feat(enrich): capture target TLS certificates`.
  - Recommended task executor category: unspecified-high.

- [x] 12. RDAP / whois enrichment for ASN/org and registrar
  - References: `enrich/enrich.go` (worker pool, cooldown, RoE gating); stdlib `net/http` only (no new dep).
  - Acceptance criteria: `ProbeASN(id, ip)` GETs `https://rdap.arin.net/registry/ip/<ip>` (fallback to the RDAP bootstrap for the region) and writes `type='asn'`/`type='org'` entities (value = AS number / org handle, attrs = name/country), source `rdap`, confidence 0.8; `ProbeRegistrar(id, domain)` GETs `https://rdap.org/domain/<domain>` and writes `type='registrar'` (attrs = registrar name, created/updated/expires), source `rdap`, confidence 0.7. Reuse the existing 5-min cooldown + rate limit (<=1 rps, timeout 6s); failures record rejected pivots (`rdap_unavailable`), never crash.
  - QA (happy): live: `go test ./enrich -run RDAP` green (against a mocked rdap endpoint or `httptest`); a seeded IP/domain yields asn/org/registrar entities. Evidence path: `.omo/qa/12-rdap.txt`.
  - QA (failure): rdap 404/429 -> rejected pivot recorded, worker continues. Evidence path: `.omo/qa/12-neg.txt`.
  - Commit: `feat(enrich): RDAP whois for ASN, org, registrar`.
  - Recommended task executor category: unspecified-high.

- [x] 13. Email and account extraction from evidence
  - References: `server/evidence_export.go` (`buildEvidenceManifest` walks `tasks/<id>/`, `evidenceFile{path,size,sha256}`); `server/case_workspace.go`.
  - Acceptance criteria: an extractor walks evidence files (cap 1 MiB each, text-ish extensions) and regex-extracts emails (`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`) and account/usernames (from `credentials`-shaped evidence or explicit `username`/`account` keys); writes `type='email'`/`type='account'` entities with `source_ref` = the evidence file path (that exact path is what the UI links back to); dedupes by canonical value. Runs on-demand in the IOC graph handler (and/or at evidence-write time).
  - QA (happy): `go test ./server -run Extract` green; a fixture file containing `bob@example.com` yields one email entity with `source_ref` = the fixture path. Evidence path: `.omo/qa/13-email.txt`.
  - QA (failure): binary files / >1MiB files are skipped without error. Evidence path: `.omo/qa/13-neg.txt`.
  - Commit: `feat(ioc): extract emails and accounts from evidence`.
  - Recommended task executor category: unspecified-high.

- [x] 14. Rewrite the IOC graph builder to merge assets + entities + hashes with full semantics
  - References: `server/ioc_graph.go`; `server/case_workspace.go` (`caseAssetTypes`, evidence hashes); `db/assets.go` (add `created_at` to `QueryByTask` SELECT so first-seen is available); `db/exploration.go` (`Activity.ID`).
  - Acceptance criteria: `buildIOCGraph` now (a) merges asset-derived nodes + `ioc_entities` rows + evidence-file hashes; (b) canonicalizes every node value; (c) carries `first_seen`/`last_seen` on nodes (assets: `created_at`/`last_seen`; entities: their columns; hashes: evidence file mtime or now); (d) excludes CDN/shared-hosting nodes and records them as rejected pivots; (e) gives every edge a structured `evidence` object `{asset_id?, activity_id?, file_path?}` instead of a bare prefix; (f) keeps bounded hop expansion + 500-edge cap. Handler `taskIOCGraph` calls `ListIOCEntities`, `ListRejectedPivots`, and the evidence extractor. Update `ioc_graph_test.go`.
  - QA (happy): live curl `GET /api/tasks/{id}/ioc-graph` on a seeded task returns nodes with `first_seen`/`last_seen`, canonical values, a `tls_cert`/`asn`/`email` node, an excluded CDN node in `rejected` array, and edges whose `evidence` has a `file_path`/`activity_id`. Evidence path: `.omo/qa/14-ioc.json`.
  - QA (failure): a canonicalized duplicate (e.g. `Example.COM` vs `example.com`) collapses to one node; a CDN node appears only in rejected, not nodes. Evidence path: `.omo/qa/14-dup.json`.
  - Commit: `feat(ioc): full entity graph with canonicalization, seen timestamps, CDN exclusion, evidence refs`.
  - Recommended task executor category: deep-low (cross-module merge with evidence/asset/entity sources; decisions settle-able from the code read).

- [x] 15. Surface activity IDs in the case timeline for click-through
  - References: `server/case_workspace.go` (`caseEvent`, `ActivityList`); `db/exploration.go:87-98` (`Activity.ID`).
  - Acceptance criteria: `caseEvent` gains `id` (activity id) and `tool`; `taskCase` fills them; the case-tab timeline type (`web/src/app/(main)/function/tasks/detail/_tabs/case-tab.tsx`) reads `id` for anchor/linking.
  - QA (happy): `go test ./server -run Case` green; curl `/case` timeline rows include `id`. Evidence path: `.omo/qa/15-case.json`.
  - QA (failure): rows with no activity id (none -- all activities have ids) -- assert id always present. Evidence path: `.omo/qa/15-neg.txt`.
  - Commit: `feat(case): expose activity ids in the timeline`.
  - Recommended task executor category: quick.

### Wave 3 -- IOC UI

- [x] 16. Add a Maltego-style "IOC Graph" task-detail tab
  - References: `web/src/app/(main)/function/tasks/detail/page.tsx` (add `"ioc"` to `TAB_VALUES` + a `TabsTrigger` + a `TabsContent`); `_tabs/coverage-graph-tab.tsx` (the G6 v5 force-layout pattern to copy: `dynamic import("@antv/g6")`, `d3-force`, kind->color/icon map, click->sheet); `web/src/lib/types.ts` (add `IOCGraphNode`/`IOCGraphEdge` with first_seen/last_seen/attrs/evidence); `web/src/lib/api.ts` (add `taskIOCGraph(taskId)`).
  - Acceptance criteria: a new tab "IOC Graph" renders a force-directed node-link canvas: nodes colored/iconified by type (domain/ip/url/hash/tls_cert/asn/org/registrar/email/account/task), edges labeled `relation` with confidence; node click opens a right sheet showing type, canonical value, first/last seen, attrs, and an evidence link + a "pivot" (re-fetch with `?seed=<node>`); a legend overlay; CDN-rejected list visible.
  - QA (happy): browser: open a task with IOC data -> graph renders, clicking a node opens the sheet with first/last seen + evidence link; `?seed=` pivot expands. Evidence path: `.omo/qa/16-ioc-graph.png`.
  - QA (failure): empty graph shows the empty state (no crash). Evidence path: `.omo/qa/16-empty.png`.
  - Commit: `feat(web): Maltego-style IOC graph tab`.
  - Recommended task executor category: visual-engineering.

- [x] 17. Case tab: click-through pivot chains + evidence links
  - References: `web/src/app/(main)/function/tasks/detail/_tabs/case-tab.tsx` (current pivot-chains table at lines 198-228 and IOC/evidence sections); `IOCEdge.evidence` object from todo 14.
  - Acceptance criteria: the pivot-chains table's source/target cells become links: a node link -> the IOC graph tab (with seed), an `evidence.file_path` -> the evidence file link, an `evidence.activity_id` -> jump to the timeline row (anchor by id). Keep the table as the dense list alongside the graph tab.
  - QA (happy): browser: clicking a pivot edge's evidence link opens the file/scrolls to the activity row; clicking a node opens the IOC tab. Evidence path: `.omo/qa/17-case.png`.
  - QA (failure): an edge with no evidence renders no link (no broken href). Evidence path: `.omo/qa/17-neg.png`.
  - Commit: `feat(web): click-through pivot chains in the case tab`.
  - Recommended task executor category: visual-engineering.

- [x] 18. Evidence-file open link (verify or add a GET file endpoint)
  - References: `server/evidence_export.go` (export zip; no single-file GET exists yet -- confirm by grep `evidence` routes in `server/server.go`).
  - Acceptance criteria: a `GET /api/tasks/{id}/evidence/file?path=<rel>` (or reuse an existing one if found) serves the evidence file with a safe relative-path guard (no `..`), used by the UI evidence links.
  - QA (happy): curl the endpoint returns the file bytes with correct content-type. Evidence path: `.omo/qa/18-file.bin`.
  - QA (failure): `?path=../../etc/passwd` -> 400 (path traversal blocked). Evidence path: `.omo/qa/18-traversal.txt`.
  - Commit: `feat(server): serve a single evidence file`.
  - Recommended task executor category: quick.

- [x] 19. Frontend verification for the IOC UI
  - References: `web/src/lib/api.ts`, `web/src/lib/types.ts`, `web/src/lib/mock/handler.ts` (add `/tasks/{id}/ioc-graph` mock if mock mode used), i18n keys for the new tab.
  - Acceptance criteria: `npm run check` 0 errors (warnings <=124), `npm run test` green, `npm run check:i18n` green, `npm run build:static` 0.
  - QA (happy): capture all four exit codes. Evidence path: `.omo/qa/19-web.txt`.
  - QA (failure): a missing i18n key fails `check:i18n` -> add key and re-run. Evidence path: `.omo/qa/19-i18n.txt`.
  - Commit: `test(web): cover the IOC graph surface`.
  - Recommended task executor category: quick.

## Final verification wave
Runs after ALL todos; in parallel; ALL must APPROVE; surface results and wait for explicit okay before declaring complete.

- [x] F1. Plan compliance audit -- verify every todo above is implemented, every acceptance criterion met, and no scope creep (no extra features, no removed-but-needed surface). Evidence: `.omo/qa/F1-compliance.md`.
- [x] F2. Code quality review -- `go vet ./...`, `gofmt -l` empty, `npm run check` 0 errors, no debug/log leftovers, no dead code; lsp_diagnostics clean on changed files. Evidence: `.omo/qa/F2-quality.txt`.
- [x] F3. Real manual QA -- full suite `go test -p 1 ./...` + `npm run test` + `npm run build:static`; live curl of `/api/tasks/{id}/ioc-graph` against a seeded postgres container; browser pass over sidebar (no logo/removed entries) and the IOC graph tab. Evidence: `.omo/qa/F3-*.{txt,json,png}`.
- [x] F4. Ideal-state fidelity -- walk IS-1...IS-7 one by one against delivered behavior; any shortfall becomes new `- [ ] N.` todos, never a note. Evidence: `.omo/qa/F4-fidelity.md`.

## Commit strategy
One atomic commit per todo (19 commits + any fixups), each with the message given in the todo. Run `git log --oneline -20` before the first commit to match the existing conventional-commit style (`feat(scope): summary`, `refactor(web): ...`, `test(web): ...`). Do not commit `.omo/qa/*` artifacts. Protect the `policy/protected-files.sha256` change in its own reviewed commit (todo 1) so the AGENTS.md edit and the manifest hash are coupled and verifiable.

## Success criteria
| IS row | Delivered by todo(s) | Proving QA scenario | Evidence path |
|--------|----------------------|---------------------|---------------|
| IS-1 (lean sidebar, no brand) | 2,3,4,5,6 | sidebar shows text brand, no removed entries | `.omo/qa/3-nav.png`, `.omo/qa/5-tabs.png` |
| IS-2 (Maltego-style graph) | 16 | graph renders typed/colored nodes + labeled edges | `.omo/qa/16-ioc-graph.png` |
| IS-3 (click-through evidence) | 15,17,18 | node/edge -> evidence file / activity row | `.omo/qa/17-case.png`, `.omo/qa/18-file.bin` |
| IS-4 (first/last seen + canonical) | 9,14 | curl shows first_seen/last_seen + canonical nodes | `.omo/qa/14-ioc.json`, `.omo/qa/9-canon.txt` |
| IS-5 (CDN exclude + rejected pivots) | 10,14 | CDN node appears only in rejected | `.omo/qa/14-dup.json` |
| IS-6 (AGENTS.md rule removed, manifest consistent) | 1 | verify script exits 0 | `.omo/qa/1-verify-protected.txt` |
| IS-7 (no regression) | F3 | full Go + web suites green | `.omo/qa/F3-*.txt` |
