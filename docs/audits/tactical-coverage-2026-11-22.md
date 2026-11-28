# FORGE tactical coverage audit -- 2026-11-22

## Basis and method

This is a read-only code audit of the local `main` checkout at
`6ab68140e4733a5c2fb2fa32e96228d02d7e8d39`.  The objective's stated base
(`cd54cd64`) is stale: at audit time `main` and `origin/main` were identical
(0 ahead, 0 behind), so no origin difference changes a verdict.  No rebase,
commit, push, or source change was made.

**Verification update (2026-11-22):** the report was subsequently amended
with full repository verification and a live-QA preflight. No target traffic
was sent: the live run is blocked until VPN routing is isolated from this
host's management connections.

The live deterministic path is the typed-goal ladder, selected before the
legacy planner at `server/goals.go:73-80` and dispatched by
`server/typed_goal.go:120-152`.  This distinction matters: `agent.PhaseMachine`
contains a hill-climb/pivot implementation, but repository-wide call-site
search found only its constructor and tests, not a production construction
site; it is therefore not credited as live coverage.

Focused evidence was run successfully:

```
go test ./traffic -run 'Test(ClientHelloJA3Fixtures|ImpersonatingTransportHTTP2Golden|ProxyPresentsChromeClientHello)$' -count=1
go test ./agent -run 'TestPhaseMachine' -count=1
go test ./server -run 'Test(TypedGoalPhaseLadderCreatesRowsWithoutLLM|TypedReconDomainRunsDNSAndConnectors|TypedDomainLadderEnumerateToVulnWithNuclei|TypedExploitRunsSQLiRecipeWithHandoff|TypedPostRunsPersistenceAfterFoothold|TypedReportGeneratesArtifacts|TaskArchivePackageFilesRoundTrip|PersistenceRecipesLoad|RecipeGenerator_GenerateCVERecipe)$' -count=1
```

All three commands passed.  They prove the named units, not an end-to-end
engagement against a live target.

## 1. Coverage matrix

| Tactical category | Implemented | Partial / stubbed / dead | Missing | Evidence quality and verdict |
| --- | --- | --- | --- | --- |
| 1. Reconnaissance | Domain recon runs DNS A/AAAA/MX/NS/TXT, crt.sh, Wayback, urlscan and a top-100-port nmap scan (`skills/recon-recipes/recipes/domain-recon.yaml:1-55`), through the live runner which records facts and assets (`server/typed_recon.go:51-107`). | IP goals use only `ptr_correlate` (`skills/recon-recipes/recipes/ip-recon.yaml:1-14`). TLS-SAN expansion exists but is a `fingerprint` recipe and is not selected by the typed recon runner (`skills/web-discovery-recipes/recipes/tls-san-expansion.yaml:1-25`; `server/typed_recon.go:110-121`). A GeoIP tool exists but its seeder is not called in the startup seeding list (`server/geoip.go:104-118`; `server/server.go:440-486`). | No live typed IP/ASN-map handoff; no guaranteed TLS SAN collection. | Tests cover domain connectors and port scan: `server/typed_recon_test.go:134`, `server/typed_recon_test.go:385`. **Partial** -- useful domain recon, but the stated passive DNS/TLS/OSINT/IP-ASN set is not complete for all target types. |
| 2. Discovery | Enumerate consumes recon facts/assets, caps to 32 open ports, fingerprints services, fingerprints HTTP on 80/443, and runs corpus-selected nuclei templates (`server/typed_enumerate.go:40-60`, `server/typed_enumerate.go:83-249`). The service recipe uses bounded `nmap -sV` (`skills/service-enum-recipes/recipes/port-service-enum.yaml:1-14`). | The caps mean this is intentionally bounded rather than exhaustive; this is an operational limitation, not dead code. | No additional gap required for the requested active service/fingerprint/template-discovery core. | Branch and ladder tests cover web/nuclei behavior: `server/typed_enumerate_test.go:96`, `server/typed_enumerate_test.go:355`. **Covered** -- the requested core is wired recon facts -> active discovery -> persisted matches. |
| 3. Weaponization | `RecipeGenerator` fetches CISA KEV, matches nuclei templates, and generates CVE recipe files (`server/recipe_generator.go:38-86`, `server/recipe_generator.go:125-175`). | The live exploit runner loads only `web-attack-recipes`, `service-attack-recipes`, and `chain-recipes` (`server/typed_exploit.go:59-80`), not `cve-recipes`; generated KEV recipes are consequently not dispatched by the ladder. Generated recipes are read-only nuclei checks followed by an LLM handoff, not payload/gadget qualification (`server/recipe_generator.go:145-175`). | No live KEV-template qualification -> selected exploit/payload chain; no deterministic gadget or payload-selection stage. | Unit tests cover generator output, not typed-ladder execution of it: `server/recipe_generator_test.go:105`, `server/recipe_generator_test.go:153`. **Partial** -- generation exists, but the capability is disconnected from the run that needs it. |
| 4. Initial Access | The live exploit phase is gated on authorization plus a persisted finding and runs matching web/service/chain recipes (`server/typed_phase_gate.go:53-71`, `server/typed_exploit.go:27-132`). | It stops after the first usable recipe in each pack (`server/typed_exploit.go:80-127`). The requested fallback/pivot logic exists only in the unconstructed `agent.PhaseMachine` (`agent/phase_state.go:433-507`). | No live four-tier hill-climb and no live exploit-to-enumeration re-entry when a candidate fails. | Tests cover a SQLi handoff and skipped/no-finding cases: `server/typed_exploit_test.go:110`, `server/typed_exploit_test.go:68`. **Partial** -- a constrained initial-access attempt exists, not the required deterministic fallback ladder. |
| 5. Defense Evasion | The recipe invoker registers each command host with the task persona and rewrites proxy-capable scanner commands (`server/recipe_invoker.go:86-110`; `server/recipe_layer.go:111-133`). The proxy uses uTLS upstream (`traffic/mitm.go:20-58`), supports the Firefox target (`traffic/impersonate/dialer.go:37-100`), and applies browser-specific HTTP/2 settings/order (`traffic/h2_transport.go:25-50`, `traffic/h2_transport.go:90-144`). | Proxy routing is enabled only when traffic capture supplies a proxy address; otherwise it is header-only (`server/recipe_layer.go:116-123`). Firefox is one rotating persona, not the deterministic default (`server/httprealism.go:69-89`, `server/httprealism.go:124-141`). It is cross-cutting transport behavior, not a ladder phase. | No required gap in the underlying uTLS/H2 mechanism; no assurance that every run uses Firefox or capture. | Exact Firefox JA3 hash is asserted at `traffic/impersonate/dialer_test.go:122-147`; wire-frame golden tests are at `traffic/h2_transport_test.go:24-70`. **Partial** -- technically end-to-end when capture is enabled, but conditional and not a deterministic evade phase. |
| 6. Privilege Escalation | The post phase includes `privesc-recipes` (`server/typed_post.go:28-38`), whose repository has 20 GTFOBins SUID/sudo recipe files and Windows privesc recipes. | The post executor runs at most eight recipes from a pack (`server/typed_post.go:322-336`). The 15 Windows LOLBins recipes are in `lolbins-recipes` (`skills/lolbins-recipes/SKILL.md:1-30`) but that pack is absent from `typedPostPacks` (`server/typed_post.go:31-38`). Windows privesc is uploaded-tool enumeration rather than the requested LOLBins set (`skills/privesc-recipes/recipes/win-privesc-enumerate.yaml:1-100`). | No live execution path covering the requested 20 Linux + 15 Windows set on a foothold. | Recipe-level Linux/Windows tests exist: `agent/recipes/linux_privesc_test.go:48`, `agent/recipes/privesc_windows_recipes_test.go:12`; no test proves typed-post dispatch of the whole catalog. **Partial** -- catalog coverage exceeds live orchestration coverage. |
| 7. Persistence | The post pack includes `persistence-recipes` (`server/typed_post.go:31-38`), with crontab and systemd/Windows-service recipes (`skills/persistence-recipes/recipes/persist-cron.yaml:1-20`; `skills/persistence-recipes/recipes/persist-service.yaml:1-22`). | The live variables are built from task/host/url only (`server/typed_post.go:272-301`), while the persistence recipes require command/binary variables; unavailable variables are skipped by the common executor (`server/typed_post.go:304-393`). A SAML forge tool exists (`server/samltool.go:81-145`) but its seeder is not present in startup's seeding calls (`server/server.go:440-486`). | No Registry Run Key recipe; no wired SAML assertion-forgery path; no demonstrated typed-post execution of configured persistence payloads. | Persistence recipe load/guard tests: `server/persistence_recipes_test.go:116`, `server/persistence_recipes_test.go:178`; typed-post persistence test: `server/typed_post_test.go:29`. **Partial** -- cron/systemd definitions exist but required Windows Run Key and SAML coverage are absent from the live loop. |
| 8. Lateral Movement / Pivot | Post includes `lateral-recipes-ad` (`server/typed_post.go:31-38`), with AD movement recipes such as pass-the-hash, Kerberoast, WinRM/WMI/DCOM (`skills/lateral-recipes-ad/SKILL.md:20-37`). A separate feed-neighborhood scanner can masscan queued public /24s (`server/discovery_sources.go:640-721`). | AD recipes require credential/AD-specific handles and hand off irreversible action; the typed post vars do not derive those handles (`skills/lateral-recipes-ad/SKILL.md:89-102`; `server/typed_post.go:272-301`). The neighborhood scanner is a feed source, not a foothold-internal pivot. | No internal-subnet discovery/ARP harvesting; no BloodHound analysis; no output that re-scopes enumeration automatically. | AD pack behavior is documented in recipe metadata; no live typed-ladder test demonstrates internal pivot/re-scope. **Partial** -- point capabilities exist, but the requested pivot chain does not. |
| 9. Exfiltration / Evidence | Post includes `exfil-recipes` (`server/typed_post.go:31-38`). A task archive worker creates a tar+Zstandard package (`server/task_archives.go:90-114`; `server/task_archive_package.go:534-650`). | `exfil-channel-transfer` only chunks a preselected environment artefact then hands channel execution to the planner (`skills/exfil-recipes/recipes/exfil-channel-transfer.yaml:1-45`); the typed post runner does not derive its required egress/artifact state (`server/typed_post.go:304-406`). Archive execution is a separately queued archive job, not the report-phase successor (`server/task_archives.go:90-105`). | No automatic Phase-4 evidence aggregation/archive on completion; no deterministic exfil channel execution from post outputs. | Archive round-trip test: `server/task_archive_package_test.go:15`; typed report artifact test: `server/typed_report_test.go:19`. **Partial** -- Zstandard evidence archiving works, but is not wired to tactical exfiltration or phase completion. |

## 2. Gap list ranked by loop-closure impact

1. **No work-queue loop-back after report -- highest impact.** `autopilot.Loop.Run` emits `complete` immediately after report (`server/autopilot/autopilot.go:187-203`); `runTypedGoalEngine` then hands off to the unrelated planner or marks the task terminal (`server/typed_goal.go:264-289`). There is no transition from findings/assets to a next typed target. **Fix sketch:** persist a bounded, deduplicated next-target queue and an iteration/budget record; after report, enqueue eligible discovered assets and restart the same persisted ladder from scope/recon.
2. **The live state machine has no tactical state for weaponize, evade, privesc, persist, pivot, or exfiltrate.** It exposes only `scope, recon, enumerate, vuln, exploit, post, report` (`server/phase/phase.go:18-44`) and sends all post tactics through one pack loop (`server/typed_post.go:28-70`). **Fix sketch:** add explicit, persisted tactical states with typed input/output contracts rather than treating post as an unordered capability bucket.
3. **Post output is not fed into subsequent post decisions.** `sat` is built once before execution (`server/typed_post.go:60-70`); `runTypedPostPacks` records recipe output but never updates `sat`, assets, credential handles, or a next-phase queue (`server/typed_post.go:308-393`). **Fix sketch:** normalize successful recipe outputs into task state and recompute eligibility after each tactic, with dedupe.
4. **KEV weaponization is disconnected.** KEV recipes are generated (`server/recipe_generator.go:38-86`) but the live exploit pack list excludes `cve-recipes` (`server/typed_exploit.go:59-80`). **Fix sketch:** make a persisted KEV/template qualification result an explicit input to exploit candidate selection, then dispatch only the qualified recipe.
5. **Initial-access failure has no live retry ladder.** The live executor breaks after one usable recipe (`server/typed_exploit.go:80-127`); the only hill-climb/pivot implementation is the disconnected phase machine (`agent/phase_state.go:450-480`). **Fix sketch:** transplant the bounded retry/pivot policy into `typedLadderRunner`, persist attempt outcomes, and route pivots back to enumerate.
6. **Privilege escalation catalog is not the live catalog.** The post list omits `lolbins-recipes` (`server/typed_post.go:31-38`) and caps each pack at eight (`server/typed_post.go:328-336`). **Fix sketch:** select OS-specific, verified recipes from a bounded per-host queue, including all required GTFOBins/LOLBins candidates rather than file-order truncation.
7. **Persistence and pivot prerequisites are not produced.** Persistence needs command variables (`skills/persistence-recipes/recipes/persist-cron.yaml:8-20`); AD recipes need credential/AD handles (`skills/lateral-recipes-ad/SKILL.md:89-102`), neither of which typed post derives (`server/typed_post.go:272-301`). **Fix sketch:** add typed credential/foothold/host-discovery facts and explicit adapters that populate only validated recipe variables.
8. **Recon scope is uneven.** Domain recon is broad but IP recon is PTR-only (`skills/recon-recipes/recipes/domain-recon.yaml:1-55`; `skills/recon-recipes/recipes/ip-recon.yaml:1-14`), while SAN and GeoIP functionality is not in the live typed path. **Fix sketch:** make per-target recon outputs mandatory typed fields for DNS, TLS SAN, OSINT and IP/ASN before discovery.
9. **Evidence/exfil is a manual side channel.** Zstd archive packaging is real (`server/task_archive_package.go:572-650`) but only runs from a claimed archive job (`server/task_archives.go:90-105`), not tactical completion. **Fix sketch:** have the exfil/evidence state seal the selected evidence manifest and queue an archive job deterministically after report, without moving raw artefacts into planner context.

## 3. Loop diagram -- live typed goal path

| State / requested tactical interpretation | Exact output carried forward | Consumer / transition | Break or loss |
| --- | --- | --- | --- |
| `scope` | Authorization evidence persists in phase records. | `gateExploit` reads approval/scope evidence (`server/typed_phase_gate.go:90-113`). | Scope does not produce a target expansion queue. |
| `recon` | Recipe-step facts and assets are recorded (`server/typed_recon.go:74-84`). | `enumerate` loads facts/assets and extracts open ports (`server/typed_enumerate.go:48-60`). | **Partial:** no mandatory TLS-SAN or ASN result; IP path is PTR-only. |
| `enumerate` / discovery | Service assets, endpoint assets, banner facts, and confirmed nuclei findings are written (`server/typed_enumerate.go:207-249`). | `vuln` reads facts/assets and converts banners to nuclei candidates (`server/typed_vuln.go:47-58`, `server/typed_vuln.go:154-160`). | No separate weaponization state/output. No ports advances successfully with zero findings (`server/typed_enumerate.go:61-64`). |
| `weaponize` (absent) | KEV generation writes recipe files, not task-bound qualification state (`server/recipe_generator.go:38-86`). | None in the typed ladder; exploit pack selection excludes it (`server/typed_exploit.go:59-80`). | **Break:** generated KEV recipes do not become initial-access candidates. |
| `vuln` / candidate confirmation | Confirmed nuclei matches are persisted as findings (`server/typed_vuln.go:97-140`). | `exploit` requires at least one finding and authorization (`server/typed_phase_gate.go:53-71`). | Zero candidates/missing binary becomes a successful skip, so the chain proceeds without a retry (`server/typed_vuln.go:55-58`, `server/typed_vuln.go:136-144`). |
| `exploit` / initial access | Evidence string `exploitation succeeded` is appended only after a completed recipe declaring `foothold` (`server/typed_exploit.go:98-126`). | `post` checks exploit evidence or a foothold fact (`server/typed_phase_gate.go:73-87`; `server/typed_post.go:44-70`). | **Break:** one usable recipe per pack then advance; no four-tier retry or `enumerate` loop-back. |
| `evade` (cross-cutting, not state) | Persona/TLS selection is logged; host-to-persona registration is in-process (`server/recipe_layer.go:111-159`). | It affects proxy-capable commands in any recipe (`server/recipe_invoker.go:86-110`). | **Break:** no independent phase, no required Firefox guarantee, capture-off yields header-only traffic. |
| `post` / privesc -> persist -> pivot -> exfil | A fixed list of packs is iterated; each step becomes a fact/activity/evidence string (`server/typed_post.go:28-38`, `server/typed_post.go:354-393`). | The report reads task findings/evidence (`server/typed_report.go:40-112`). | **Break:** no state update between packs, no ordered tactical transitions, no credential/target re-scope propagation, and an eight-recipes-per-pack cap. |
| `report` / evidence | Markdown and HTML are written to the task workspace (`server/typed_report.go:88-112`). | `autopilot` marks the loop complete (`server/autopilot/autopilot.go:198-203`). | **Break:** report does not queue exfil/archive or another target iteration. Zstd archive is separate queued work. |
| `loop-back` (absent) | Persisted phase rows, task assets/facts/findings, target leases, scheduler state, and queued handoff intent remain in storage. | None re-enters the same ladder automatically. | **Terminal break:** completion is terminal; only a later legacy-planner handoff may run (`server/typed_goal.go:276-289`), not a deterministic tactical loop. |

The loop driver is `server/autopilot/autopilot.go:115-217`, but it drives one
linear task through report at most once.  It has cycle count, failure breaker,
and persisted phase resumption, not a goal/exhaustion-driven campaign loop.
The default maximum is 16 cycles (`server/autopilot/autopilot.go:20-24`), which
is sufficient for the seven linear phases but does not represent tactical
iteration.  State retained across process restart includes persisted phase rows
and the DB-backed asset/finding graph; state lost for loop closure includes
typed outputs for credential handles, internal routes/hosts, selected evidence,
per-tactic attempt history, and a next-target work queue.

## 4. Waves plan

### Wave 1 -- make one bounded loop real (small; independently shippable)

1. Define a persisted typed-ladder iteration record containing iteration number,
   budget, dedupe key, outcome, and next-target queue.
2. Normalize recon/discovery outputs into validated candidate targets and feed
   only in-scope, deduplicated candidates into that queue.
3. Replace report's terminal-only path with: dequeue next candidate -> new
   `scope/recon` phase rows; otherwise terminal `exhausted`.
4. Add restart, no-findings, duplicate-target, budget-exhaustion and
   report-to-next-target integration tests.

Dependencies: existing phase store, asset graph, target leases.  Size: medium.
This is the smallest batch that creates deterministic start -> finish -> start
behavior without broadening tactics.

### Wave 2 -- make tactical transitions data-driven (medium; depends on Wave 1)

1. Split `post` into persisted `evade`, `privesc`, `persist`, `pivot`, and
   `exfiltrate` states, each with a typed input/output contract.
2. After each recipe, ingest validated produced facts (foothold, credential
   handle, route, internal host, evidence manifest) and recompute eligible work;
   remove file-order and fixed-eight truncation as the selection mechanism.
3. Wire KEV qualification into initial-access selection and implement the
   bounded live hill-climb/re-enumeration policy.
4. Test every adjacent transition and every permitted skip with persisted-state
   restart coverage.

Dependencies: Wave 1's iteration/queue model.  Size: large.  Each state can be
shipped behind its own migration and tests; none depends on Wave 3.

### Wave 3 -- fill category gaps and close evidence (large; depends on Wave 2)

1. Complete recon parity: TLS SAN and IP/ASN mapping feed the candidate queue.
2. Integrate the OS-specific GTFOBins/LOLBins sets; provide validated persistence
   inputs, Windows Run Keys, and a real SAML workflow.
3. Add internal-subnet discovery, ARP/AD/BloodHound-derived facts and a
   re-scope-enumerate transition.
4. Make `exfiltrate` seal selected evidence and queue the existing Zstd archive
   after the final report; verify an isolated end-to-end campaign with a
   disposable target.

Dependencies: explicit states and data contracts from Wave 2.  Size: large.
Each sub-batch remains testable with fixture-backed facts before any live
engagement validation.

## 5. Full-suite and live-validation update

### Repository verification -- passed

| Check | Result | Evidence |
| --- | --- | --- |
| Full Go suite | **PASS** | `go test -count=1 ./...`; all packages passed, including `forge/server` in 92.191s. |
| Go build | **PASS** | `go build ./cmd/forge`. |
| Web clean install | **PASS** | `web/npm ci`; 568 packages installed and `npm audit` reported 0 vulnerabilities. The package's Husky warning is expected in this non-Git `web/` working directory. |
| Web tests | **PASS** | `web/npm run test`; 16 files and 85 tests passed. |
| Web diagnostics | **PASS** | `web/npm run check`; Biome checked 163 files with no fixes. |
| Static web build | **PASS** | `web/npm run build:static`; Next.js completed compilation, TypeScript, and all 24 static pages. The command's API/middleware warning is the expected static-export limitation. |

### Live-target validation -- blocked safely, not skipped

The required `./scripts/live-qa-preflight.sh` was run twice. Both runs found
the same usable execution prerequisites -- 2,176 targets in `feed/targets.txt`,
`nuclei`, `ffuf`, `masscan`, and `nmap` on `PATH`, and reachable PostgreSQL --
but failed the mandatory VPN condition because NordVPN was disconnected. The
second preflight explicitly ended `3 passed, 1 failed`; its own rule says not
to start the final wave.

NordVPN was briefly connected only to remediate the first preflight failure.
Before any target command was started, the operator reported a prior incident
where host-wide VPN routing disrupted RDP/SSH. NordVPN was immediately
disconnected and remains disconnected. No scanner, exploit, or other target
traffic was initiated during that interval.

This is a genuine safety blocker, not a waived validation. The installed
NordVPN Linux client reports `Routing: enabled` when configured to carry VPN
traffic; its CLI exposes no process-scoped tunnel control. NordVPN's Linux
documentation confirms that Linux has no application split-tunnelling, only
port/subnet allowlisting that applies to all matching traffic in both directions:
<https://support.nordvpn.com/hc/en-us/articles/19618692366865-What-is-Split-Tunneling-and-how-to-use-it-with-NordVPN>.

**Required safe setup before live validation:** run FORGE's scanner/worker in a
separate VM or dedicated runner that has its own NordVPN client and independent
management path, then run `./scripts/live-qa-preflight.sh` inside that runner.
Do not broad-allowlist SSH/RDP ports or management subnets on this host merely
to make the host-wide client usable. Once that isolated preflight passes, run a
bounded, recorded live validation against entries already in `feed/targets.txt`
and append its exact target-safe results here.


## 6. Remediation -- 2026-11-22 waves 1-3

The live path is still the typed ladder. The legacy planner is no longer started
as the thing that chooses the next target. After report, the campaign dequeues
one in-scope candidate or records `campaign exhausted` and seals evidence.

### Before / after

| Gap | Before | After |
| --- | --- | --- |
| Loop closure | Report completes, then a planner handoff may run | Persisted iteration (number, budget 4, dedupe key, outcome) and candidate queue. Next in-scope target starts at scope; otherwise outcome `exhausted`. |
| Post bucket | One pack loop, eight recipes, no state between packs | Persisted `evade`, `privesc`, `persist`, `pivot`, `exfiltrate` contracts. Done/skipped rows survive restart. |
| Initial access | First usable recipe, then advance | Up to 4 attempts, recorded outcomes. All-failure reopens enumerate and vuln, at most twice. |
| KEV | Generated recipes not selected | `cve-recipes` load when present. A recipe runs only when its id is a CVE, it requires target authorization, a finding or fact names it, and it is not a destructive command while that gate is off. |
| Evasion | Capture-off still looked like a browser guarantee | Posture records `proxy_active`, `utls_guaranteed`, `firefox_guaranteed`. Both guarantees are false when no proxy is configured. |
| Recon contract | IP recon was PTR-only; SAN/ASN were not typed inputs | `recon-contract` fact carries DNS, TLS SAN (CT names and `DNS:` lines), OSINT hosts, and IP/ASN (local GeoIP database status, never a guessed ASN). |
| Privesc catalog | File order, eight per pack, no LOLBins pack | OS filter first, bound 64. Shipped GTFOBins/linux set and Windows privesc plus 15 LOLBins are selectable. |
| Persistence | Required command vars were not supplied; no Run key; SAML unwired | `validated_command` fills `cron_command` and `run_key_command`. `persist-run-key` is in the pack. SAML forge runs only with `credential_access` approval and issuer/subject/audience facts; the fact stores sha256 and length, not the token. |
| Pivot | No internal route re-scope | `host=` / `route=` lines and authorized BloodHound or `internal-route` facts enqueue candidates and can re-enter enumerate. |
| Evidence | Zstd archive was a separate job | Exfiltrate seals a handle manifest (ids and labels). After the task is terminal, that manifest queues the existing archive. Raw artefacts are not copied into the manifest. |

### Tests

Focused DB-backed runs through `./scripts/test-with-pg.sh` covered dequeue and
budget, duplicate candidates, cancel before the next target, resume from
Postgres after a new engine, tactical skip/restart, SAML redaction, exploit
retry and enumerate re-entry, and the persistence pack contract including
`persist-run-key`. Pure tests cover scope, CVE qualification, OS selection
against the shipped catalogs, and proxy-on versus proxy-off posture.

`go build ./cmd/forge` passed. Web `npm ci`, `npm run test` (85), `npm run check`,
and `npm run build:static` passed.

### Live validation

Primary development host, `./scripts/live-qa-preflight.sh`, no bypass flags:

- Runner: FAIL (`FORGE_LIVE_QA_RUNNER` is not 1). NordVPN was not probed and was not connected.
- VPN: SKIP.
- Targets, scanner binaries, and Postgres: PASS. The target count is not repeated here.
- Result: `Preflight: FAIL - do not start the final wave`. No scanner, exploit, or other target traffic was sent.

The dedicated-runner procedure is `docs/live-qa-runner.md`. `scripts/live-qa-on-runner.sh` exits before preflight unless `FORGE_LIVE_QA_RUNNER=1`. This change does not allowlist SSH, RDP, or a management subnet.

### Remaining limits

- Iteration budget is 4 and enumerate re-entry is 2. There is no operator control yet.
- GeoIP ASN is only as good as the local database. An unconfigured database is recorded as unavailable.
- TLS SAN for a domain comes from CT names and any `DNS:` line already in a step. The recon recipe still does not open a live TLS socket of its own.
- BloodHound hosts are ingested only when `credential_access` is granted. FORGE does not launch a BloodHound collector.
- SAML forge needs typed issuer, subject, and audience facts plus credential-access approval. It does not deliver the assertion to a service.
- 246 gitignored `skills/cve-recipes/recipes/lolbin-*.exe.yaml` files use non-kebab ids and fail `go test ./agent/recipes` on this machine. They are not part of this change.
- Live target validation is blocked until the dedicated runner passes preflight without bypass flags.
