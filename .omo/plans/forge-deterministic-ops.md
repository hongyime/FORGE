# FORGE deterministic operations -- work plan

Owner direction (2026-10-28):
- **Deterministic workflow over agentic exploration.** Phases, recipes, rule files -- not "let the LLM wander".
- **Runaway scope accepted.** Discovered root domains *and* subdomains auto-extend the feed. Owner accepts the risk; guard rails are still required (dedupe, cap, lease, kill switch).
- **No paid APIs.** Free/public sources only. Keyed sources are optional no-ops that report "not configured".
- **English-only runtime output** (logs, errors, CLI). i18n stays for the browser.
- Clean slate: no test runs, no QA DBs, no seeded tasks (done).

## Capability matrix (current) vs MITRE ATT&CK

| Tactic | What FORGE has today | Gap |
|---|---|---|
| Recon | `domain-dns-recon`, `web-url-fingerprint`, `web-service-enumeration` rules; nmap/ffuf/gobuster/nikto/wpscan; DNS+HTTP+TLS+RDAP enrichment | No passive OSINT fan-out (crt.sh/Wayback/CommonCrawl/URLScan), no subdomain brute corpus, no ASN/org->range pivot |
| Resource Development | -- | No C2 infra, no redirectors, no payload hosting |
| Initial Access | nuclei, sqlmap, hydra, msf (opt-in) via recipes | No credential-spray playbook, no default-cred catalog, no phishing/social vector |
| Execution | Bash/HTTP tools through recipes; worker sandbox | No in-memory execution path (fileless), no LOTL catalog per OS |
| Persistence | `privilege-escalation-recipes` (posture only) | No persistence mechanisms, no backups/implant resilience |
| Privilege Escalation | `privesc-sudo-suid-posture`, `smb-signing-posture`; linpeas-style manual | No automated winpeas/linpeas parsing, no kernel-exploit matcher, no AD escalation chain |
| Defense Evasion | `evasion-recipes` (UA rotation, WAF fingerprint), `edr-interference-recipes`, `sandbox-detection-recipes` | No AMSI/ETW bypass, no obfuscation pipeline, no AV/EDR product-specific playbooks |
| Credential Access | `credential-discovery-baseline`, `credential-store-inventory`, `kerberos-user-enum`, hydra | No lsass/SAM/NTDS dump chain, no Kerberoast/AS-REP automation, no PTH/spray toolkit |
| Discovery | asset graph + `list_assets`/`list_untested_assets` | No AD/bloodhound-equivalent collector, no cloud enumeration |
| Lateral Movement | `tunneling-recipes` (reachability/path baseline), `pivot-reachability` | No actual pivot execution (chisel/ligolo), no SMB/WinRM/WMI exec chain |
| Collection | evidence capture (Playwright HTML/screenshot), traffic recorder | No host artifact collection (registry, browser DB, AD) |
| Command & Control | -- | **None.** No C2, no channels, no beacons |
| Exfiltration | `credential-export-recipes` (hashes only) | No exfil channels, no DLP evasion |
| Impact | finding/report generation | No destructive/impact simulation (correctly out of scope) |

Backups / resilience / LOTL: **absent**. Tips-and-tricks knowledge exists only as prose in `skills/*/SKILL.md`; nothing machine-executable.

## Decisions that bind the work
1. Deterministic engine: a **phase state machine** drives work; LLM only classifies ambiguous output. Every phase has prerequisites, exit criteria, and a recipe.
2. Feed auto-extend: root domains and subdomains **both** enqueue; guards = `(target, kind)` unique lease, per-cycle cap, `FORGE_SAFE_MODE`, and a kill switch.
3. Connectors are **free-only** by default; keyed providers are wired but inert without a key.
4. Every new outbound call gets a timeout + a `[stall]` watchdog log.
5. English-only log/error text (ratchet test in `server/testdata/nonascii_log_baseline.txt`).

## Environment contract (all optional, all defaulted)
`FORGE_REDIS_URL`, `FORGE_DISTRIBUTED_ENABLED`, `FORGE_STATE_DB_URL`, `FORGE_AUDIT_DB_URL`,
`FORGE_SHODAN_API_KEY`, `FORGE_CRTSH_*`, `FORGE_WAYBACK_*`, `FORGE_URLSCAN_API_KEY`,
`FORGE_COMMONCRAWL_*`, `FORGE_HIBP_API_KEY`, `FORGE_DEHASHED_API_KEY`,
`FORGE_GITHUB_TOKEN`, `FORGE_GITLAB_TOKEN`, `FORGE_SAFE_MODE`, `FORGE_SCOPE_MANIFEST`,
`FORGE_REQUIRE_SCOPE_MANIFEST`, `FORGE_ROE_ID`, `FORGE_ENGAGEMENT_KEY`, `FORGE_OPERATOR`,
`FORGE_OFFLINE_STRICT`, `FORGE_NO_TOR`, `FORGE_WEB_*`, `FORGE_SECURITY_HEADERS_*`,
`FORGE_CONNECTOR_PLUGIN_DIRS`.

## Wave 1 -- foundations (parallel, disjoint files)

- [x] **D1. Environment contract.** `config/env.go`: parse/validate every var above with defaults + `Redact()` for secrets; `config/env_test.go` (table: set/unset/bad values). Acceptance: `go test ./config -run Env` green; `forge doctor`-style dump hides secrets.
- [x] **D2. Research report.** `.omo/research/offensive-coverage.md`: MITRE tactic->technique coverage, free data sources with ToS/rate limits, tool-by-vector matrix (recon/enum/exploit/payload/C2/persistence/LOTL), and a ranked "next 20 recipes" list. Acceptance: every claim cites a URL or a repo path.
- [x] **D3. Feed auto-extend + leases.** `server/feed.go` + `db/target_leases.go`: enqueue discovered root domains **and** subdomains, `(target,kind)` unique, per-cycle cap, `FORGE_SAFE_MODE` no-op, `processed.log` audit. Acceptance: focused tests for dedupe, cap, safe mode, and the audit line.
- [x] **D4. Nuclei template corpus.** Vendor a curated template pack under `skills/nuclei-templates/` + Dockerfile copy; record provenance. Acceptance: `nuclei -tl` lists them in the image; no paid templates.

## Wave 2 -- deterministic kill chain (the core)

- [x] **P1. Phase model.** `server/phase/`: phases 0-6 (scope -> recon -> enum -> vuln -> exploit -> post -> report), prerequisites, exit criteria, persisted state machine + tests.
- [x] **P2. Recipe packs per phase.** Convert the 7 packs into phase-mapped recipes; add the missing vectors from D2 (spray, Kerberoast, LOTL, AD discovery, pivot exec).
- [x] **P3. Autopilot loop.** `server/autopilot/`: cycle scheduler, circuit breaker, jitter, event log, self-heal (resume from persisted phase), tuning knobs.
- [x] **P4. Free connectors.** `server/connectors/`: crt.sh, Wayback, CommonCrawl, URLScan, GitHub public search; keyed providers inert without keys.
- [x] **P5. Attack paths + exports.** `server/attackpaths.go`: shortest path to tier-zero, graph export (JSON/Neo4j CSV).
- [x] **P6. Reporting.** `report/`: HTML + Markdown, remediation-aware, evidence-linked.

## Wave 0 - P0 blockers found by the audit (before any new capability)

- [x] **R1. Recipe dispatch + real authorization.** `target-authorization-confirmed` was never emitted and no rule declared `skill:`, so 0 of 18 recipes could run. Add `task_approvals`, derive the token only from it, wire `skill:` rules, add a nuclei recipe that fires.
- [x] **R2. Target transport + credential hygiene.** Post-exploit recipes ran on the worker (`$HOME` scans, local `id`/`find`, `systemctl stop`). Add a step `transport` contract that fails closed, relabel the misleading recipes, replace `edr-telemetry-gap-probe` with read-only inventory, delete plaintext credential copies.

## Wave 2 - packages

P3-P6 are tracked once, in the Wave 2 list above (autopilot, connectors, attack paths, reporting).

## Wave 3 -- scale / optional

- [x] **P7. Distributed execution** (Redis bus, worker pool) behind `FORGE_DISTRIBUTED_ENABLED`.
- [x] **P8. Non-ASCII log burn-down** to zero (baseline is the ratchet).
- [x] **P9. Cross-build proof** `GOOS=windows` + `GOOS=linux`.

## Verification per item
`go build ./...` . `go vet ./...` . focused `go test` for the package . a real-surface artifact (curl/CLI/DB row diff) . English-only log check . no new paid dependency.
