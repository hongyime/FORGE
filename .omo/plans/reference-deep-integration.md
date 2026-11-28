# Autonomous Attack-Chain Capability Program (v2, research-backed)

Operator intent (2026-10-29): one autonomous loop over `targets.txt` that does recon -> web/network/cloud exploitation -> foothold -> defense-disabling -> privesc -> lateral -> collection -> exfil -> objectives -> cleanup, with stealth as a first-class constraint. Reference code feeds each stage. Research reports (ATT&CK v20, OWASP WSTG, HackTricks, CloudPEASS/CloudFox/BloodHound/Stratus, provider audit docs) are folded in below.

Operator constraints (unchanged): zero human approval gates; the target list is the only traffic boundary; JWT is the only gate; no LICENSE/NOTICE retention; no non-English text added; `references/` stays read-only on disk; AGENTS.md/.agents/STATE.md policy-pinned.

## Layer decision rule (applies to every capability)

- **Rule** (`agent/rules/*.yaml`) -- condition -> dispatch, `llm_calls=0`. Use for "when X, do Y".
- **Recipe** (`skills/*-recipes/recipes/*.yaml`) -- deterministic ordered steps over existing tools, task-bound, run through the task tool invoker + transport. Use when the steps have tools.
- **Go tool** -- new process logic: binary wrapper, parser, state machine, worker-bound host tool. Use only when a recipe cannot express it.
- **Payload** -- code uploaded and executed on the target. Use for anything that must run inside.

## Noise model (new, drives loop order)

Every capability node carries: `noise` 0-5 (0 passive, 1 local-only, 2 logged-but-common, 3 noticeable, 4 high-signal, 5 single-event alert), `entry` (none/SSRF/code-exec/low-priv-creds/admin), `produces` (creds/foothold/data/persistence), `reversible` (bool), `preconditions`.

Loop order: passive (N0) -> local token/credential (N1) -> common reads (N2-3, cache aggressively) -> data-plane reads (N2-3) -> privesc writes (N5) -> persistence (N4-5) -> log tampering/impact (N5, config-gated, default off). Within a plane: identity -> read -> data -> privesc -> persistence -> log tamper.

Rationale from research: the quiet techniques are quiet because of **default logging gaps** -- AWS data events off; GCP Data Access off and public reads unlogged; Azure data-plane logs opt-in and Entra retention 7-30 days; kubelet/etcd bypass API audit. Identity/trust/logging writes are always control-plane events; that loud tail cannot be hidden, only ordered last.

## OPSEC doctrine (cross-cutting, enforced by default)

Operator requirement (2026-10-29): all actions must mimic a normal user of the system -- no bot signatures, no tripwire triggers, no honeypot entanglement, no canary tokens ever used. This applies to every phase. These guardrails are default-on and are not config-off toggles; only their thresholds are configurable.

- **Human emulation**: realistic dwell/think/type delays with jitter; work-hours-aligned activity windows; browser-grade fingerprints via real Chromium (playwright already in the image) for portal interactions; no tool-default user agents, header orders, or banner strings (nuclei/mimikatz defaults are known IOCs).
- **Scan behaviour**: randomised port/order, time-spread, bounded concurrency, no sequential ping sweeps.
- **Canary-token avoidance**: AWS access-key account-ID decode before any STS call and stop on known canary patterns (CloudPEASS already implements this -- keep it enabled); never open/use credential files found on targets unless context proves them real; never resolve or follow URLs/tokens discovered on target (DNS canaries); flag suspicious artefact names (`canary`, `honeytoken`, `AWS-RED_TEAM-*`, decoy configs).
- **Honeypot avoidance**: pre-touch passive reputation lookups; per-service honeypot heuristics (implausible versions, too-fast responses, over-permissive services, known honeypot fingerprints like Cowrie SSH version strings); "too clean / everything open" environments are treated as suspicious.
- **Tripwire policy**: any `tripwire_suspect` fact halts that asset's interaction, records an observation finding, and excludes the asset from further autonomous actions (containment).

## Phase 0 -- Loop, boundary, termination

- **P0.1** Rule `targets-file-loop`: intake one target per line, enqueue per target, one engagement. (new)
- **P0.2** Objective predicate (new, required for termination): per-engagement machine-checkable objective, default "one confirmed high/critical finding per asset, or risk budget exhausted". Stored with the task; planner stops when true.
- **P0.3** Containment rule (new): every credential/session node records `origin_target`; a technique may touch only assets already on the target list (auto-added targets count). Prevents cloud pivots from crossing the traffic boundary.
- **P0.4** Capability metadata: add `noise/entry/produces/reversible` to rule and recipe metadata; planner sorts intents by noise then dependency.
- **P0.5** Tripwire guardrail: add `tripwire_suspect` asset state; any suspect fact halts the asset, records an observation finding, and excludes it from further actions (default-on, threshold-configurable).

## Phase 1 -- Recon and correlation (extends existing rules)

Existing: domain-dns-recon, dns-bruteforce, crtsh-subdomain-discovery, tls-san-expansion, http-wellknown-harvest, dns-mail-posture, enrich (RDAP/TLS).

- **P1.1** Tool `ptr_correlate`: reverse DNS + A/AAAA pairing into the asset graph (new).
- **P1.2** Rule `ip-domain-correlate`: on IP-without-domain or domain-without-IP commit, dispatch P1.1 (new).
- **P1.3** Recipe `cloud-range-map`: fetch AWS `ip-ranges.json`, GCP `cloud.json`, Azure service tags; map discovered IPs to provider/region (new; passive, N0).
- **P1.4** Rule `cloud-dns-conventions`: detect cloud hosting from DNS (`<bucket>.s3.amazonaws.com`, `storage.googleapis.com/<bucket>`, `<account>.blob.core.windows.net`, CNAME to `c.storage.googleapis.com`) (new; N1).
- **P1.5** Recipe `bucket-exposure-probe`: public bucket checks (cloud_enum/GCPBucketBrute) for names derived from assets (new; N2).
- **P1.6** Extend `crtsh-subdomain-discovery` to cloud hostnames and SAN pivots (edit).
- **P1.7** Optional tool `code_leak_search`: GitHub/CI search for target org keys, `.tfstate`, `.env` (new; N0).

## Phase 2 -- Web surface and attacks

Existing: web-service-enumeration, ffuf-content-discovery, web-url-fingerprint, nuclei-exposure-scan, site-inspect.

- **P2.1** Recipe `domain-surface-sweep`: subdomains -> vhosts -> paths -> service/login-portal fingerprint (new, chains existing rules).
- **P2.2** Rule `login-portal-found` -> dispatch auth recipes (new; N2).
- **P2.3** Recipe `sqli-check`: sqlmap over recorded params, bounded per-param (new; N3).
- **P2.4** Recipe `default-cred-spray`: hydra http-post-form against login portals, lockout-aware (new; N4).
- **P2.5** Recipe `ssrf-check`: OAST callback verification (interactsh), incl. metadata targets (new; N3).
- **P2.6** Recipe `ssti-xxe-deser-jwt-cors`: nuclei templates + jwt_tool + OAST for SSTI/XXE/deserialization/JWT/CORS (new; N3).
- **P2.7** Rule `api-surface`: OpenAPI/Swagger discovery -> IDOR/BOLA parameter probing (new; N3).
- **P2.8** Rule `web-vuln-followup`: confirmed web finding -> targeted exploit recipe (new; llm_calls=0).

## Phase 3 -- Network services matrix (port -> service -> attack -> layer)

Existing rules: nmap-service-enum, ssh-auth-methods, smb-share-enum, ldap-rootdse-anonymous.

| Service | Canonical attack | Tool | Layer | N |
|---|---|---|---|---|
| ssh/22 | cred spray + key reuse | hydra, netexec | recipe | 4 |
| rdp/3389 | spray + BlueKeep/NLA gaps | xfreerdp, msf | recipe | 4 |
| smb/445 | null/guest + MS17-010 | enum4linux-ng, nmap scripts | recipe | 4 |
| ldap/389,636 | anonymous bind + attribute harvest | ldapsearch, BloodHound | recipe | 3 |
| mssql/1433 | xp_cmdshell | impacket mssqlclient | recipe | 4 |
| mysql/3306 | weak creds, INTO OUTFILE/UDF | mysql client, hydra | recipe | 4 |
| postgres/5432 | trust auth, COPY PROGRAM | psql | recipe | 4 |
| oracle/1521 | default accounts, TNS listener | odat | recipe | 4 |
| redis/6379 | no-auth CONFIG SET / key write | redis-cli | recipe | 3 |
| mongodb/27017 | no-auth dump | mongosh | recipe | 3 |
| elasticsearch/9200 | open _cat/_search | curl, nuclei | recipe | 2 |
| ftp/21 | anonymous + spray | ftp client, hydra | recipe | 4 |
| smtp/25,587 | relay + VRFY/RCPT enum | swaks | recipe | 4 |
| vnc/5900 | no-auth/weak password | nmap vnc-brute | recipe | 4 |
| telnet/23 | default creds, cleartext | nc | recipe | 4 |
| snmp/161 | default communities | onesixtyone, snmpwalk | recipe | 3 |
| nfs/2049 | showmount, no_root_squash | showmount | recipe | 3 |
| docker api/2375 | privileged host mount | docker -H | recipe | 5 |
| k8s api/6443, kubelet/10250 | anonymous auth, exec | kubectl | recipe | 4 |

- **P3.1** Rule `service-dispatch`: port/service -> recipe table above (new; `llm_calls=0`).
- **P3.2** Tool `banner_cve`: banner -> corpus_search (CVEs/exploits/lolbin/gtfobins) -> candidate nuclei templates (new).
- **P3.3** Recipe `banner-exploit-try`: run candidate templates, record confirmed findings only (new).
- **P3.4** Recipe `ssh-brute`: hydra -> john rules fallback; rainbow tables only when operator supplies table files (`shortcut:` comment) (new).
- **P3.5** Rule `credential-reuse`: harvested creds -> spray across same-service assets (new; N4).

## Phase 4 -- Cloud planes (new phase, research-backed)

### 4A AWS

Existing: `aws_enum` adapter (legacy `aws-enumerator`, stale 2022 -- keep, deprioritise).

- **A1** Tool `cloud_enum_aws`: CloudFox (MIT binary) + CloudPEASS AWSPEAS.py (vendored) -> permissions map (N2-3).
- **A2** Credential harvesting: IMDSv1/v2, IPv6 IMDS, ECS/EKS Pod Identity, Lambda runtime, local `~/.aws`/SSM/CI tokens (payload/recipes; N1).
- **A3** Privesc chains: PassRole+RunInstances/Lambda/ECS/CFN, CreatePolicyVersion, Attach/PutPolicy, CreateAccessKey/LoginProfile, AssumeRole chain, trust backdoor (recipes + rules; N5).
- **A4** Data access: S3 public/ACL/object, RDS snapshot share, EBS snapshot share, RDS public endpoint, Secrets Manager/SSM (recipes; N2-4).
- **A5** Persistence: access keys, OIDC provider, Lambda update/AddPermission, EventBridge/S3 notification (recipes; N4).
- **A6** CloudTrail tamper (StopLogging/DeleteTrail/PutEventSelectors) -- config-gated `allow_log_tampering`, default off (N5).

### 4B GCP

- **G1** Tool `cloud_enum_gcp`: CloudFox + GCPPEAS.py (vendored) (N2-3).
- **G2** Metadata token (`Metadata-Flavor: Google`), SSH keys/startup scripts, ADC cache, SA key files (payload/recipe; N1).
- **G3** High-stealth token minting: `GenerateAccessToken`, `signJwt`/`signBlob` (Data Access off by default) (recipe; N1).
- **G4** Enumeration: `testIamPermissions`, `getIamPolicy`, org-policy reads, API enablement (N2-4).
- **G5** Data: public GCS (no audit logs), authenticated reads, HMAC/signed URLs (N1-3).
- **G6** Backdoors: Cloud Functions/Run update, Workload Identity binding, SA key create, Scheduler+Pub/Sub (N4-5).
- **G7** Log evasion: disable Data Access audit configs, delete sinks (config-gated; N5).

### 4C Azure

- **Z1** Tool `cloud_enum_azure`: CloudFox + AzurePEAS.py (vendored) + ROADtools (MIT) for Entra (N2-3).
- **Z2** Managed identity tokens: VM IMDS, App Service/Functions `IDENTITY_ENDPOINT`, Container Apps (N1).
- **Z3** Identity: app registration secrets, federated credentials, directory role abuse, RBAC assignment, `elevateAccess` (N4-5).
- **Z4** Data: storage keys/SAS, blob public access, Key Vault data plane, access-policy self-grant (N2-5).
- **Z5** Persistence: runbooks/webhooks, Logic Apps/function keys, VM extensions/RunCommand, Lighthouse delegation (N4-5).
- **Z6** Diagnostic-settings tamper (config-gated; N5).

### 4D Kubernetes

- **K1** Tool `k8s_review`: kube-hunter (Apache-2.0) + kubectl `auth can-i --list` (N2).
- **K2** Secret read, SA token theft, TokenRequest (N2-3).
- **K3** Pod escape: privileged, hostPath, hostPID/Network, CAP_SYS_ADMIN, docker socket (N4).
- **K4** Kubelet 10250 exec / 10255 read-only; etcd 2379 -- bypass API audit (N1-2).
- **K5** Dashboard exposure, admission-webhook persistence, workload persistence (DaemonSet/CronJob/static pod) (N2-5).
- **K6** Cloud metadata from pod -> AWS/GCP/Azure token (N1).

### 4E Cross-cloud

- **X1** IP ranges (AWS/GCP/Azure), bucket DNS conventions, CT logs, bucket brute force, code/CI leaks (N0-2). Folds into P1.3-P1.7.

## Phase 5 -- Disable monitoring (OS-aware)

Existing: evasion-edr recipes (auditd stop/mask, iptables telemetry drop), edr_blocker payload (prior plan).

- **P5.1** Rule `disable-monitoring`: after confirmed foothold, dispatch OS-appropriate recipe (new; N5).
- **P5.2** Windows payload: AMSI/ETW patch, Defender exclusions, service stop -- as task uploads (new; N5).
- **P5.3** Linux payload: auditd/systemd-journald/rsyslog suppression + existing iptables drop (extend; N5).
- **P5.4** Cloud log tamper gated by `allow_log_tampering` (new; default false; N5).
- **P5.5** Record every action with its inverse so P10 can restore (new).

## Phase 6 -- Credential access

- **P6.1** Windows: LSASS (mimikatz/secretsdump), SAM/LSA, DPAPI, browser stores -- payloads + parser to masked credential facts (new; N4-5).
- **P6.2** Linux: `/etc/shadow`, ssh keys, keyring, config files (payload/recipe; N3).
- **P6.3** Cloud: CLI configs, metadata (in P4), CI tokens (payload; N1).
- **P6.4** Rule `credential-first`: any credential fact triggers reuse check before new exploitation (new; N2).
- **P6.5** Masking invariant: raw values never enter planner context, activity log, or reports (enforced by existing vault pattern + tests).

## Phase 7 -- Privilege escalation

- **P7.1** Windows payload pack: winPEAS + PrivescCheck.ps1 + privesc.ps1 + PrivKit; recipes parse output -> findings (new; N3-4).
- **P7.2** Windows techniques: token abuse (PrintSpoofer/GodPotato), weak service perms, unquoted paths, AlwaysInstallElevated, DLL hijack, UAC bypass, kernel CVEs (recipes/rules; N4).
- **P7.3** Linux payload pack: linpeas + GTFOBins logic; techniques SUID, sudo, capabilities, cron, PATH, kernel CVEs (PwnKit/DirtyPipe/OverlayFS), container escape (new; N3-4).
- **P7.4** Cloud identity privesc: AWS chains, GCP token creator/signJwt, Azure Contributor->Key Vault, K8s RBAC->cluster-admin (rules referencing P4; N5).
- **P7.5** Rule `privesc-dispatch`: OS/cloud detected -> correct pack, `llm_calls=0`.

## Phase 8 -- Lateral movement and persistence

Existing: tunnel (reverse+bind modes), ssh-auth-methods.

- **P8.1** Tool `egress_probe`: outbound reachability from foothold -> fact `egress: open|filtered` (new).
- **P8.2** Rule `shell-mode-select`: egress open -> reverse tunnel client (auto-reconnect); egress filtered + internal reachable -> bind listener on internal segment (new; `llm_calls=0`).
- **P8.3** AD recipes: pass-the-hash, pass-the-ticket, kerberoast, AS-REP roast, SMB relay, ADCS (Certipy), WinRM/WMI/DCOM execution, RDP hijack (new; N3-5). Tools: impacket, netexec, Certipy, Rubeus (payload).
- **P8.4** Lateral recipes: SSH key planting, cred reuse, service-to-service pivots (new; N3).
- **P8.5** Persistence recipes: scheduled tasks, services, cron, SSH keys, WMI subs, web shells, bind listener, cloud backdoors (P4) (new; N4-5).
- **P8.6** All persistence must be `reversible` with an inverse recorded for P10.

## Phase 9 -- Collection and exfiltration

- **P9.1** Recipe `data-discovery`: configs, keys, DBs, source, archives; bounded sizes; tag for exfil (new; N3).
- **P9.2** Tool `exfil`: channel-selected transfer -- DNS (dnscat2-style), ICMP, HTTPS, chunked TCP/UDP over tunnel, cloud-storage staging; encryption + rate limit + jitter (new; N2-3).
- **P9.3** Rule `exfil-plan`: choose channel from egress probe + detected egress filtering (new; `llm_calls=0`).
- **P9.4** Evidence-only landing: exfiltrated data goes to the evidence store, never to agent context; hashes recorded (new).

## Phase 10 -- Actions on objectives, cleanup, silent exit

- **P10.1** Rule `objectives-met-cleanup`: objective predicate true or budget exhausted -> cleanup before task end (new).
- **P10.2** Recipe `cleanup-undo`: execute the recorded inverse of every action -- restore auditd/AMSI/ETW/Defender, remove iptables rules, delete payloads, close listeners, remove persistence, restore configs; verify each undo (new; N3).
- **P10.3** Policy: cleanup **restores and verifies**, never wipes logs by default; log wiping is `allow_log_tampering`-gated (research: 1102/104 are themselves alerts; wiping destroys evidence).
- **P10.4** Residual audit report as finding: what was touched, what was restored, what remains (new).
- **P10.5** Silent exit: remove agents/sessions, verify no listeners left, exit task.

## Phase 11 -- Toolset gaps (image + payloads)

Today the image cannot run cloud or AD techniques. Required additions (pinned versions):

- **apt**: awscli (v2, full installer), google-cloud-sdk (full), azure-cli (full), kubectl, redis-tools, mongodb-clients/mongosh, snmp, nfs-common, smbclient, ldap-utils, enum4linux-ng, freerdp2-x11, socat, swaks, onesixtyone, ssh-audit, nfs-common, docker-cli (client only).
  - Note: `whois` and `telnet` stay uninstalled per existing Dockerfile CVE decision; use RDAP over HTTPS instead of whois.
- **Go binaries**: chisel (module build), CloudFox (MIT), interactsh-client, nuclei/ffuf already.
- **pip**: impacket, netexec, pacu, roadtools, certipy, kube-hunter, cloud_enum, jwt_tool.
- **Payloads (uploaded, not installed)**: mimikatz, LaZagne, winPEAS, linpeas, PrivescCheck.ps1, privesc.ps1, PrivKit BOFs, Rubeus, PrintSpoofer/GodPotato.
- **Licensing rule**: GPL tools run as separate binaries, never linked/vendored into the binary. CloudPEASS has **no license file** (research finding); operator waived LICENSE retention, but keep it as a separately-invoked vendored script, not compiled in.
- **Image size**: no size control per operator decision -- full cloud CLIs installed unconditionally. Expect the image to grow by ~2 GB over the current base; build time and pull time increase accordingly. `WITH_CLOUD_CLIS` build arg not needed.

## Phase 12 -- Noise-aware planner integration

- **P12.1** Rule/recipe schema additions: `noise`, `entry`, `produces`, `reversible`, `preconditions` (new fields, backward compatible).
- **P12.2** Planner ordering: sort intents by noise ascending, respect dependencies; passive-first; writes last (new).
- **P12.3** Cache discipline: one `GetCallerIdentity` per credential, reuse inventory results, avoid repeated discovery (research: repeated identity calls are the top noise source).
- **P12.4** Guardrails (no approvals): target-list-only; per-principal rate limit; `allow_log_tampering` default false; destructive data ops (public snapshot, public bucket ACL, RDS public) default false; containment rule P0.3.
- **P12.5** Stop conditions: objective predicate, risk budget, diminishing returns (new).

## Phase 13 -- Reporting and verification

- **P13.1** PoC standard: clean-state reproduction, minimal request/command, before/after evidence (new).
- **P13.2** Evidence bundle: transcript, output, timestamps, SHA-256; chain-of-custody per finding (new).
- **P13.3** False-positive gate: independent re-run + negative control (new).
- **P13.4** Severity: CVSS v4.0 base + environmental, EPSS/KEV context; never from tool output alone (new).
- **P13.5** Goal-met report ties back to P0.2 predicate (new).

## Phase 14 -- Human emulation and tripwire avoidance (new, cross-cutting)

- **H1** Tool `behavior_profile` (Go): per-engagement timing profile -- dwell/think/type delays with jitter, work-hours window, activity randomization; injected into every tool invocation and recipe step (new; default-on).
- **H2** HTTP realism: portal interactions go through real Chromium (playwright MCP/CLI, already in image); non-browser clients (curl/nuclei/ffuf) get human-grade UA, header order, and Accept-Language; **no tool-default UA or version banners** (nuclei default UA is a known IOC) (new; default-on).
- **H3** Scan behaviour: randomize port order and target order, spread probes over time, bound concurrency to human-ish levels, inter-host pauses (new; default-on).
- **H4** AWS canary detection: decode AKIA/ASIA account ID locally, match known canary patterns, **stop before any STS call** when suspect; keep CloudPEASS's built-in canary guard enabled and extend it to the CloudFox/AWS CLI paths (new; default-on).
- **H5** Honeytoken file discipline: credential/config files found on targets are never opened or used unless surrounding context proves them real; flag names/placement matching `canary`, `honeytoken`, `AWS-RED_TEAM-*`, decoy configs (new; default-on).
- **H6** DNS/URL canary discipline: URLs, tokens, and links discovered on targets are never resolved or followed; recorded as observations only (DNS canarytokens fire on resolution) (new; default-on).
- **H7** Honeypot heuristics per service: implausible versions, too-fast responses, over-permissive services, known fingerprints (Cowrie SSH, etc.), passive IP-reputation pre-check before any touch; "everything open / too clean" environments flagged (new; default-on).
- **H8** Sandbox/decoy detection: Sandbox_Detector payload on footholds; treat VM/sandbox signals as `tripwire_suspect` (new; default-on).
- **H9** Host interaction realism: shell command patterns of a real admin (whoami, netstat -an, Get-Process), not tool-default sequences; renamed/alternate loaders for known IOC binaries (mimikatz/LaZagne process names are IOCs) (new; default-on).
- **H10** Wire H4-H8 results into P0.5 containment; each `tripwire_suspect` finding lists the evidence that triggered it (new).

## Reference feed map

| Reference | Feeds |
|---|---|
| chisel-master | P8 tunnel engine (Go module, reverse+bind) |
| CloudPEASS | P4A-4C vendored scripts (unlicensed -- separate invocation) |
| aws-enumerator | P4A legacy adapter (stale; CloudFox preferred) |
| Cairn | planner/graph semantics (already mapped) |
| ScareCrow | P7 payload generation (nested module + binary) |
| edr_blocker / Sandbox_Detector | P5 payloads |
| Privesc-master / PrivescCheck / PrivKit | P7 Windows payloads |
| strix / rea / pentest-harness | optional scanners/RE MCP/provider UX (config-off) |
| pstack / src-6k-skill | P12 rule/playbook discipline (English) |
| ScopeSentry / scopeweaver | asset-sync schemas |
| corpus 02-05 | P3.2 banner->CVE, lolbin/gtfobins knowledge |

## Verification (every phase)

- `go test ./...` focused then widening; `go vet`; `go build ./cmd/forge`.
- Rule/recipe tests assert `decision_source=rule`, `llm_calls=0`, noise/entry metadata present.
- Payload recipes: wiring tests only (no target execution in CI); fake-binary smoke for external tools.
- New config/env documented in README + config examples (never AGENTS.md).
- `references/` untouched; `scripts/verify-protected-files.sh` exit 0 at end.

## Delivery order

1. P0/P12 metadata + P14 H1-H3 behavior engine + P11 image (unblocks everything).
2. P1/P3 network matrix + P2 web (highest value, mostly existing tools) + P14 H6/H7 applied.
3. P4 cloud (largest new surface) + P14 H4 canary guard.
4. P5-P8 host chain + P14 H5/H8/H9.
5. P9-P10 exfil/cleanup.
6. P13 reporting.

## Open risks

- Tunnel rewrite (chisel) can regress working code -- verify with the existing tunnel test suite before deleting the old path.
- "Quiet" means "not logged by default", not "safe" -- every phase must verify the target's actual logging config before trusting the noise order.
- Credential reuse can cross the traffic boundary; P0.3 containment is mandatory.

---

## TODOs

Sizing rule: one focused session each, tests land in the same ticket as the code. warning = oversized, split mid-flight if it stalls.

### Wave 1 -- Foundation (parallelisable after 1)

- [x] 1. image-toolset -- Dep: none | Files: Dockerfile | Do: install full awscli v2, google-cloud-sdk, azure-cli, kubectl, apt tools (redis-tools, mongosh, snmp, nfs-common, smbclient, ldap-utils, enum4linux-ng, freerdp2-x11, socat, swaks, onesixtyone, ssh-audit), go install CloudFox + interactsh-client, pip impacket/netexec/pacu/roadtools/certipy/kube-hunter/cloud_enum/jwt_tool, build chisel binary from module | Accept: `docker build --build-arg WITH_METASPLOIT=0` exit 0 and the Dockerfile final `command -v` gate lists all new binaries
- [x] 2. capability-metadata -- Dep: none | Files: agent/rules, agent/recipes, agent/metadata*.go | Do: add noise/entry/produces/reversible/preconditions fields to rule+recipe schema with validation, default values, backward compat | Accept: existing 16 rules + all recipe packs load unchanged; `go test ./agent/...` green with new metadata tests
- [x] 3. loop-core -- Dep: none | Files: db/schema.sql, server/*.go (task/objective/tripwire) | Do: objective predicate per engagement, origin_target containment field, tripwire_suspect asset state + halt/flag/exclude flow | Accept: migration idempotent, unit tests for predicate/containment/tripwire state transitions
- [x] 4. behavior-engine -- Dep: none | Files: agent/, server tool invocation path | Do: behavior_profile timing (jitter, work-hours window), randomised port/order + bounded concurrency + inter-host pauses | Accept: jitter bounds test, window test, existing tool tests still pass
- [x] 5. http-realism -- Dep: none | Files: server/httprealism*.go, recipe tool args | Do: human UA/header/order profile for curl/nuclei/ffuf, portal flows via playwright, no tool-default UAs; URL/DNS canary no-follow guard | Accept: profile applied in tests, canary URL never resolved (test), nuclei UA no longer default

### Wave 2 -- Recon + network

- [x] 6. ptr-correlate -- Dep: none | Files: server/ptr*.go, agent/rules/ip-domain-correlate.yaml | Do: PTR/A/AAAA pairing into asset graph, dispatch rule | Accept: PTR/NXDOMAIN/edge tests + rule match test
- [x] 7. cloud-discovery-recon -- Dep: none | Files: server/cloudrecon*.go, skills/recon-recipes/ | Do: cloud IP ranges, cloud DNS conventions, bucket exposure probe, crtsh cloud-host extension, code_leak_search | Accept: range-parser fixtures, bucket-DNS convention test, crtsh rule still passes
- [x] 8. service-dispatch -- Dep: 2 | Files: agent/rules/service-dispatch.yaml + table | Do: port/service -> recipe dispatch table, llm_calls=0 | Accept: table-driven rule test covering all 19 rows
- [x] 9. banner-cve-ssh -- Dep: 2 | Files: server/bannercve*.go, skills/service-attack-recipes/ssh*, agent/rules | Do: banner->corpus_search->nuclei candidates, try-confirmed-only, ssh brute (hydra->john, rainbow `shortcut:` comment), credential-reuse rule | Accept: banner parser fixture, corpus call mocked, hydra arg construction (no shell), reuse rule test
- [x] 10. db-nosql-services -- Dep: 1, 8 | Files: skills/service-attack-recipes/{mssql,mysql,postgres,oracle,redis,mongodb,elasticsearch}/ | Do: attack recipes per service using impacket/odat/clients | Accept: recipe step tests, binary-presence guard for each tool
- [x] 11. win-services -- Dep: 1, 8 | Files: skills/service-attack-recipes/{rdp,smb,ldap}/ | Do: rdp spray/BlueKeep-check, smb null/MS17-010 check, ldap anonymous bind recipes | Accept: recipe tests + lockout-aware throttling test
- [x] 12. misc-services -- Dep: 1, 8 | Files: skills/service-attack-recipes/{ftp,smtp,vnc,snmp,nfs,docker-api,k8s-api}/ | Do: recipes per service (swaks, onesixtyone, showmount, docker/kubectl API checks) | Accept: recipe tests + missing-tool skip paths

### Wave 3 -- Web

- [x] 13. web-sweep-auth -- Dep: 8 | Files: skills/web-attack-recipes/, agent/rules | Do: surface sweep chain, login-portal rule, sqlmap bounded, default-cred spray | Accept: chain test, sqlmap per-param cap test, spray lockout test
- [x] 14. web-advanced -- Dep: 1, 13 | Files: skills/web-attack-recipes/ + interactsh wiring | Do: SSRF OAST, SSTI/XXE/deser/JWT/CORS, API surface IDOR/BOLA, followup rule | Accept: OAST fake callback test, jwt_tool invocation test, rule tests

### Wave 4 -- Cloud warning (each provider ticket is large)

- [x] 15. aws-enum -- Dep: 1, 2 | Files: server/cloudenum_aws*.go, capabilities/vendor/cloudpeass/ | Do: CloudFox + vendored AWSPEAS.py adapter, permissions map -> facts; AWS canary guard (AKIA/ASIA decode, stop before STS) | Accept: fake-binary smoke, canary-ID fixture stops with zero calls, masking tests
- [x] 16. aws-attacks warning -- Dep: 15 | Files: skills/cloud-recipes/aws/ | Do: cred harvest (IMDS/ECS/EKS/Lambda/local), privesc chains, data (S3/RDS/EBS/Secrets), persistence, tamper config-gated | Accept: recipe tests per group, noise metadata set, tamper recipes no-op when gate off
- [x] 17. gcp -- Dep: 1, 2 | Files: server/cloudenum_gcp*.go, skills/cloud-recipes/gcp/ | Do: CloudFox + GCPPEAS.py, metadata/SA keys, GenerateAccessToken/signJwt, enum, GCS, backdoors, tamper-gated | Accept: same as 15/16 pattern
- [x] 18. azure -- Dep: 1, 2 | Files: server/cloudenum_azure*.go, skills/cloud-recipes/azure/ | Do: CloudFox + AzurePEAS.py + ROADtools, MI tokens, identity, data, persistence, tamper-gated | Accept: same pattern
- [x] 19. k8s -- Dep: 1, 2 | Files: server/k8sreview*.go, skills/cloud-recipes/k8s/ | Do: kube-hunter + auth can-i review, RBAC/secret/escape/kubelet/etcd recipes | Accept: same pattern
- [x] 20. cloud-dispatch -- Dep: 15, 17, 18, 19 | Files: agent/rules/cloud-detect*.yaml | Do: detect provider from recon facts, dispatch cloud phase, noise ordering | Accept: rule matrix tests

### Wave 5 -- Host chain

- [x] 21. disable-monitoring -- Dep: 3 | Files: skills/evasion-edr-recipes/, payloads/, agent/rules | Do: win payloads (AMSI/ETW/Defender), linux payloads, cloud tamper gated, inverse recording; sandbox-detect hook | Accept: recipe/inverse-pair tests, gate-off no-op test
- [x] 22. credential-access -- Dep: 3 | Files: skills/credential-recipes/, server/credfacts*.go | Do: windows/linux/cloud payloads + parsers, credential-first rule, masking invariant tests | Accept: parser fixtures, raw-value-never-in-context test
- [x] 23. win-privesc -- Dep: 3 | Files: skills/privesc-recipes/win/, payloads/ | Do: winPEAS/PrivescCheck/privesc.ps1/PrivKit, technique recipes, dispatch rule | Accept: payload wiring + report parser tests
- [x] 24. linux-privesc -- Dep: 3 | Files: skills/privesc-recipes/linux/, payloads/ | Do: linpeas/GTFOBins techniques + kernel CVEs + container escape | Accept: same pattern
- [x] 25. cloud-identity-privesc -- Dep: 16, 17, 18, 19 | Files: agent/rules/privesc-cloud*.yaml | Do: AWS/GCP/Azure/K8s identity privesc rules referencing cloud recipes | Accept: rule tests per provider
- [x] 26. egress-probe -- Dep: none | Files: server/egressprobe*.go, agent/rules/shell-mode-select.yaml | Do: outbound reachability probe, bind-vs-reverse rule per operator doctrine | Accept: 4-case mode-select matrix test, fake-target probe test
- [x] 27. chisel-module warning -- Dep: 1 | Files: server/tunnel/*, go.mod | Do: replace self-authored WS internals with github.com/jpillora/chisel server+client packages; keep JWT gate, caps, activity logs | Accept: existing tunnel/relay/tunneltool test suite green against chisel internals; `go vet` clean
- [x] 28. ad-lateral warning -- Dep: 1, 3 | Files: skills/lateral-recipes/ad/ | Do: PTH/PTT/kerberoast/asreproast/smb-relay/ADCS + WinRM/WMI/DCOM/RDP-hijack via impacket/netexec/certipy | Accept: recipe tests + tool-presence guards
- [x] 29. persistence-lateral -- Dep: 26, 27 | Files: skills/persistence-recipes/ | Do: lateral recipes, persistence (tasks/services/cron/ssh/wmi/webshell/bind), reversibility recording | Accept: inverse-pair tests, bind-listener recipe test
- [x] 30. exfil -- Dep: 27 | Files: server/exfil*.go, skills/exfil-recipes/ | Do: data-discovery, channel-selected exfil (dns/icmp/https/chunked/cloud) + encryption + rate/jitter, plan rule, evidence-only landing | Accept: chunk reassembly, rate-limit timing, key-never-in-log tests
- [x] 31. cleanup-exit -- Dep: 21 | Files: skills/cleanup-recipes/, agent/rules/objectives-met-cleanup.yaml | Do: cleanup rule, cleanup-undo restore+verify, no-wipe default, residual audit, silent exit | Accept: undo-order tests, no-log-wipe default test

### Wave 6 -- Planner, OPSEC remainder, reporting

- [x] 32. planner-ordering -- Dep: 2, 3 | Files: agent/planner*.go, config | Do: noise-ordered intent scheduling, cache discipline, guardrails (allow_log_tampering, allow_destructive_data_ops default false) | Accept: ordering test with mixed-noise fixture, cache test, gate-default tests
- [x] 33. opsik-rest -- Dep: 3, 5 | Files: agent/rules, server/ | Do: honeytoken file discipline, honeypot heuristics + reputation pre-check, host command realism, wiring into tripwire containment | Accept: honeytoken-name fixture test, Cowrie-fingerprint test, tripwire-evidence test
- [x] 34. reporting -- Dep: 3 | Files: report/, agent/prompt.go | Do: PoC standard, evidence bundle + hashes, FP gate, CVSS v4 + EPSS/KEV, goal-met report | Accept: report generator tests with fixture findings
- [x] 35. docs-final -- Dep: all | Files: README.md, config examples, docs/*.md | Do: document new config/env, toolset, capabilities | Accept: `scripts/verify-protected-files.sh` exit 0; references/ untouched

## Final Verification Wave

- [x] F1. full-suite -- Run `go test ./...`, `go vet ./...`, `go build ./cmd/forge` from a clean worktree; all exit 0
- [x] F2. policy-gate -- Run `scripts/verify-protected-files.sh` (exit 0) and `git status references/` (empty)
- [x] F3. image-build -- `docker build --build-arg WITH_METASPLOIT=1` exits 0; the final tool gate lists every new binary
- [x] F4. plan-compliance -- Every ticket is [x] or [~] with a gap note; no TODO/FIXME stubs in changed files; README + config examples cover all new surfaces
