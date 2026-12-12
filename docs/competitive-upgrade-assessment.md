# Competitive Upgrade & Architectural Assessment: FORGE

**Assessment Date:** 2026-11-17, revised 2026-11-18
**Scope:** Automated security assessment of pre-authorized targets. Single-operator,
self-hosted on Debian Linux (Docker, Go server, PostgreSQL, Next.js web UI).
**Revision notes:** iOS signing, distribution, and release-state work removed at the
operator's request. Language revised to neutral, factual wording. Factual corrections
from the 2026-11-17 review applied (see Section 4 notes). Competitor descriptions
limited to supported claims.

---

## 1. Executive Summary & Current State Established from Code

FORGE is an automated penetration-testing console operating on a single-operator
Debian deployment. Based on direct code inspection and live database verification
against PostgreSQL (`forge-postgres-1`):

*   **Intake & Recon Campaigns with Typed Ladder:**
    *   Target feed loop watches `feed/targets.txt` (server/feed.go).
    *   Kill-chain state machine enforces 7 sequential phases: `PhaseScope` (0),
        `PhaseRecon` (1), `PhaseEnumerate` (2), `PhaseVuln` (3), `PhaseExploit` (4),
        `PhasePost` (5), `PhaseReport` (6) (server/phase/phase.go).
    *   `domain-recon` recipe executes passive DNS (`dig` A/AAAA/MX/NS/TXT), OSINT
        connectors (`crt.sh`, `Wayback`, `urlscan`), and a bounded top-100 port scan
        (`nmap -sT -Pn --top-ports 100`) (skills/recon-recipes/recipes/domain-recon.yaml,
        server/typed_recon.go).
*   **Vulnerability Scanning Gated on Open Ports:**
    *   Phase 3 (`runTypedVuln`) gates execution via `gateVuln`: requires verified
        open ports recorded as facts/assets before running Nuclei templates
        (server/typed_phase_gate.go).
    *   Candidate services (capped at 16) are fed into `nuclei-exposure-pack`
        (server/typed_vuln.go).
*   **Findings with Evidence & Content-Addressed Storage:**
    *   Findings are stored in `findings` (db/schema.sql) with triage state, severity,
        report Markdown, and stable deduplication fingerprints.
    *   Raw HTTP request/response traffic is preserved via Content-Addressed Storage
        (CAS) with SHA-256 integrity checks in `evidence/` (evidence/store.go).
*   **Exploration Graph (`exploration_nodes`):**
    *   Planner state is modeled as graph nodes: `begin`, `goal`, `intent`, `fact`,
        `finding`, `hint`, `digest` (db/schema.sql).
    *   Transitions are tracked via edges: `spawns`, `derived_from`, `yields`,
        `proves`, `covers` (db/schema.sql).
*   **LLM Profiles via Operator CLIs:**
    *   Profiles enrolled in PostgreSQL: `auto-cli-codex` (ID 1413, default/verified),
        `cli-agy` (ID 1414, verified), `cli-copilot` (ID 1415, failed/quota),
        `cli-kiro-cli` (ID 1416, failed/host_resource), `cli-opencode` (ID 1417,
        failed/canceled). Status as of 2026-11-18 06:27.
    *   Auto-verifies at boot in-process via `server/provider_autoprovision.go`;
        verification attempts and hints are audited in `cli_attempts` (db/cli_attempts.go).
*   **Dashboard, Export & Emergency Controls:**
    *   Task evidence exports as ZIP archives (`GET /api/tasks/{id}/evidence/export`,
        server/evidence_export.go).
    *   Batch control API supports `pause`, `resume`, `stop`, `restart`
        (server/task_control.go).
    *   Campaign emergency kill switch halts target intake and audits reason
        (server/campaign.go).

---

## 2. Comparison Targets (Live Web Research, 2026-11-17)

Five products were researched live across automated penetration testing, cyber asset
attack surface management, identity/attack path analysis, and execution verification.
Descriptions below are limited to claims supported by the cited sources.

### 1. Horizon3.ai NodeZero
*   **Description:** Automated penetration testing that chains multi-step attack paths
    and reports exploitable choke points across AD, cloud, and web.
*   **Architecture & Workflow:** Closed loop of testing, prioritized remediation
    guidance, and automated proof re-runs.
*   **Sources:** [Horizon3.ai](https://www.horizon3.ai/),
    [HelpNetSecurity: NodeZero](https://www.helpnetsecurity.com/2023/11/02/nodezero-autonomous-pentesting/),
    [MyITChannel Case Study](https://myitchannel.com/autonomous-penetration-testing-with-nodezero/).

### 2. RunZero (formerly Rumble Network Discovery, by HD Moore)
*   **Description:** Asset discovery and correlation across IT and multi-cloud
    environments without permanent agents.
*   **Architecture & Workflow:** Central console (SaaS or on-prem) managing
    distributed, lightweight Explorers. Uses protocol-native active probing, passive
    network sampling, and direct multi-cloud API connectors (AWS, Azure, GCP).
*   **Asset Correlation Model:** Correlates multiple IPs, MACs, cloud resource IDs,
    and hostnames into a single canonical asset record per site.
*   **Sources:** [RunZero Architecture](https://www.runzero.com/docs/architecture/),
    [Asset Correlation Guide](https://www.runzero.com/docs/asset-correlation/),
    [RunZero Platform](https://www.runzero.com/product/).

### 3. Bishop Fox Cosmos
*   **Description:** Continuous threat exposure management and external attack surface
    management with verified proof of exploitability.
*   **Architecture & Workflow:** Auto-scaling, stateless microservices mapping
    external perimeters continuously. Captures raw technology fingerprints, protocol
    responses, and automated screenshots.
*   **Validation Pipeline:** Combines automated discovery with analyst verification
    that confirms exploitability and reports confirmed findings.
*   **Sources:** [Bishop Fox Cosmos](https://bishopfox.com/platform),
    [Cosmos Attack Surface Architecture](https://bishopfox.com/solutions/attack-surface-management).

### 4. BloodHound Enterprise / OpenGraph (SpecterOps)
*   **Description:** Attack path management showing identity, permission, and trust
    relationships across Active Directory, Azure/Entra ID, and AWS.
*   **Architecture & Workflow:** Graph database modeling security principals,
    permission delegations, and resources. Ingests environment data via collectors
    (SharpHound, AzureHound, AWS attack path collector).
*   **Graph Relationships & OpenGraph:** Maps hybrid Entra ID sync, Azure RBAC, and
    AWS cross-account assumption paths. BloodHound OpenGraph (v8.0+) extends the
    graph schema to code repositories (GitHub) and SaaS (Okta).
*   **Sources:** [BloodHound Enterprise](https://specterops.io/bloodhound-enterprise/),
    [OpenGraph & Cloud Edges](https://specterops.io/blog/),
    [AzureHound Repository](https://github.com/SpecterOps/AzureHound).

### 5. ProjectDiscovery Cloud Platform (PDCP)
*   **Description:** Continuous asset discovery and automated vulnerability validation
    powered by open-source scanning standards (Nuclei, Subfinder, Naabu, HTTPx).
*   **Architecture & Workflow:** Scanning engine driven by declarative,
    community-vetted YAML templates. Maps external perimeters (Subfinder/Naabu) and
    tests live web services (HTTPx/Katana/Nuclei).
*   **Machine-Verifiable Execution Evidence:** Findings include full raw
    request/response traces, template signatures, and deterministic match logic,
    which reduce banner-guessing false positives.
*   **Sources:** [ProjectDiscovery Platform](https://projectdiscovery.io/),
    [Nuclei Engine](https://github.com/projectdiscovery/nuclei),
    [Verifiable Security Testing](https://projectdiscovery.io/blog/).

---

## 3. Capability Matrix: FORGE vs. Industry Leaders

| Capability Dimension | FORGE (Current Repo) | NodeZero (Horizon3) | RunZero | Bishop Fox Cosmos | BloodHound Enterprise | ProjectDiscovery (PDCP) | Upgrade Potential |
|---|---|---|---|---|---|---|---|
| **Target Scale (100-1000+)** | **Partial**: Flat file `feed/targets.txt` + `scheduler_state` JSON in Postgres. Configurable defaults of 2 active targets / 4 slots. | Distributed runner architecture scaling across many subnets concurrently. | Auto-scaling Explorers handling large numbers of IP/cloud assets across distributed sites. | Stateless auto-scaling cloud microservices handling continuous sweeps. | Scales to large numbers of graph nodes/edges; ingestion via batch collectors. | Cloud engine handles distributed scans across broad IP/domain ranges. | Replace JSON blob with DB-backed work queue. |
| **Durable Work Queue** | **Missing**: In-process `sync.Mutex` and single-row JSON state. No work-item table or `SKIP LOCKED`. | Distributed job queue orchestrating ephemeral test pods. | Central console distributing discrete task leases to remote Explorers. | Cloud queue dispatching scanning microservices with lease recovery. | Job runner orchestrating graph processing tasks. | Cloud scan orchestrator managing distributed worker nodes. | Critical foundation for running 100+ targets reliably. |
| **Machine-Verifiable Proof** | **Partial**: CAS HTTP traffic bodies; tool step results recorded as plain strings in activity/phases. | Proof-of-exploit artifacts (command outputs, read proofs, tokens). | Protocol fingerprint hashes, banner captures, and discovery probes. | Exact protocol traces, technology fingerprints, automated screenshots. | Edge traversability validation with timestamped collector evidence. | Signed templates and full machine-readable HTTP/TCP match traces. | Standardize on structured `ExecutionManifest` & `CapabilityCheck`. |
| **Peripheral & Cloud Assets** | **Partial**: 6 fixed types (`root_domain`, `ip`, `subdomain`, `app`, `service`, `endpoint`). Cloud tools wrap CloudFox/CloudPEASS. | AWS, Azure, GCP, Kubernetes, Linux, Windows, Active Directory. | Native AWS/Azure/GCP/Kubernetes API connectors + OT/IoT devices. | Multi-cloud asset connectors (AWS/GCP/Azure/Cloudflare) + web/network assets. | Azure/Entra ID, AWS IAM/Organizations, SaaS, GitHub, Okta. | Domain, IP, HTTP, cloud storage buckets, exposed APIs. | Add first-class identity, cloud, CI/CD, and vendor asset models. |
| **Attack & Trust Graph** | **Partial**: Dijkstra shortest path to keyword "tier zero" targets over 5 edge types (`subdomain_of`, `hosts`, etc.). | Multi-step attack path graph chaining network, AD, web, and cloud misconfigurations. | Asset correlation graph linking multi-homed interfaces and nested gateway topologies. | Exposed attack surface topology and precursor chain mapping. | Identity & access attack path graph with traversability analysis. | Flat asset inventory with vulnerability bindings. | Elevate asset graph with supply chain, trust, and federation relationships. |
| **ATT&CK Coverage Registry** | **Missing**: 3x5 coarse ledger (`external`/`authenticated`/`internal` x `recon`/`web`/`auth`/`api`/`cloud`) -- a boundary/class coverage ledger, not an ATT&CK mapping. | Explicit mapping of automated attack tactics/techniques to MITRE ATT&CK. | N/A: Inventory/CAASM focus, not offensive simulation. | MITRE ATT&CK and CTEM exposure alignment. | MITRE ATT&CK Enterprise techniques mapped to graph edges (T1003, T1078, etc.). | Nuclei templates tagged with CVEs, CWEs, and CVSS, but partial ATT&CK taxonomy. | Replace coarse ledger with granular MITRE ATT&CK registry. |

---

## 4. Assessment of Candidate Capability Items

### Item 1: Capability Contract and Evidence Model
*Shared types + persistence for `CapabilityCheck`, `ExecutionManifest`, `Relationship`, and `ScopeDecision`.*

*   **Verdict:** **PARTIAL**
*   **Codebase Evidence:**
    *   `CapabilityCheck`: **MISSING** -- Only a coarse 3x5 boundary/class ledger exists
        without ATT&CK IDs, `read_only` boolean flags, confidence, duration, or failure
        reasons (db/coverage_ledger.go).
    *   `ExecutionManifest`: **PARTIAL** -- `evidenceManifest` is an export-time zip
        packaging struct (server/evidence_export.go); runtime tool steps log plain
        strings (server/typed_recon.go) without binary versions, arg fingerprints,
        or output hashes.
    *   `Relationship`: **PARTIAL** -- `exploration_edges` links planner nodes
        (db/schema.sql) and `iocEdge` is an in-memory view (server/ioc_graph.go);
        a `task_asset_links` table exists, but no general asset relationship table
        for supply-chain relations exists.
    *   `ScopeDecision`: **PARTIAL** -- Broad target approval is recorded at the task
        level (server/typed_scope.go); no per-execution structured decision record
        exists.
*   **Pros:** Standardizes machine-verifiable execution receipts; separates passive
    discovery from active mutation via the `read_only` flag; eliminates string
    parsing in phase transitions.
*   **Cons & Risks:** Minor DB write amplification per tool execution; requires
    updating step result handlers. Mitigation: one small row per tool execution,
    written in the same transaction as the existing step-result write; store hashes,
    not full stdout (stdout already goes to CAS).
*   **Effort:** Medium | **Fit:** Foundation for verifiable execution records.

### Item 2: Durable Campaign Scheduling
*PostgreSQL `campaign_work_items` with `FOR UPDATE SKIP LOCKED`, lease renewal, fair scheduling, and resource backoff.*

*   **Verdict:** **PARTIAL**
*   **Codebase Evidence:**
    *   `campaign_work_items` Table: **MISSING** -- Campaign state is serialized as a
        single JSON blob under `"campaign:scheduler_state"`
        (server/campaign_scheduler.go, db/schema.sql).
    *   `FOR UPDATE SKIP LOCKED` & Lease Recovery: **PARTIAL** -- `target_leases` uses
        `ON CONFLICT` to dedupe feeds (db/target_leases.go); lacks `SKIP LOCKED`,
        heartbeats, or automated crash recovery.
    *   Redis as Transport: **HAVE** -- Redis handles queuing, heartbeats, and leases;
        PostgreSQL holds durable state (server/server.go).
    *   Concurrency Budgets: **PARTIAL** -- Configurable defaults of 2 active targets
        and 4 slots exist (server/campaign_scheduler.go); lacks per-provider or
        per-target-class budgets.
    *   Fair Scheduling: **MISSING** -- Iterates linearly over lines in
        `feed/targets.txt` (server/feed.go) without class weighting.
    *   Resource-Pressure Backoff: **PARTIAL** -- Reads `/proc/meminfo` and NumCPU
        (server/campaign_scheduler.go); lacks queue latency, network timeout, or
        HTTP 429 backoff.
    *   Pre-Execution Scope Resolution: **PARTIAL** -- Gated at phase entry
        (server/typed_phase_gate.go); lacks dynamic per-socket destination checks
        before active CLI tool execution.
*   **Pros:** Directly unblocks running 100-1000+ targets concurrently; prevents
    worker crash deadlocks; enforces fair progress across disparate asset classes.
*   **Cons & Risks:** Requires transaction boundaries and lock timeout tuning in
    PostgreSQL. Mitigation: claim in a short transaction, never hold the row lock
    during tool work, lease expiry with a reaper for crash recovery.
*   **Effort:** High | **Fit:** Required to lift FORGE above its current 2-target
    default.

### Item 3: Recon + Cloud-Permission Evidence
*WHOIS/RDAP age, CT first-seen, DB-IP geolocation, active cloud permission testing (Azure Kudu/SAS/ARM what-if, AWS IAM simulation/DryRun, GCP testIamPermissions), disposable synthetic storage validation, and 500+ request fuzzing.*

*   **Verdict:** **PARTIAL**
*   **Codebase Evidence:**
    *   WHOIS/RDAP & CT: **PARTIAL** -- RDAP stores `registered_at` in IOC entity
        attributes (enrich/rdap.go); registration age is uncalculated. CT data is
        collected via the crt.sh connector; first-seen dating per certificate is
        not computed. Port 43 WHOIS is uninstalled (Dockerfile).
    *   DB-IP Geolocation: **MISSING** -- Mentioned only in test fixtures; no offline
        MMDB/DB-IP parser exists in `server/` or `enrich/`.
    *   Azure SAS, SP, Kudu & Storage Keys: **PARTIAL** -- Wraps CloudFox, AzurePEAS,
        and ROADtools (server/cloudenum_azure_capabilities.go); direct Kudu endpoint
        probing, SAS token classification, and active storage key validation are
        missing.
    *   Azure ARM What-If: **MISSING** -- No ARM template what-if deployment
        validation code exists.
    *   AWS IAM Simulation / DryRun: **PARTIAL** -- Simulation support is described
        in the project docs; the remaining work is wiring it into the permission
        checks and recording results. Wraps CloudFox/AWSPEAS
        (server/cloudenum_aws_capabilities.go).
    *   GCP Permission Testing: **HAVE** -- Calls `testIamPermissions` over high-value
        roles (skills/cloud-recipes-gcp/recipes/gcp-permission-enumeration.yaml) and
        wraps CloudFox/GCPPEAS (server/cloudenum_gcp_tool.go).
    *   Safe Storage Validation via Synthetic Objects: **PARTIAL** -- Probes bucket
        status via read-only HTTP GET (server/cloudrecon_bucket.go); lacks active
        verification via disposable synthetic canary objects (write + immediate
        delete).
    *   500+ Request Fuzzing: **PARTIAL** -- ffuf runs with `-rate 50 -maxtime 40`
        (skills/web-discovery-recipes/recipes/ffuf-content-discovery.yaml) but uses
        a 48-entry wordlist and deletes output without recording request-count
        telemetry.
    *   Direct Tool Manifests: **PARTIAL** -- Nmap, Nuclei, and ffuf execute, but
        write raw text to `task_phases.evidence` rather than structured manifests
        with output hashes.
    *   Normalized Result Enum: **PARTIAL** -- Connectors report `skipped` /
        `not_configured` (server/typed_recon.go); uniform 4-state tuple with
        duration and evidence refs is not standardized.
*   **Pros:** Actively proves write/deployment capabilities without leaving
    persistent clutter; removes guessing on cloud permissions.
*   **Cons & Risks:** Cloud DryRun and synthetic object writes require credentials
    that authenticate; deferred cleanup must be guaranteed via `defer` handlers.
    Notes: AWS DryRun / `SimulatePrincipalPolicy` is itself the test -- a free API
    call that answers whether a credential is allowed to perform an action without
    performing it. It uses the credentials found during assessment, not separate
    credentials. A credential that does not authenticate yields "credential invalid",
    not "permission denied". The canary delete is guaranteed by a `defer` in the
    same function that performs the write.
*   **Effort:** Medium | **Fit:** Useful for proving actionable cloud exposures.

### Item 4: Asset Types + Connectors
*First-class peripheral, identity, CI/CD, mobile, and vendor asset models.
Mobile asset types are inventory only -- no signing, distribution, or release-state
changes (removed from this plan at the operator's request).*

*   **Verdict:** **PARTIAL**
*   **Codebase Evidence:**
    *   Peripheral, Identity, CI/CD & Vendor Assets: **PARTIAL** -- Schema restricts
        types to `root_domain`, `ip`, `subdomain`, `app`, `service`, `endpoint`
        (db/schema.sql); repos, runners, tenants, and vendor orgs are missing.
    *   Mobile Asset Inventory: **PARTIAL** -- `bundle_id` exists (db/assets.go),
        but provisioning profile, certificate expiration, and App Store Connect
        metadata parsing is absent. Inventory only; no mutation capability is
        planned.
*   **Pros:** Covers modern initial access vectors (compromised developer keys,
    stale mobile distribution tracks, rogue CI runners); extends FORGE into
    supply-chain assessment.
*   **Cons & Risks:** Schema change touches existing asset queries; new asset types
    need connector coverage before they produce findings.
*   **Effort:** High | **Fit:** Extends coverage to CI/CD and mobile inventory.

### Item 5: Graph Relations
*Enterprise graph relationships (`owned_by`, `trusts`, `federates_with`, `delegates_to`, `builds`, `publishes_to`, `consumes_from`, `signs`, `deploys_to`, `depends_on`) and bottleneck path analysis.*

*   **Verdict:** **PARTIAL**
*   **Codebase Evidence:**
    *   Enterprise Relations: **PARTIAL** -- `owned_by` exists in IOC graph
        (server/ioc_graph.go); supply chain, CI/CD build/deploy, and signing
        relations are missing.
    *   Path Analysis & Intent Generation: **PARTIAL** -- Dijkstra finds shortest
        paths to tier-zero keyword targets (server/attackpaths.go); finding
        follow-up intents already exist. Missing: third-party blast-radius analysis
        and automated follow-up intent creation for active lateral movement.
*   **Pros:** Maps multi-step lateral movement across identity providers and CI/CD
    pipelines; generates targeted exploration intents for high-value choke points.
*   **Cons & Risks:** Graph path calculation must remain bounded to prevent
    combinatorial explosion (retaining `maxAttackHops = 12`, as agreed by the
    operator).
*   **Effort:** Medium | **Fit:** Adopts BloodHound/NodeZero graph strengths in a
    self-hosted Go architecture.

---

## 5. Categorized Recommendations

### Do Now (Foundational: Scale & Evidence Contracts)
*   **PostgreSQL `campaign_work_items` & `SKIP LOCKED`:** Replaces `scheduler_state`
    JSON blob to enable durable 100+ target campaigns with lease renewal and crash
    recovery.
*   **Structured `ExecutionManifest`:** Replaces loose activity strings with
    cryptographic receipts (tool, version, argument hash, stdout hash, start/end)
    for verifiable audits.
*   **Pre-Flight `ScopeDecision` Enforcement:** Enforces dynamic target validation
    immediately before any socket connection to guarantee zero out-of-scope network
    traffic. Execution stays automatic -- the check runs in-process against the
    pre-authorized target feed, with no human step.

### Do Next (Core Surface Expansion & Active Verification)
*   **Granular MITRE ATT&CK Capability Registry:** Upgrades coarse 3x5 ledger to
    explicit `Txxxx` technique tracking (`implemented`, `tested`, `unsupported`)
    with a `read_only` boolean flag. The registry records capability only; it does
    not restrict execution -- active checks remain in scope per the operator's design.
*   **Disposable Synthetic Storage Validation:** Actively validates cloud storage
    permissions via ephemeral canary object write-and-immediate-delete
    (`forge-canary-<uuid>`).
*   **AWS IAM Simulation & Azure ARM What-If:** Tests active cloud permissions and
    deployment templates using credentials found during assessment.
*   **Asset Schema Expansion (CI/CD, Cloud, Identity, Mobile):** Adds `tenant`,
    `repo`, `runner`, `mobile_app`, and `vendor_org` to `assets.type`. `mobile_app`
    is inventory only.
*   **Supply-Chain Graph Relations (`trusts`, `builds`, `deploys_to`, `signs`):**
    Models build/deployment trust paths and generates automated follow-up assessment
    intents.
*   **RDAP Registration Age & CT First-Seen:** Computes infrastructure age and
    certificate history to filter ephemeral nodes and identify lookalikes.
*   **500+ Request Web Fuzzing with Count Telemetry:** Expands wordlists and
    persists explicit request-count evidence.

### Explore (Specialized Capabilities)
*   **Offline DB-IP / MaxMind Ingestion:** Fast, free IP geolocation enrichment
    without external network calls.

### Do Not Copy (Design Conflicts)
*   **Paid Commercial Intelligence APIs:** Conflicts with self-hosted cost
    independence for a single-operator Debian deployment; keep to public RDAP/CT
    and offline databases.
*   **Human-in-the-Loop Batch Approval Prompts:** Conflicts with the requirement
    for fully autonomous execution over pre-authorized target feeds.
*   **Uncontained/Unlogged Production Modification:** Any active state change that
    lacks an automated rollback snapshot and explicit target gate.

---

## 6. Phased Implementation Plan

```
[Phase 1: Scheduling & Evidence Core]
       |
       v
[Phase 2: Evidence Contracts, ATT&CK Registry & Active Cloud Validation]
       |
       v
[Phase 3: Asset Schema Expansion, Supply-Chain Graph & Active Storage Probes]
       |
       v
[Phase 4: Scale Validation]
```

### Phase 1: Scheduling & Evidence Core *(Prerequisite for 100+ Targets)*
*   **Dependencies:** None.
*   **Deliverables:**
    1.  Create `campaign_work_items` table in PostgreSQL.
    2.  Implement `SELECT ... FOR UPDATE SKIP LOCKED` claim dispatcher in
        `server/campaign_scheduler.go`.
    3.  Implement lease renewal heartbeat goroutine and automated expiry recovery
        reaper.
    4.  Define `ExecutionManifest` struct in `server/evidence/` capturing tool
        binary version, argument hash, execution timestamps, exit status, and
        stdout/stderr hashes.

### Phase 2: Evidence Contracts, ATT&CK Registry & Active Cloud Validation
*   **Dependencies:** Phase 1.
*   **Deliverables:**
    1.  Define `CapabilityCheck` model with `read_only` boolean flag and duration
        tracking.
    2.  Migrate `coverage_ledger` to a full MITRE ATT&CK technique table
        (`implemented`, `tested`, `unsupported`).
    3.  Implement pre-flight `ScopeDecision` socket filter enforcing target
        authorization immediately prior to network execution.
    4.  Implement AWS `DryRun`/IAM simulation and Azure ARM what-if checks using
        credentials found during assessment.
    5.  Wire RDAP registration age computation and CT first-seen extraction into
        domain reconnaissance.

### Phase 3: Asset Schema Expansion, Supply-Chain Graph & Active Storage Probes
*   **Dependencies:** Phase 2.
*   **Deliverables:**
    1.  Extend `assets.type` check constraint to include `tenant`, `repo`,
        `runner`, `mobile_app`, and `vendor_org`.
    2.  Implement `asset_relationships` table supporting `owned_by`, `trusts`,
        `federates_with`, `delegates_to`, `builds`, `publishes_to`,
        `consumes_from`, `signs`, `deploys_to`, `depends_on`.
    3.  Add disposable synthetic storage canary validation
        (`forge-canary-<uuid>` write + immediate delete) across S3 and GCS.
    4.  Upgrade Dijkstra path analysis to calculate betweenness centrality on
        third-party vendors and emit automated exploration intents.

### Phase 4: Scale Validation
*   **Dependencies:** Phases 1-3.
*   **Deliverables:**
    1.  Execute synthetic verification campaigns across 100, 500, and 1000 targets
        validating bounded memory, lease recovery, and complete execution manifest
        exports.

---

## 7. Recommended Next Step

**Draft the Technical Specification for Phase 1 (`campaign_work_items` & Execution Manifest):**
Define the exact PostgreSQL DDL migration, SQL `FOR UPDATE SKIP LOCKED` query
semantics, lease heartbeat lifecycle, and Go struct definitions for
`campaign_work_items` and `ExecutionManifest`.

---

## 8. Task Breakdown (Exact)

Phases run in order: Phase 2 needs Phase 1, Phase 3 needs Phase 2, Phase 4 needs
Phases 1-3. Tasks inside one phase run in the listed order unless marked
independent. Every task: local main only, no push, no live touches, focused tests,
isolated proof (test image with release ldflags, disposable Postgres where the task
touches the DB), then a fresh vet before adopt.

Delegation rule: each task is dispatched with only its own slice -- its description,
the files it touches, and its acceptance criteria. Never the full plan.

### Phase 1: Scheduling & Evidence Core

*   **1.1 `campaign_work_items` table.** New Postgres migration (check remote for
    the next migration number first; do not duplicate). Columns: id, target,
    kind/class, status (pending/leased/done/failed), lease_owner, leased_until,
    attempts, priority, payload JSONB, created_at, updated_at. Indexes on
    (status, leased_until) and (target). Acceptance: migration applies cleanly on
    a disposable Postgres; rollback removes the table.
*   **1.2 `SKIP LOCKED` claim dispatcher.** In `server/campaign_scheduler.go`:
    `SELECT ... FOR UPDATE SKIP LOCKED` claim, then `UPDATE ... SET status=leased,
    lease_owner, leased_until=NOW()+interval RETURNING` in a short transaction.
    The row lock is never held during tool work. Acceptance: two concurrent
    claimers never claim the same item (unit test with parallel goroutines).
*   **1.3 Lease heartbeat + expiry reaper.** Heartbeat goroutine extends
    `leased_until` while work runs. Reaper resets expired leases to pending,
    increments attempts, moves items past max attempts to failed. Depends on 1.2.
    Acceptance: kill a worker mid-lease on a disposable DB; the reaper returns the
    item to pending and it is claimed again.
*   **1.4 `ExecutionManifest` struct.** New type in `server/evidence/`: tool,
    version, argument hash, stdout hash, stderr hash, start/end timestamps, exit
    status. Written in the same transaction as the existing step-result write;
    hashes only, never full stdout (stdout already goes to CAS). Independent of
    1.1-1.3. Acceptance: a tool execution produces one manifest row with matching
    hashes (unit test with a fixed command).
*   **1.5 Replace the `scheduler_state` JSON blob.** Read/write paths in
    `server/campaign_scheduler.go` move from the `"campaign:scheduler_state"` blob
    to the `campaign_work_items` table, including a one-time migration of in-flight
    state. Depends on 1.1, 1.2. Acceptance: existing scheduler tests pass against
    the table; no code path reads the blob afterwards (grep).
*   **1.6 Phase 1 tests + isolated proof.** Focused suites (`server` scheduler
    tests, `db` tests) plus an isolated image run: dashboard 200, health version
    matches, a 3-target campaign completes with manifest rows present. Depends on
    1.1-1.5.

### Phase 2: Evidence Contracts, ATT&CK Registry & Active Cloud Validation

*   **2.1 `CapabilityCheck` model.** New table + Go type: technique/check id,
    `read_only` boolean, status (`implemented`/`tested`/`unsupported`), duration,
    failure reason, evidence ref. Acceptance: CRUD round-trip on a disposable DB.
*   **2.2 Migrate `coverage_ledger` to an ATT&CK technique table.** New table
    keyed by `Txxxx`; seed from MITRE cti STIX JSON (free GitHub pull, no key);
    map each existing 3x5 ledger cell to its techniques. Depends on 2.1.
    Acceptance: seeded table covers the existing ledger cells; a lookup by
    technique id returns status.
*   **2.3 Pre-flight `ScopeDecision` socket filter.** Check runs in-process
    immediately before any socket connect, against the pre-authorized target feed;
    each check records a `ScopeDecision` row. Stays automatic -- no human step.
    Acceptance: a connection attempt to an out-of-scope destination is blocked and
    logged; in-scope traffic is unaffected (unit test with a blocked and an
    allowed destination).
*   **2.4 AWS DryRun / IAM simulation + Azure ARM what-if.** Wire
    `SimulatePrincipalPolicy` + DryRun and ARM what-if into the permission checks
    using credentials found during assessment. Record results as `CapabilityCheck`
    rows. A credential that does not authenticate records "credential invalid",
    not "permission denied". Depends on 2.1. Acceptance: against a disposable
    setup, a simulated allowed action and a simulated denied action both record
    correctly.
*   **2.5 RDAP age + CT first-seen in domain recon.** Compute registration age
    from the stored `registered_at`; extract first-seen per certificate from CT
    (crt.sh); wire both into recon output. Independent of 2.1-2.4. Acceptance:
    recon output for a known domain carries age and first-seen values.
*   **2.6 Phase 2 tests + isolated proof.** Focused suites plus an isolated image
    run: ATT&CK table seeded, scope filter blocks out-of-scope, cloud checks
    record. Depends on 2.1-2.5.

### Phase 3: Asset Schema Expansion, Supply-Chain Graph & Active Storage Probes

*   **3.1 Extend `assets.type`.** Migration adding `tenant`, `repo`, `runner`,
    `mobile_app` (inventory only), `vendor_org` to the check constraint; update
    asset queries that enumerate types. Acceptance: an asset of each new type
    inserts and reads back; existing types unaffected.
*   **3.2 `asset_relationships` table.** Columns: from_asset, to_asset, relation
    (`owned_by`, `trusts`, `federates_with`, `delegates_to`, `builds`,
    `publishes_to`, `consumes_from`, `signs`, `deploys_to`, `depends_on`),
    evidence ref, created_at. Indexes on (from_asset, relation) and (to_asset,
    relation). Write path from recon/ingest. Depends on 3.1. Acceptance:
    relations insert, query by asset returns the expected edges.
*   **3.3 Canary storage validation.** `forge-canary-<uuid>` write + immediate
    delete across S3 and GCS, using credentials found during assessment. The
    delete is guaranteed by a `defer` in the same function that performs the
    write. Record the result. Independent of 3.1-3.2. Acceptance: disposable
    setup shows a write-then-delete pair and no leftover object.
*   **3.4 Dijkstra upgrade.** Betweenness centrality on third-party vendors,
    bounded by `maxAttackHops = 12`, emitting automated exploration intents for
    choke points. Depends on 3.2. Acceptance: on a fixture graph, the top
    centrality vendor emits an intent; hop count never exceeds 12.
*   **3.5 Phase 3 tests + isolated proof.** Focused suites plus an isolated image
    run: new asset types present, relations queryable, canary leaves nothing
    behind. Depends on 3.1-3.4.

### Phase 4: Scale Validation

*   **4.1 Synthetic campaigns (100 / 500 / 1000 targets).** Seed generator for
    synthetic targets; run each campaign on the isolated image; measure bounded
    memory, lease recovery (kill a worker mid-campaign), and manifest export
    completeness. Depends on Phases 1-3. Acceptance: all three sizes complete;
    no lease is lost after a worker kill; every tool execution has a manifest row
    in the export.
*   **4.2 Scale findings fix loop.** Any defect the scale runs expose gets a fix
    task of its own (same pattern: local main, tests, isolated proof, fresh vet)
    before the phase is called done. Depends on 4.1.
