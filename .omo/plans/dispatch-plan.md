# FORGE Dispatch Plan

## Overview

**Total Features**: 22 (8 system-upgrade + 14 gap-coverage)
**Estimated Effort**: 56-60 work units
**Agent Model**: Parallel subagent dispatch with dependency graph

---

## Dependency Analysis

### Layer 0: Independent (Dispatch Immediately)

These have **NO dependencies** -- can start in parallel:

| Feature | Plan | Effort | Agent Type | Scope |
|---------|------|--------|------------|-------|
| Live Cap 100 | system-upgrade | 0.5u | builder | config/campaign.go, README.md |
| DB-IP Geolocation | gap-coverage | 1u | builder | server/geoip.go, config |
| Banner CVE Expansion | gap-coverage | 2u | builder | server/bannercve.go (extend) |
| LOLBins/LOTL KB | gap-coverage | 2u | builder | server/lolbins_*.go, skill pack |
| Webhook Exfiltration | gap-coverage | 2u | builder | server/webhookexfil.go, skill pack |
| EDR Coverage | gap-coverage | 2u | builder | server/edrcoveragetool.go, skill pack |

**Dispatch Strategy**: 6 parallel agents, no worktrees needed (non-overlapping files)

---

### Layer 1: Light Dependencies (After Layer 0)

| Feature | Plan | Effort | Depends On | Agent Type |
|---------|------|--------|------------|------------|
| Large-Scale AD Test | gap-coverage | 1u | None (parallel OK) | builder |
| Peripheral Surfaces | gap-coverage | 3u | None (parallel OK) | builder |
| iOS Distribution | gap-coverage | 3u | None (parallel OK) | builder |
| Concurrent 100+ Targets | gap-coverage | 2u | Live Cap 100 (config) | builder |
| Supplier-to-Enterprise Pivot | gap-coverage | 2u | Peripheral Surfaces (model) | builder |

**Dispatch Strategy**:
- Layer 0 completes -> verify with reviewer
- Layer 1 starts: 5 parallel agents
- `Concurrent 100+` waits for `Live Cap 100` commit

---

### Layer 2: Cross-Cutting Features (Worktree Recommended)

These touch **multiple packages** or **shared config**:

| Feature | Plan | Effort | Files Touched | Worktree? |
|---------|------|--------|---------------|-----------|
| Tor/SOCKS Tunnel | system-upgrade | 4-5u | Dockerfile, config, server, traffic | **YES** |
| SoftEther VPN | system-upgrade | 3-4u | Dockerfile, config, server | **YES** |
| BLOODALCHEMY | system-upgrade | 4-5u | server, agent, skills | **YES** |
| SAML Token Faking | system-upgrade | 5-6u | go.mod, server, skills | **YES** |
| Supply-Chain Assessment | gap-coverage | 4u | db, server, skills | **YES** |
| Cross-Org Trust Mapping | gap-coverage | 3u | db, server | **YES** |
| DCSync/RBCD/LAPS | gap-coverage | 4u | server, skills | **YES** |

**Dispatch Strategy**:
- Create **7 worktrees** (one per feature)
- Each worktree gets **dedicated builder agent**
- Main thread coordinates, no merge conflicts

---

### Layer 3: Integration Features (Sequential)

| Feature | Plan | Effort | Depends On | Agent Type |
|---------|------|--------|------------|------------|
| Webshells JSP/ASPX | system-upgrade | 2-3u | LOLBins KB (escape commands) | builder |
| JSP Implants | system-upgrade | 2-3u | Webshells (templates) | builder |

**Dispatch Strategy**: Sequential, same agent

---

## Worktree Map

```
forge/                          # main (Layer 0-1 features)
forge-wt-tor/                   # Tor/SOCKS Tunnel
forge-wt-softether/             # SoftEther VPN
forge-wt-bloodalchemy/          # BLOODALCHEMY (3 paths)
forge-wt-saml/                  # SAML Token Faking
forge-wt-supplychain/           # Supply-Chain Assessment
forge-wt-trustgraph/            # Cross-Org Trust Mapping
forge-wt-adadvanced/            # DCSync/RBCD/LAPS
```

**Worktree Creation**:
```bash
cd /home/bryan/Projects/forge
git worktree add ../forge-wt-tor -b feature/tor-tunnel
git worktree add ../forge-wt-softether -b feature/softether-vpn
git worktree add ../forge-wt-bloodalchemy -b feature/bloodalchemy
git worktree add ../forge-wt-saml -b feature/saml-forgery
git worktree add ../forge-wt-supplychain -b feature/supply-chain
git worktree add ../forge-wt-trustgraph -b feature/trust-graph
git worktree add ../forge-wt-adadvanced -b feature/ad-advanced
```

**Cleanup** (after merge):
```bash
git worktree remove ../forge-wt-tor --force
# ... repeat for each worktree
```

---

## Agent Dispatch Schedule

### Wave 1: Layer 0 (6 parallel agents)

```yaml
agents:
  - id: builder-live-cap
    type: cavecrew-builder
    scope: config/campaign.go, config/campaign_test.go, README.md
    task: |
      Change MaxActiveTargets default from 2 to 100.
      Update test expectation in campaign_test.go.
      Update README documentation.
    verify: go test ./config/...

  - id: builder-geoip
    type: cavecrew-builder
    scope: server/geoip.go, server/geoip_test.go, config/config.go
    task: |
      Implement geoip tool using MaxMind GeoLite2.
      Add GeoIPDBPath config field.
      Add test with mock database.
    verify: go test ./server/geoip*.go

  - id: builder-banner-cve
    type: cavecrew-builder
    scope: server/bannercve.go
    task: |
      Expand bannerPatterns from 4 to 50+ products.
      Add PostgreSQL, Redis, MongoDB, Tomcat, IIS, Jetty, etc.
      Maintain existing regex style.
    verify: go test ./server/bannercve*.go

  - id: builder-lolbins
    type: cavecrew-builder
    scope: server/lolbins_windows.go, server/lolbins_catalog.go, skills/lolbins-recipes/
    task: |
      Create Windows LOLBins catalog (200+ entries from LOLBAS).
      Extend Linux GTFOBins from 24 to 300+.
      Add lolbins skill pack with 3 recipes.
    verify: go test ./server/lolbins*.go

  - id: builder-webhook-exfil
    type: cavecrew-builder
    scope: server/webhookexfil.go, config/config.go, skills/exfil-webhook-recipes/
    task: |
      Implement webhook exfiltration tool with rotation.
      Add ExfilConfig to campaign config.
      Create skill pack with 3 recipes.
    verify: go test ./server/webhook*.go

  - id: builder-edr-coverage
    type: cavecrew-builder
    scope: server/edrcoveragetool.go, skills/edr-coverage-recipes/
    task: |
      Implement EDR coverage detection tool.
      Create skill pack with 3 recipes.
    verify: go test ./server/edrcoverage*.go
```

**Wave 1 Review** (after all 6 complete):
```yaml
agents:
  - id: reviewer-wave1
    type: cavecrew-reviewer
    scope: All Layer 0 changes
    task: |
      Review all 6 features for:
      - Test coverage
      - Config validation
      - Security implications
      - Documentation completeness
```

---

### Wave 2: Layer 1 (5 parallel agents)

```yaml
agents:
  - id: builder-ad-scale
    type: cavecrew-builder
    scope: server/ad_scale_test.go
    task: |
      Create benchmark test for 110K AD objects.
      Profile memory, CPU, time.
      Assert <5 min, <500MB.
    verify: go test -run TestADEnumeration110K ./server/

  - id: builder-peripheral
    type: cavecrew-builder
    scope: server/peripheraltool.go, db/asset.go, skills/peripheral-surfaces-recipes/
    task: |
      Implement peripheral surfaces discovery.
      Add 4 new asset types to db/asset.go.
      Create skill pack with 4 recipes.
    verify: go test ./server/peripheral*.go

  - id: builder-ios
    type: cavecrew-builder
    scope: server/iostool.go, skills/ios-distribution-recipes/
    task: |
      Implement iOS distribution analysis tool.
      Create skill pack with 4 recipes.
      Document macOS runner requirement.
    verify: go test ./server/ios*.go

  - id: builder-concurrent-100
    type: cavecrew-builder
    scope: server/campaign_scheduler.go, server/task_admission_test.go
    task: |
      Depends on: Live Cap 100 commit.
      Add priority aging to scheduler.
      Create 100-target fairness benchmark.
    verify: go test -run Test100TargetFairness ./server/

  - id: builder-supplier-pivot
    type: cavecrew-builder
    scope: server/supplierpivottool.go, skills/supplier-pivot-recipes/
    task: |
      Implement supplier-to-enterprise pivot tool.
      Create skill pack with 3 recipes.
    verify: go test ./server/supplierpivot*.go
```

**Wave 2 Review**:
```yaml
agents:
  - id: reviewer-wave2
    type: cavecrew-reviewer
    scope: All Layer 1 + 2 changes
```

---

### Wave 3: Layer 2 (7 parallel agents, worktrees)

```yaml
agents:
  - id: builder-tor
    type: cavecrew-builder
    worktree: forge-wt-tor
    scope: Dockerfile, config/campaign.go, server/tortool.go, server/tunneltool.go, traffic/mitm_ca.go, skills/tor-tunneling-recipes/
    task: |
      Add Tor daemon to Dockerfile.
      Add TorEnabled/TorControlPort/TorSOCKSPort config.
      Implement tortool with circuit_status/new_identity actions.
      Extend tunneltool with action: socks5.
      Wire dialViaSOCKS5 to Tor SOCKS port.
      Create skill pack with 3 recipes.
    verify: |
      go test ./server/tortool*.go ./server/tunnel_socks*.go
      docker build --target runtime -t forge:tor-test .
    branch: feature/tor-tunnel

  - id: builder-softether
    type: cavecrew-builder
    worktree: forge-wt-softether
    scope: Dockerfile, config/campaign.go, server/softethertool.go, skills/softether-tunneling-recipes/
    task: |
      Add softether-vpnclient to Dockerfile.
      Add EgressVPNType config enum.
      Implement softethertool with connect/disconnect/status.
      Create skill pack with 4 recipes.
    verify: go test ./server/softether*.go
    branch: feature/softether-vpn

  - id: builder-bloodalchemy
    type: cavecrew-builder
    worktree: forge-wt-bloodalchemy
    scope: server/bloodalchemytool.go, server/lsass_dump.go, server/memory_dump.go, skills/memory-forensics-recipes/, skills/malware-analysis-recipes/
    task: |
      Implement BLOODALCHEMY string blob decryptor.
      Implement LSASS dump orchestration (Windows).
      Implement Linux memory extraction.
      Create 2 skill packs with 6 recipes total.
    verify: go test ./server/bloodalchemy*.go ./server/lsass*.go ./server/memory*.go
    branch: feature/bloodalchemy

  - id: builder-saml
    type: cavecrew-builder
    worktree: forge-wt-saml
    scope: go.mod, server/samltool.go, server/saml_forge.go, skills/saml-attacks-recipes/
    task: |
      Add github.com/crewjam/saml dependency.
      Implement samltool with parse/validate/forge/wrap/replay.
      Implement XSW attack primitive.
      Create skill pack with 5 recipes.
    verify: go test ./server/saml*.go
    branch: feature/saml-forgery

  - id: builder-supplychain
    type: cavecrew-builder
    worktree: forge-wt-supplychain
    scope: db/schema.sql, server/supplychaintool.go, skills/supply-chain-recipes/
    task: |
      Add trust_edges table to schema.
      Implement supply chain assessment tool.
      Create skill pack with 5 recipes.
    verify: go test ./server/supplychain*.go
    branch: feature/supply-chain

  - id: builder-trustgraph
    type: cavecrew-builder
    worktree: forge-wt-trustgraph
    scope: db/schema.sql, server/trustgraphtool.go
    task: |
      Extend trust_edges schema (if not done by supplychain).
      Implement trust graph query tool.
      Add path/pivot/trust_score actions.
    verify: go test ./server/trustgraph*.go
    branch: feature/trust-graph

  - id: builder-adadvanced
    type: cavecrew-builder
    worktree: forge-wt-adadvanced
    scope: server/dcsynctool.go, server/rbcdtool.go, server/lapstool.go, skills/ad-advanced-recipes/
    task: |
      Implement DCSync tool.
      Implement RBCD abuse tool.
      Implement LAPS extraction tool.
      Create skill pack with 4 recipes.
    verify: go test ./server/dcsync*.go ./server/rbcd*.go ./server/laps*.go
    branch: feature/ad-advanced
```

**Wave 3 Review** (per worktree):
```yaml
agents:
  - id: reviewer-tor
    type: cavecrew-reviewer
    worktree: forge-wt-tor
    scope: Tor/SOCKS changes

  - id: reviewer-softether
    type: cavecrew-reviewer
    worktree: forge-wt-softether
    scope: SoftEther changes

  # ... repeat for each worktree
```

---

### Wave 4: Layer 3 (Sequential)

```yaml
agents:
  - id: builder-webshells-jsp-aspx
    type: cavecrew-builder
    scope: skills/persistence-recipes/recipes/persist-webshell-jsp.yaml, skills/persistence-recipes/recipes/persist-webshell-aspx.yaml, server/webshell_detect.go
    task: |
      Depends on: LOLBins KB (escape commands reference).
      Create JSP webshell recipe.
      Create ASPX webshell recipe.
      Implement web server detection tool.
    verify: go test ./server/webshell*.go

  - id: builder-jsp-implants
    type: cavecrew-builder
    scope: server/jsp_implant.go, skills/payload-generation-recipes/recipes/jsp-*.yaml
    task: |
      Depends on: Webshells JSP (template patterns).
      Implement JSP implant generator.
      Add obfuscation (whitespace, comments, encoding).
      Create 2 recipes.
    verify: go test ./server/jsp_implant*.go
```

---

## Merge Strategy

### Per-Wave Merge Order

1. **Wave 1** -> merge to `main` first (no conflicts, foundation)
2. **Wave 2** -> merge after Wave 1 verified
3. **Wave 3** -> each worktree merges independently after review
4. **Wave 4** -> merge after Wave 3 JSP work complete

### Conflict Resolution Priority

| Feature | Priority | Reason |
|---------|----------|--------|
| Config changes | HIGHEST | Shared across worktrees |
| Dockerfile | HIGH | Multiple packages added |
| go.mod | HIGH | Dependency additions |
| server/*.go | MEDIUM | Mostly new files |
| skills/ | LOW | Independent directories |

### Merge Commands

```bash
# Wave 1-2 (direct to main)
git checkout main
git merge --ff-only feature/live-cap-100
git merge --ff-only feature/geoip
# ... etc

# Wave 3 (worktrees)
cd /home/bryan/Projects/forge
git checkout main
git merge feature/tor-tunnel --no-ff -m "feat(tunnel): add Tor/SOCKS support"
# Resolve conflicts, then:
git worktree remove ../forge-wt-tor --force
```

---

## Verification Checkpoints

### Per-Agent Verification

```bash
# Builder agents must pass:
go test ./server/<feature>*.go
go vet ./server/<feature>*.go

# Reviewer agents must verify:
go test ./...  # Full suite
go build ./cmd/forge
```

### Per-Wave Verification

```bash
# After Wave 1:
go test ./config/... ./server/bannercve*.go ./server/lolbins*.go ./server/webhook*.go ./server/edrcoverage*.go

# After Wave 2:
go test ./server/ad_scale*.go ./server/peripheral*.go ./server/ios*.go ./server/supplierpivot*.go

# After Wave 3 (each worktree):
cd ../forge-wt-tor && go test ./...
cd ../forge-wt-softether && go test ./...
# ... etc

# After Wave 4:
go test ./server/webshell*.go ./server/jsp*.go
```

### Final Verification

```bash
# All features merged:
go test ./...
go build ./cmd/forge
npm run check && npm run build:static
./scripts/test-with-pg.sh
```

---

## Agent Type Reference

| Type | Use Case | Output Format |
|------|----------|---------------|
| `cavecrew-builder` | Surgical edits, 1-2 files | `<path:line-range> -- <change>` |
| `cavecrew-investigator` | Code search, symbol lookup | `<path:line> -- symbol -- note` |
| `cavecrew-reviewer` | Diff review, security audit | `<path:line>: severity: problem` |

**Cavecrew benefit**: 60% token compression vs vanilla agents. Main context lasts longer across 20+ delegations.

---

## Risk Mitigation

### Worktree Isolation

Each Layer 2 feature gets isolated worktree -> no merge conflicts during development.

### Parallel Limits

Max 7 concurrent agents (matches available worktrees). Main thread monitors progress.

### Rollback Points

Each wave creates git tag:
```bash
git tag wave-1-complete
git tag wave-2-complete
git tag wave-3-complete
git tag wave-4-complete
```

### Health Checks

```yaml
# After each wave:
go test ./...           # Must pass
go build ./cmd/forge    # Must succeed
docker compose config   # Must validate
```

---

## Timeline Estimate

| Wave | Agents | Duration | Cumulative |
|------|--------|----------|------------|
| Wave 0 (prep) | -- | 10 min | 10 min |
| Wave 1 | 6 parallel | 2-3 hours | 3 hours |
| Wave 2 | 5 parallel | 2-3 hours | 6 hours |
| Wave 3 | 7 parallel | 4-5 hours | 11 hours |
| Wave 4 | 2 sequential | 1-2 hours | 13 hours |
| Integration | -- | 2 hours | 15 hours |
| **TOTAL** | **20 agents** | **~15 hours** | -- |

---

## Execution Complete [ok]

Dispatch plan was executed by the completed Wave 0-4 rollout:
- Each task has **exact scope** (files)
- Each task has **verification command**
- Dependencies are **explicit**
- Worktrees prevent **merge conflicts**
- Reviewers provide **quality gate**

**Completion check:** [x] All 22 feature units are recorded complete in `.agents/STATE.md`.
`go run ./cmd/forge-work resume` reports 52 done and 0 open. Future work must be added to the
current goal ledger rather than restarting this dispatch plan.
