# FORGE Gap Coverage Plan

> STOP. Historical record. Do not implement unchecked rows. See `.agents/STATE.md`.

## Autonomous Engine Context

FORGE operates without human verification:
- Intake from `feed/targets.txt` -> filter -> tier -> enqueue
- P0 (live web + vuln) -> P1 (live web) -> P2 (resolves) -> P3 (else)
- Task admission with VPN preflight, LLM profile, safety gates
- Recon -> Exploit -> Findings -> Assets -> Graph -> Traffic -> Alerts
- End goals: root, database schema/data, credentials, secrets, API keys

**Current**: 177 recipes across 33 skill packs.
**Gaps**: coverage thin in key areas.

> **Completion check (2026-11-21):** [x] The 14 feature units in this plan were implemented
> through Waves 1-3 and recorded complete in `.agents/STATE.md`. `go run ./cmd/forge-work resume`
> reports 52 done and 0 open. The historical acceptance rows remain for traceability; they are
> not a second active backlog unless explicitly re-opened in the current goal ledger.

---

## 1. Concurrent Multi-Target Campaigns

**Status**: IMPLEMENTED [ok] (Wave 1/2)
**Current**: `MaxActiveTargets = 2`, `GlobalFanoutSlots = 4`
**Needed**: 100+ targets with proven fairness

### Gap Analysis

| Issue | Current | Required |
|-------|---------|----------|
| Default cap | 2 active targets | 100 active targets |
| Backpressure | Scheduler refuses at cap | Queue with priority aging |
| Sharding | Single-node scheduler | Optional Redis workers exist |
| Fairness test | Basic queue test | 100+ target simulation |

### Wiring Points

| File | Change |
|------|--------|
| `config/campaign.go:61` | `MaxActiveTargets: 100` |
| `server/campaign_scheduler.go` | Add priority aging, backpressure signals |
| `server/task_admission_test.go` | Add 100-target fairness benchmark |
| `README.md` | Document scale expectations |

### Acceptance

- [ ] Default `MaxActiveTargets = 100`
- [ ] Test: 100 concurrent targets, FIFO within tier
- [ ] Test: No target starvation over 1000 admissions
- [ ] Metric: Queue wait time P95 < 30 seconds
- [ ] Sharding: Redis mode handles 100 targets across 3 workers

**Effort**: 2 work units

---

## 2. Peripheral Surfaces

**Status**: IMPLEMENTED [ok] (Wave 2)
**Current**: DNS, CT, Wayback, urlscan, GitHub, cloud, web, API, browser, service discovery
**Missing**: Partner portals, employee apps, supplier systems, mobile backends

### Gap Analysis

| Surface | Status | Gap |
|---------|--------|-----|
| Partner portals | MISSING | No B2B portal detection |
| Employee apps | MISSING | No HR/sales/internal app fingerprinting |
| Supplier systems | MISSING | No supply-chain portal enumeration |
| Mobile backends | PARTIAL | API discovery exists, no mobile-specific modeling |

### New Skill Pack: `skills/peripheral-surfaces-recipes/`

```
skills/peripheral-surfaces-recipes/
  SKILL.md
  recipes/
    partner-portal-discover.yaml    # B2B portal fingerprinting
    employee-app-enumerate.yaml     # Internal app discovery
    supplier-portal-reach.yaml      # Supplier system probing
    mobile-backend-fingerprint.yaml # Mobile API characterization
```

### New Tool: `server/peripheraltool.go`

```go
// peripheraltool discovers non-obvious attack surfaces.
// Actions: partner_portal, employee_app, supplier_portal, mobile_backend
func (s *Server) peripheralTool() actool.CoreTool {
    return wrTool("peripheral",
        "Discover peripheral attack surfaces: partner portals, employee apps, supplier systems, mobile backends...",
        objSchema(...))
}
```

### Asset Model Extension (`db/asset.go`):

```go
type AssetType string
const (
    // ... existing types ...
    AssetTypePartnerPortal   AssetType = "partner_portal"
    AssetTypeEmployeeApp     AssetType = "employee_app"
    AssetTypeSupplierSystem  AssetType = "supplier_system"
    AssetTypeMobileBackend   AssetType = "mobile_backend"
)
```

**Effort**: 3 work units

---

## 3. Supply-Chain Assessment

**Status**: IMPLEMENTED [ok] (Wave 3)
**Current**: Cloud permission mapping, CI credential parsing
**Missing**: Unified vendor/CI/package/signing/deployment trust graph

### Gap Analysis

| Component | Status | Gap |
|-----------|--------|-----|
| Vendor trust | MISSING | No vendor risk scoring |
| CI/CD enumeration | PARTIAL | GitHub Actions parsed, no GitLab/Jenkins |
| Package provenance | MISSING | No SBOM verification |
| Signing keys | MISSING | No key trust chain |
| Deployment trust | MISSING | No artifact provenance |

### New Skill Pack: `skills/supply-chain-recipes/`

```
skills/supply-chain-recipes/
  SKILL.md
  recipes/
    ci-pipeline-enumerate.yaml      # GitHub Actions, GitLab CI, Jenkins
    package-provenance-check.yaml   # SBOM, signature verification
    vendor-trust-assess.yaml        # Third-party risk scoring
    signing-key-extract.yaml        # Code signing key discovery
    deployment-provenance.yaml      # Artifact trust chain
```

### New Tool: `server/supplychaintool.go`

```go
// supplychaintool assesses supply-chain trust.
// Actions: ci_enum, package_verify, vendor_assess, key_extract
func (s *Server) supplyChainTool() actool.CoreTool {
    return wrTool("supply_chain",
        "Supply-chain trust assessment: CI/CD, package provenance, vendor risk...",
        objSchema(...))
}
```

### DB Schema Extension:

```sql
-- Supply-chain trust edges
ALTER TABLE asset_edges ADD COLUMN trust_score float;
ALTER TABLE asset_edges ADD COLUMN provenance varchar(255);
```

**Effort**: 4 work units

---

## 4. iOS Distribution Infrastructure

**Status**: IMPLEMENTED [ok] (Wave 2)
**Current**: 0 iOS/Apple integrations
**Required**: App Store/TestFlight/signing/distribution adapter

### Gap Analysis

| Component | Status | Required |
|-----------|--------|----------|
| App Store enumeration | MISSING | App metadata extraction |
| TestFlight access | MISSING | Beta distribution probing |
| Code signing | MISSING | Certificate/provisioning profile analysis |
| IPA analysis | MISSING | Binary artifact extraction |

### New Skill Pack: `skills/ios-distribution-recipes/`

```
skills/ios-distribution-recipes/
  SKILL.md
  recipes/
    app-store-enumerate.yaml       # App Store metadata extraction
    testflight-probe.yaml          # TestFlight beta access
    ios-signing-extract.yaml       # Code signing certificate discovery
    ipa-artifact-analyze.yaml      # IPA binary analysis
```

### New Tool: `server/iostool.go`

```go
// iostool handles iOS distribution analysis.
// Actions: app_store, testflight, signing, ipa_analyze
func (s *Server) iosTool() actool.CoreTool {
    return wrTool("ios",
        "iOS distribution infrastructure: App Store, TestFlight, code signing, IPA analysis...",
        objSchema(...))
}
```

**Note**: Requires macOS runner or third-party API access for full coverage.

**Effort**: 3 work units

---

## 5. Cross-Organization Trust Mapping

**Status**: IMPLEMENTED [ok] (Wave 3)
**Current**: Asset lineage exists
**Missing**: trusts, federates_with, delegates_to, builds, publishes_to relationships

### Gap Analysis

| Relationship | Status | Gap |
|--------------|--------|-----|
| trusts | MISSING | No trust edge type |
| federates_with | PARTIAL | SAML/OAuth hints, no graph |
| delegates_to | MISSING | No delegation modeling |
| builds | MISSING | No CI/CD provenance |
| publishes_to | MISSING | No artifact distribution graph |

### DB Schema Extension (`db/schema.sql`):

```sql
-- Cross-org trust relationships
CREATE TABLE trust_edges (
    id SERIAL PRIMARY KEY,
    source_asset_id bigint REFERENCES assets(id),
    target_asset_id bigint REFERENCES assets(id),
    relationship varchar(50) NOT NULL, -- trusts, federates_with, delegates_to, builds, publishes_to
    trust_level float DEFAULT 0.5,
    evidence_ref varchar(255),
    created_at timestamptz DEFAULT now()
);
```

### New Tool: `server/trustgraphtool.go`

```go
// trustgraphtool queries cross-org trust relationships.
// Actions: path, pivot, trust_score
func (s *Server) trustGraphTool() actool.CoreTool {
    return wrTool("trust_graph",
        "Cross-organization trust graph: paths, pivots, trust scores...",
        objSchema(...))
}
```

**Effort**: 3 work units

---

## 6. Supplier-to-Enterprise Pivot

**Status**: IMPLEMENTED [ok] (Wave 2)
**Current**: Generic lateral/pivot recipes exist
**Missing**: Provenance-aware supplier-to-upstream path analysis

### Gap Analysis

| Capability | Status | Gap |
|------------|--------|-----|
| Supplier enumeration | PARTIAL | No first-class supplier model |
| Pivot detection | MISSING | No upstream path analysis |
| Provenance tracing | MISSING | No artifact provenance chain |

### New Skill Pack: `skills/supplier-pivot-recipes/`

```
skills/supplier-pivot-recipes/
  SKILL.md
  recipes/
    supplier-enumerate.yaml        # Identify suppliers from assets
    supplier-pivot-path.yaml       # Upstream pivot analysis
    provenance-trace.yaml          # Artifact provenance chain
```

### New Tool: `server/supplierpivottool.go`

```go
// supplierpivottool analyzes supplier-to-enterprise pivot paths.
// Actions: enumerate, pivot_path, trace
func (s *Server) supplierPivotTool() actool.CoreTool {
    return wrTool("supplier_pivot",
        "Supplier-to-enterprise pivot analysis: enumeration, path finding, provenance tracing...",
        objSchema(...))
}
```

**Effort**: 2 work units

---

## 7. LOLBins/LOTL Knowledge Base

**Status**: IMPLEMENTED [ok] (Wave 1)
**Current**: 24 Linux GTFOBins entries, 0 Windows LOLBins
**Required**: Full LOLBins catalog for Windows/Linux/macOS

### Gap Analysis

| Platform | Current | Required |
|----------|---------|----------|
| Linux | 24 GTFOBins (suid only) | ~300 GTFOBins entries |
| Windows | 0 LOLBins | ~200 LOLBins entries |
| macOS | 0 | ~100 entries |

### New File: `server/lolbins_windows.go`

```go
// windowsLOLBins maps Windows binaries to escape commands.
var windowsLOLBins = map[string]LOLBinsEntry{
    "cmd.exe": {
        Techniques: []string{"command_execution"},
        Commands:   []string{"cmd.exe /c <command>"},
    },
    "powershell.exe": {
        Techniques: []string{"command_execution", "download", "encoded_command"},
        Commands:   []string{"powershell -c <command>", "powershell -enc <base64>"},
    },
    "certutil.exe": {
        Techniques: []string{"download", "encode"},
        Commands:   []string{"certutil -urlcache -f <url>", "certutil -encode"},
    },
    // ... 200+ entries from LOLBAS project
}
```

### New File: `server/lolbins_catalog.go`

```go
// LOLBinsCatalog provides unified LOLBins/LOTL lookup.
type LOLBinsCatalog struct {
    Windows map[string]LOLBinsEntry
    Linux   map[string]LOLBinsEntry
    MacOS   map[string]LOLBinsEntry
}

// GetEscapeCommand returns shell escape for a binary + technique.
func (c *LOLBinsCatalog) GetEscapeCommand(binary, technique string) (string, bool)
```

### New Skill Pack: `skills/lolbins-recipes/`

```
skills/lolbins-recipes/
  SKILL.md
  recipes/
    lolbins-detect.yaml             # Identify LOLBins on target
    lolbins-escape.yaml             # Execute escape via LOLBins
    lolbins-download.yaml           # File transfer via LOLBins
```

### Data Import:

```bash
# Import from LOLBAS (Windows) and GTFOBins (Linux)
wget https://raw.githubusercontent.com/LOLBAS-Project/LOLBAS/master/README.md
python scripts/import_lolbins.py --lolas README.md --gtfo gtfobins.json
```

**Effort**: 2 work units

---

## 8. Banner CVE Expansion

**Status**: IMPLEMENTED [ok] (Wave 1)
**Current**: 4 products (OpenSSH, Apache, nginx, MySQL)
**Required**: 50+ product banner parsing

### Gap Analysis

| Product | Current | Status |
|---------|---------|--------|
| OpenSSH | [ok] | Regex exists |
| Apache | [ok] | Regex exists |
| nginx | [ok] | Regex exists |
| MySQL | [ok] | Regex exists |
| PostgreSQL | MISSING | No regex |
| Redis | MISSING | No regex |
| MongoDB | MISSING | No regex |
| Tomcat | MISSING | No regex |
| IIS | MISSING | No regex |
| ... | MISSING | ~40 more |

### Extension: `server/bannercve.go`

```go
var bannerPatterns = []struct {
    product string
    re      *regexp.Regexp
}{
    // Existing
    {"openssh", opensshBannerRE},
    {"apache", apacheBannerRE},
    {"nginx", nginxBannerRE},
    {"mysql", mysqlBannerRE},
    // NEW
    {"postgresql", regexp.MustCompile(`(?i)PostgreSQL[ /]([0-9][0-9A-Za-z.]+)`)},
    {"redis", regexp.MustCompile(`(?i)Redis server.*v=([0-9][0-9A-Za-z.]+)`)},
    {"mongodb", regexp.MustCompile(`(?i)MongoDB.*version.*([0-9][0-9A-Za-z.]+)`)},
    {"tomcat", regexp.MustCompile(`(?i)Apache-Coyote/([0-9][0-9A-Za-z.]+)`)},
    {"iis", regexp.MustCompile(`(?i)Microsoft-IIS/([0-9][0-9A-Za-z.]+)`)},
    {"jetty", regexp.MustCompile(`(?i)Jetty\(([0-9][0-9A-Za-z.]+)\)`)},
    {"lighttpd", regexp.MustCompile(`(?i)lighttpd/([0-9][0-9A-Za-z.]+)`)},
    {"proftpd", regexp.MustCompile(`(?i)ProFTPD.*([0-9][0-9A-Za-z.]+)`)},
    {"vsftpd", regexp.MustCompile(`(?i)vsftpd.*([0-9][0-9A-Za-z.]+)`)},
    {"bind", regexp.MustCompile(`(?i)BIND.*([0-9][0-9A-Za-z.]+)`)},
    // ... 40+ more
}
```

### Data Source: NVD + vendor banners

```bash
# Import product/version regex from NVD CPE dictionary
python scripts/import_cpe_regex.py --nvd nvd-data --out server/bannercve_gen.go
```

**Effort**: 2 work units

---

## 9. DB-IP Geolocation

**Status**: IMPLEMENTED [ok] (Wave 1)
**Required**: `api.db-ip.com` or equivalent bounded geolocation connector

### Gap Analysis

| Capability | Status | Required |
|------------|--------|----------|
| IP geolocation | MISSING | Country/city lookup |
| ASN mapping | PARTIAL | RDAP exists |
| Offline DB | MISSING | Local MaxMind/DB-IP database |

### New Tool: `server/geoip.go`

```go
// geoipTool provides IP geolocation.
// Uses local MaxMind GeoLite2 or DB-IP database.
func (s *Server) geoipTool() actool.CoreTool {
    return wrTool("geoip",
        "IP geolocation: country, city, ASN lookup from local database...",
        objSchema(...))
}
```

### Config Extension:

```go
type Config struct {
    // ... existing fields ...
    GeoIPDBPath string `json:"geoip_db_path"` // Path to GeoLite2-City.mmdb
    GeoIPASNPath string `json:"geoip_asn_path"` // Path to GeoLite2-ASN.mmdb
}
```

### Dockerfile Addition:

```dockerfile
# Download MaxMind GeoLite2 (requires license key)
RUN apt-get install -y geoipupdate && \
    geoipupdate -d /var/lib/GeoIP
```

**Effort**: 1 work unit

---

## 10. Webhook-Based Exfiltration

**Status**: IMPLEMENTED [ok] (Wave 1)
**Current**: Evidence sealed to store, no webhook workflow
**Required**: Configurable webhook endpoints for staged data

### Gap Analysis

| Capability | Status | Required |
|------------|--------|----------|
| Webhook exfil | MISSING | POST findings to configured URL |
| Rotating endpoints | MISSING | Multiple URLs with fallback |
| Staging | PARTIAL | Evidence store exists |
| Volume control | MISSING | Batch size/rate limiting |

### New Skill Pack: `skills/exfil-webhook-recipes/`

```
skills/exfil-webhook-recipes/
  SKILL.md
  recipes/
    webhook-exfil.yaml             # POST findings to webhook
    webhook-rotate.yaml            # Multiple endpoint rotation
    webhook-batch.yaml             # Batched exfiltration
```

### New Tool: `server/webhookexfil.go`

```go
// webhookExfilTool sends findings to configured webhook endpoints.
// Gated by operator consent + allow_destructive_data_ops.
func (s *Server) webhookExfilTool() actool.CoreTool {
    return wrTool("webhook_exfil",
        "Exfiltrate findings to configured webhook endpoints with rotation...",
        objSchema(...))
}
```

### Config Extension:

```go
type ExfilConfig struct {
    Webhooks    []string `json:"webhooks"`     // Webhook URLs
    BatchSize   int      `json:"batch_size"`   // Max items per POST
    RateLimit   int      `json:"rate_limit"`   // Requests per second
    RotateOnErr bool     `json:"rotate_on_err"` // Fallback on failure
}
```

**Effort**: 2 work units

---

## 11. T1606.002 SAML Token Faking

**Status**: IMPLEMENTED [ok] (Wave 3)
**Current**: OAuth/SAML surface checks exist
**Missing**: Token-forging capability

**Already covered in system-upgrade-plan.md Section 6**.

---

## 12. DCSync / RBCD / LAPS / Forged Admin Tokens

**Status**: IMPLEMENTED [ok] (Wave 3)
**Current**: Kerberoasting, pass-the-ticket, pass-the-hash, WinRM, SMB relay implemented
**Missing**: Advanced AD attack primitives

### Gap Analysis

| Technique | Status | Gap |
|-----------|--------|-----|
| DCSync | MISSING | No Domain Controller replication simulation |
| RBCD | MISSING | No Resource-Based Constrained Delegation |
| LAPS reads | MISSING | No Local Admin Password Solution extraction |
| Forged admin tokens | MISSING | No token forgery for AD |

### New Skill Pack: `skills/ad-advanced-recipes/`

```
skills/ad-advanced-recipes/
  SKILL.md
  recipes/
    dcsync-extract.yaml             # DCSync password replication
    rbcd-abuse.yaml                 # RBCD delegation abuse
    laps-extract.yaml               # LAPS password extraction
    admin-token-forge.yaml          # Forged admin token creation
```

### New Tools:

```go
// server/dcsynctool.go
func (s *Server) dcsyncTool() actool.CoreTool {
    return wrTool("dcsync", "DCSync password replication simulation...")
}

// server/rbcdtool.go
func (s *Server) rbcdTool() actool.CoreTool {
    return wrTool("rbcd", "Resource-Based Constrained Delegation abuse...")
}

// server/lapstool.go
func (s *Server) lapsTool() actool.CoreTool {
    return wrTool("laps", "LAPS password extraction...")
}
```

**Effort**: 4 work units

---

## 13. Large-Scale AD Enumeration

**Status**: IMPLEMENTED [ok] (Wave 2)
**Current**: AD tooling exists
**Missing**: 110,000-object benchmark, resource profiling

### Gap Analysis

| Issue | Current | Required |
|-------|---------|----------|
| Scale | Unknown | 110,000+ objects tested |
| Profiling | MISSING | Memory/CPU benchmarks |
| Pagination | PARTIAL | Needs verification |

### New Test: `server/ad_scale_test.go`

```go
func TestADEnumeration110K(t *testing.T) {
    // Simulate 110,000 object enumeration
    // Measure: time, memory, CPU, network
    // Assert: completes in < 5 minutes, < 500MB memory
}
```

**Effort**: 1 work unit

---

## 14. Endpoint Sensor Coverage

**Status**: IMPLEMENTED [ok] (Wave 1)
**Current**: No CrowdStrike/Falcon or equivalent coverage inventory
**Required**: EDR/XDR coverage detection

### Gap Analysis

| Capability | Status | Required |
|------------|--------|----------|
| EDR detection | MISSING | Identify running EDR agents |
| Coverage inventory | MISSING | List protected endpoints |
| Bypass assessment | PARTIAL | Evasion recipes exist |

### New Skill Pack: `skills/edr-coverage-recipes/`

```
skills/edr-coverage-recipes/
  SKILL.md
  recipes/
    edr-detect.yaml                 # Detect EDR agents on target
    edr-inventory.yaml              # Coverage inventory
    edr-assess.yaml                 # Bypass assessment
```

### New Tool: `server/edrcoveragetool.go`

```go
// edrCoverageTool detects endpoint sensor coverage.
// Actions: detect, inventory, assess
func (s *Server) edrCoverageTool() actool.CoreTool {
    return wrTool("edr_coverage",
        "Endpoint sensor coverage detection: EDR agents, coverage inventory, bypass assessment...",
        objSchema(...))
}
```

**Effort**: 2 work units

---

## Summary Matrix

| Feature | Status | Effort | Priority |
|---------|--------|--------|----------|
| Concurrent 100+ targets | PARTIAL | 2 units | **HIGH** |
| Peripheral surfaces | PARTIAL | 3 units | MEDIUM |
| Supply-chain assessment | PARTIAL | 4 units | HIGH |
| iOS distribution | MISSING | 3 units | LOW |
| Cross-org trust mapping | PARTIAL | 3 units | MEDIUM |
| Supplier-to-enterprise pivot | MISSING | 2 units | MEDIUM |
| LOLBins/LOTL KB | MISSING | 2 units | **HIGH** |
| Banner CVE expansion | PARTIAL | 2 units | HIGH |
| DB-IP geolocation | MISSING | 1 unit | LOW |
| Webhook exfiltration | MISSING | 2 units | MEDIUM |
| SAML token faking | PARTIAL | 5 units | MEDIUM |
| DCSync/RBCD/LAPS | MISSING | 4 units | HIGH |
| Large-scale AD | PARTIAL | 1 unit | MEDIUM |
| EDR coverage | MISSING | 2 units | MEDIUM |

---

## Execution Order (Prioritized by Autonomous Impact)

1. **Concurrent 100+ targets** -- scale foundation
2. **LOLBins/LOTL KB** -- attack primitive expansion
3. **Banner CVE expansion** -- passive recon depth
4. **Supply-chain assessment** -- trust graph foundation
5. **DCSync/RBCD/LAPS** -- AD domination
6. **Peripheral surfaces** -- attack surface widening
7. **Cross-org trust mapping** -- trust graph completion
8. **Supplier-to-enterprise pivot** -- upstream paths
9. **Webhook exfiltration** -- data exfil path
10. **EDR coverage** -- blue team awareness
11. **Large-scale AD** -- scale validation
12. **iOS distribution** -- mobile coverage
13. **DB-IP geolocation** -- enrichment

---

## Protected Files

Do not modify:
- `policy/protected-files.sha256`
- `references/` (read-only)
- `AGENTS.md`

## Allowed Files

Per-feature scope listed above. All changes must:
1. Pass `go test ./...`
2. Pass `npm run check && npm run build:static` in `web/`
3. Update relevant documentation
4. Follow commit discipline (atomic, conventional commits)
