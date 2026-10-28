# FORGE architecture and flows

FORGE is one Go binary with an embedded Next.js UI, PostgreSQL state, and a worker
pool that drives real tools inside a Kali-class image.

## Architecture

```mermaid
flowchart TB
  subgraph UI["Embedded web UI (Next.js static export)"]
    DASH[Dashboard / Tasks / Case / Assets]
    CASE[Case workspace: notes, pivots, timeline, IOCs, evidence]
  end
  subgraph API["Go server (net/http + JWT)"]
    REST[REST + SSE]
    INTAKE[POST /api/intake]
    GUARD[guard: audit + intercept]
    CASEAPI[case + evidence APIs]
  end
  subgraph ENGINE["Engine"]
    RULES[deterministic rules]
    PL[planner (LLM only on gap)]
    WK[workers xN]
    RECIPES[recipe runner]
  end
  subgraph DB["PostgreSQL"]
    AG[asset graph]
    EG[exploration graph]
    CFG[settings / profiles / prompts]
  end
  subgraph HOST["Execution host / forge image"]
    TOOLS[bash, nmap, curl, nuclei, msfvenom, ...]
    PW[playwright-cli: screenshot/HTML]
    PROXY[traffic recording proxy]
  end
  DASH --> REST --> ENGINE
  CASE --> CASEAPI --> DB
  INTAKE --> DB
  RULES --> RECIPES --> TOOLS
  PL --> WK --> TOOLS
  WK --> GUARD
  WK --> PROXY
  CASEAPI --> PW
  ENGINE --> DB
```

## Operator flow

```mermaid
sequenceDiagram
  participant O as Operator
  participant B as forge binary
  participant S as Server
  participant UI as Browser
  participant E as Engine
  O->>B: start (forge / bootstrap)
  B->>S: listen 127.0.0.1:8787
  S-->>UI: open dashboard automatically
  O->>UI: setup/login
  O->>UI: paste target domains/IPs
  UI->>S: POST /api/intake
  S->>E: one task per target
  E->>E: rule layer first; LLM only if no rule
  E-->>UI: activity/findings stream (SSE)
  O->>UI: close tab
  Note over S: task keeps running
  O->>UI: reopen URL later
  UI->>S: resume session, stream continues
```

## Data flow

```mermaid
flowchart LR
  T[Task: goal + scope] --> I[Intents]
  I --> W[Worker executes tools]
  W --> A[Assets: domain/IP/service/endpoint]
  W --> F[Findings + evidence refs]
  W --> ACT[Activity + timeline]
  A --> AG[(asset graph)]
  F --> EG[(exploration graph)]
  ACT --> CASE[Case workspace]
  A --> CASE
  F --> CASE
```

## Evidence flow

```mermaid
flowchart TB
  PROXY[recording proxy] --> SNAP[HTTP request/response snapshots]
  WK[worker run dirs] --> ART[files, dumps, screenshots, HTML]
  CAP[POST evidence/capture] --> PW[playwright: PNG + HTML]
  COL[POST evidence/collect] --> COPY[file/DB-dump copies with SHA-256]
  ART --> MAN[manifest: path, size, SHA-256]
  SNAP --> EV[(evidence store)]
  COPY --> MAN
  PW --> MAN
  MAN --> ZIP[GET evidence/export ZIP]
  EV --> ZIP
  ZIP --> OP[Operator verifies/packages]
```

## Where things run

| Surface | Runs in | Notes |
|---|---|---|
| UI + REST | Go binary | embedded static export |
| Workers/tools | host or `forge:local` image | Kali toolset, Playwright Chromium |
| State | PostgreSQL | dual graph + settings |
| Evidence | task run dir + DB refs | manifest/ZIP export |

## Dependencies and supply chain

- Go dependencies are pinned by `go.sum`; the module is `forge`.
- npm dependencies are pinned by `web/package-lock.json` (`npm ci`).
- Base images and the SBOM scanner are pinned by digest in `Dockerfile` and `scripts/sbom/`.
- `sbom/forge.cdx.json` is the committed CycloneDX inventory; CI fails when it is stale.

## Recipe honesty

The three deck-derived recipes (Kerberos enum, SMB signing posture, pivot
reachability) were **hand-authored from the extracted deck topics**. There is no
automatic "learn a recipe from a document" model yet; the corpus and deck are
extracted and searchable, and recipe authoring is a reviewed step.
