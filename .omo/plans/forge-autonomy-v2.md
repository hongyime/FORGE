# FORGE -- Autonomy v2 plan

Goal: turn FORGE from "operator drives every step" into "operator drops a list of domains/IPs and watches results land", with the LLM used only where needed, everything else deterministic and scored.

## Immediate answers (not open items)

1. **`NOTICE: database "forge_engine" does not exist, skipping`** -- harmless. It is psql's message from
   `DROP DATABASE IF EXISTS forge_engine` right before `CREATE DATABASE forge_engine` in the test harness.
   The database IS created afterwards; the NOTICE only says the drop had nothing to drop the first time.
   TODO: silence it by dropping only when present, or pipe stderr -- cosmetic.
2. **What are recipes?** They are **not** LLM skills and **not** Markdown. A recipe is a YAML file
   (`skills/*-recipes/recipes/*.yaml`) declaring an ordered list of tool steps (bash/http) that the
   recipe engine executes deterministically, with no model call. They are runbooks: "run these exact
   commands in order, record each step's output". `skills/*/SKILL.md` is the prose knowledge an agent
   reads; the `recipes/*.yaml` beside it is the machine-runnable version. We have 14 (7 baseline + 7
   executing).
3. **How the LLM step is reached.** Engine loop: (a) rule layer evaluates seeded rules first -- a match
   creates a deterministic intent with `llm_calls=0` and skips the model; (b) if no rule matches, the
   planner calls the LLM once to produce intents; (c) workers execute intents with tools. So the LLM is
   a fallback/analysis step, not the starter -- exactly the design requested. The LLM provider is an
   API key or a locally logged-in coding CLI.

## Decisions (confirmed)

- [x] D1: approval guard default = OFF for autonomous runs; keep a full audit log of what ran.
- [x] D2: credential discovery default = ON, browser-store consent = ON, output still masked (no plaintext).
- [x] D3: auto-test and auto-use any API key found during runs (add to inventory/env, then use).
- [x] D4: honeypot -> FLAG and SKIP the target; do not continue, do not waste time on it.
- [x] D5: keep raw evidence on disk AND render it human-readable (extracted text, previews, hashes) so the operator can open it and verify the data/DB/PDFs/documents are legitimate.

## Task checklist (tick what you want)

### Phase 0 -- immediate housekeeping
- [x] P0-1: Add the key from chat to `.env` (gitignored; never printed). It is a **DeepSeek** key, so it uses the OpenAI-compatible slot:
  - `OPENAI_API_KEY=<deepseek key>`
  - `FORGE_LLM_BASE_URL=https://api.deepseek.com`
  - `FORGE_LLM_MODEL=deepseek-chat` (or `deepseek-reasoner`)
  Do NOT set `ANTHROPIC_API_KEY`. Do NOT set `FORGE_LLM_PROVIDER=openai` unless that is what the code expects for OpenAI-compatible providers.
- [x] P0-2: Silence the `database ... does not exist, skipping` NOTICE in test/bootstrap scripts.
- [x] P0-3: Document what a recipe is vs a skill (one section in README).

### Phase 1 -- autonomous execution (input = domains/IPs)
- [x] P1-1: Intake endpoint/UI accepting a bare list of domains + IPs -> auto-create scope, company, assets, tasks.
- [x] P1-2: Deterministic-first weighted engine: score rules/recipes, run best match, fall back to LLM only when nothing matches.
- [x] P1-3: LLM used only for analysis/fill-gap; never kickstart. Planner becomes "propose + confirm", rules become primary.
- [x] P1-4: Headless auto-run: from intake to findings with zero manual steps; results stream to dashboard.
- [x] P1-5: Reproducibility: every run's inputs, steps, outputs, seeds, versions captured; replayable.

### Phase 2 -- guard & credentials policy
- [x] P2-1: Make the approval guard optional (off by default per D1) with a per-run audit trail instead of blocks.
- [x] P2-2: Credential discovery ON by default (D2); keep masked output; hot-apply.
- [x] P2-3: Worker tool selection uses discovered CLIs/credentials/API keys to reach goals during a run.

### Phase 3 -- key/credential management
- [x] P3-1: Auto-detect API-key type and vendor (OpenAI vs DeepSeek vs Anthropic vs cloud keys), auto-derive `base_url` + `model` (e.g. a DeepSeek key -> `https://api.deepseek.com` + `deepseek-chat`), validate format, live-test cheaply.
- [x] P3-2: Auto-ingest tested keys into the credential inventory/env and expose as usable LLM profiles.
- [x] P3-3: Enforce no-plaintext (masked, encrypted at rest); log only fingerprints.

### Phase 4 -- segmentation & prompt engineering
- [x] P4-1: Sub-agent segmentation: each agent gets only task-local context (goal+intent+tools), never the whole engagement.
- [x] P4-2: Prompt auto-generator: sanitized, localized, "work with shaky assumptions", devils-advocate framing for highest reply chance.
- [x] P4-3: No assumptions baked in; each prompt states hypothesis + what to verify + fallback.

### Phase 5 -- evidence & data (collect EVERYTHING, packed)
- [x] P5-1: Evidence collectors: web (screenshot/HAR/HTML/headers), db dumps, file lists, file copies, keys/credentials, network captures.
- [x] P5-2: Every piece gets provenance (task/intent/step/tool/timestamp/UTC) and is auto-indexed.
- [x] P5-3: Packaged export per engagement (zip/json) with manifest + hashes.

### Phase 6 -- UI (what the operator sees)
- [x] P6-1: Pivot tables + pivot chains over assets/findings.
- [x] P6-2: Case notes per task.
- [x] P6-3: Evidence log with types + inline previews.
- [x] P6-4: UTC timeline of every action.
- [x] P6-5: IOC feed (domains/IPs/hashes/files extracted automatically).
- [x] P6-6: Everything organized into the existing dashboard/assets/coverage/traffic/findings.

### Phase 7 -- recipes & corpus learning
- [x] P7-1: Extract text from pptx (currently skipped) and the slide deck `pdf24_merged.pdf` (needs pdftotext).
- [x] P7-2: Recipe-generation pipeline: turn corpus/deck techniques into new deterministic recipes (not just searchable text).
- [x] P7-3: Mine URLs/IPs/domains from the corpus as seed targets/starting points.

### Phase 8 -- honeypot & safety heuristics
- [x] P8-1: Honeypot detection signals (banner/timing, honeynet artifacts, too-permissive services, history).
- [x] P8-2: On detection: flag "possible honeypot", mark the task/target as skipped, and abort further work on it -- do not continue or waste time (D4).

### Phase 9 -- verification (ONE pass, AFTER all phases are done)
- [x] P9-1: Go build + vet + `go test -p 1 ./...` green.
- [x] P9-2: Web `npm run check` (0 errors) + `npm run test` green.
- [x] P9-3: Real-surface proof per todo (curl/API/UI/container), not "should work".
Run P9 once, at the very end, not after each phase.

## Already done (verified) -- do not rebuild
- bootstrap (7 stages), single Go binary + embedded UI, Postgres schema.
- Dual graph (assets + exploration) with anchors.
- Deterministic rule layer (3 rules) + recipe engine (14 recipes, 7 execute).
- Corpus extraction (1126 docs 02-05), classification (114/1126), BM25 index + `corpus_search`.
- CLI discovery (13 CLIs, readiness), gated credential discovery (off), masked, encrypted at rest.
- Kali image + metasploit; tool versions verified; health endpoint live.
- Linux browser-store decryption executed in container; macOS code in place (not executed -- no Mac).
- Full suite + web tests + `npm run check` green at `a990127`.

## First actionable todos (for /ulw-execute)
1. Add the DeepSeek key to `.env`: `OPENAI_API_KEY=<deepseek key>` + `FORGE_LLM_BASE_URL=https://api.deepseek.com` + `FORGE_LLM_MODEL=deepseek-chat` -- never commit, never print.
2. P1-1 intake (domain/IP list -> scope/assets/tasks).
3. P0-2 silence the DROP DATABASE NOTICE.
4. P2-1/P2-2 guard off + creds on by default (D1/D2 confirmed).

## Phase 10 -- Operator experience, docs, supply chain, enforcement

- [x] P10-1: Remove approval gating entirely: an intercept `ask` always becomes an audited allow; delete the `FORGE_AUTO_APPROVE` override and any restore path; update guard tests and docs (approval UI/records may stay dormant).
- [x] P10-2: Auto-open the dashboard on start: when the bind address is loopback and a desktop session exists, open `http://<addr>` after the server is listening; `FORGE_NO_BROWSER=1` or `-open=false` disables; never inside a container/headless.
- [x] P10-3: Prove close-and-reopen: dashboard reconnects (SSE + auth persistence) with no manual restart; document the behavior; add a browser QA receipt.
- [x] P10-4: Documentation: architecture diagram, user flow, data flow, evidence flow (Mermaid), operator quickstart, and a "what runs where" section; update README and docs/repo-layout.
- [x] P10-5: SBOM: generate and commit a CycloneDX SBOM for Go + npm; add a script and a CI check that fails when it is stale.
- [x] P10-6: Dependency pinning: pin Docker base images by digest, verify `go.sum`/`package-lock.json`/action pins, and document the update process.
- [x] P10-7: Enforcement (not guidance): protected-file manifest + pre-commit hook + CI job rejecting changes to AGENTS.md, CLAUDE.md and `.agents/*.md` unless an explicit owner override is used; document the override.
- [x] P10-8: Fix the real Playwright capture test invocation (test binary flags) and document `POST /api/tasks/{id}/evidence/capture`.
- [x] P10-9: Record honestly in docs that the three deck recipes are hand-authored from extracted topics; no automatic recipe learner yet.

## Phase 11 -- Daemon autonomy, durable execution, IOC correlation

- [x] P11-1: Startup target feed: read domains/IPs from a configured feed (`feed/targets.txt` or `FORGE_TARGET_FEED`) on boot and auto-intake them with no login; optional continuous watch for new lines.
- [x] P11-2: Background ingest loop: on boot and periodically, run credential/CLI/key discovery and auto-provision without a manual API call.
- [x] P11-3: Step-level durable checkpointing: persist the current intent + completed tool steps + artifacts; on restart, resume the unfinished step (idempotency keys) or mark it failed for planner retry; expose a checkpoint record per task.
- [x] P11-4: Task control: pause / resume / stop / restart with persisted state; stopping records why and where; resume continues from the checkpoint rather than restarting the task.
- [x] P11-5: Progress streaming with replay: SSE emits task-scoped events with a cursor; a closed/reopened dashboard resumes from the last cursor (or the last N events) without losing progress.
- [x] P11-6: IOC entity graph: entities (domain, IP, URL, file hash, TLS cert, ASN/org, registrar, email, account) and typed edges with confidence, first/last seen, source, and evidence reference; canonicalization; CDN/shared-hosting exclusion; bounded 3-4 hop expansion; rejected pivots recorded.
- [x] P11-7: Case UI pivot-chain view: render the IOC graph and pivot chains with per-link confidence and a link back to the supporting evidence/activity row.
- [~] P11-8: Auto-learning recipe pipeline: extract technique/command candidates from corpus + deck, emit provenance-tagged recipe YAML, validate in a sandbox dry-run, gate on review, then seed; feed run outcomes back into confidence/priority scoring.
