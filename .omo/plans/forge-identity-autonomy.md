# forge-identity-autonomy - Work Plan

## TL;DR (For humans)

**What you'll get.** A self-contained, neutrally-branded `forge`: no `Autumn`/`jiwoochris` string anywhere in the published repo (module path `forge`, norma SDK vendored in-tree), a clean tree, Chinese docs with English UI and agent replies, the `references/` corpus distilled into skills (plus a searchable index), one bootstrap entry, local CLI + credential discovery/dedupe, a deterministic-first autonomous loop where both **decisions and skill execution** run without the LLM (the LLM is only a fallback), and an own-built Kali-class image with neutral container names.

**Why this approach.** The `Autumn` trace is concentrated in one place -- the `github.com/Autumn-27/norma` SDK and the module path. Vendoring norma + renaming the module to bare `forge` removes all of it without reimplementing the agent runtime. Everything else builds on that clean base.

**What it will NOT do.** No remote-machine credential scanning (local only). No self-update feature -- removed (it required a hardcoded external GitHub repo name). No reimplementation of the agent runtime as a whole. `references/` is never edited and is never committed. No change to the dual-graph model, task bindings, failover, or approval gates beyond what a listed task names.

**Effort.** XL (multi-session; **31 implementation tasks + 4 final-verification tasks across 11 waves**).

**Risk.** Highest risk is the deterministic decision + execution redesign (Wave 8) -- it touches the engine's decision and execution paths; it is isolated to its own wave and gated by regression tests. Vendoring norma (Wave 1) is mechanical but wide (~130-file SDK imported across ~80 files); it is gated by a full `go build ./...` + focused tests.

**Decisions (locked).** (1) Vendor norma in-tree. (2) `references/` gitignored; commit only distilled skills. (3) Credential discovery local-only, browser stores included behind an opt-in gate. (4) Module path = `forge` (bare). (5) Determinism covers decisions AND execution. (6) Kali = apt subset + Go/Ruby extras; metasploit optional behind a build arg. (7) Self-update removed entirely (no external GitHub repo name anywhere).

## Scope

### Affected user and ideal state

Bryan (owner/operator) publishes and runs forge; visitors to the public GitHub repo clone, read, and run it; the in-repo agents + CLI adapters consume the result.

- **IS-1** -- No `Autumn`/`jiwoochris` string anywhere in the published repo (go.mod, imports, runtime literals, docs, image names, container stack). Reason: the owner is publishing under their own identity.
- **IS-2** -- The repo builds and tests green with zero external `Autumn` dependencies (norma is in-tree). Reason: no trace + self-contained.
- **IS-3** -- Clean, organised tree; no build/runtime artifacts tracked. Reason: a public repo must be readable and safe.
- **IS-4** -- Docs are Chinese; UI and agent replies are English. Reason: the owner's stated language policy.
- **IS-5** -- CJK renders correctly (UTF-8, no `??`) in the UI and console when the terminal is set to UTF-8. Reason: the current `??` is a codepage display fault, not data loss.
- **IS-6** -- The `references/` corpus is ingested into usable skills (Option A) and searchable (Option B). Reason: the owner wants forge to get the references' features.
- **IS-7** -- One bootstrap entry starts the loop. Reason: the owner asked for a single kickstart file.
- **IS-8** -- forge discovers installed CLIs and local credentials (including browser stores behind an opt-in gate), dedupes them, and uses them. Reason: utilise existing credits/tokens.
- **IS-9** -- The workflow is deterministic-first in BOTH decisions and execution: a seeded rule layer selects the next action, skill-declared recipes execute as scripted tool calls, and the LLM is a fallback only for interpretation/uncovered cases; AI credits are spent only when necessary; the loop hunts CVEs/0-days + more keys. Reason: the owner explicitly wants deterministic, LLM-light automation.
- **IS-10** -- The image/container stack is neutrally named and self-built (no external forge image). Reason: no external names.
- **IS-11** -- The image ships a Kali-class toolset (apt subset + Go/Ruby extras; metasploit optional). Reason: the owner confirmed they want it.

**Gap rows (today -> ideal).**

- **GAP-1** -- `go.mod` says `module github.com/Autumn-27/forge`; `github.com/Autumn-27/norma v0.4.3` is an external dep imported across ~80 files; `selfupdate/github.go` hardcodes `"Autumn-27/forge"` (the self-update feature is removed entirely, so no external repo name remains). Closes IS-1, IS-2.
- **GAP-2** -- `.gitignore` misses `pg/`, `pgdata/`, `pg-bundle.zip`, `extract/`, `forge-smoke.exe`, `*.png`, `references/`, `repo/`; stray artifacts exist. Closes IS-3.
- **GAP-3** -- Docs are mixed-language; residual hardcoded Korean/Chinese user-facing labels, guarded by `*_localized_test.go`. Closes IS-4.
- **GAP-4** -- `references/` is not ingested (only design records in `docs/phase5-*.md`). Closes IS-6.
- **GAP-5** -- No single bootstrap entry (`start.sh` only runs the binary). Closes IS-7.
- **GAP-6** -- CLI probe exists (`agent/cli/probe.go`) but no credential harvest/dedupe. Closes IS-8.
- **GAP-7** -- The engine is AI-driven each round and each intent; skills are prose the LLM interprets. Closes IS-9.
- **GAP-8** -- Image builds as `artex-runtime-forge:latest`; compose project derives from the `artex-runtime` folder. Closes IS-10.
- **GAP-9** -- The Dockerfile installs ~10 tools, not a Kali toolset. Closes IS-11.
- **GAP-10** -- Console shows `??` for CJK because PowerShell uses a non-UTF-8 codepage. Closes IS-5.

### Must have

- Every IS row closed by at least one implementation todo and proven by at least one QA scenario in `## Success criteria`.
- `go build ./...`, `go vet ./...`, and focused package tests green after Wave 1.
- No `Autumn-27` / `jiwoochris` literal in any tracked text file (excluding `references/`).
- `docker compose build` produces a neutrally named image; the binary inside runs (`forge -h`).
- Deterministic default: workflow orchestration, task sequencing, intent selection, AND skill execution are rule/script-based; the LLM is invoked only for interpretation or uncovered cases.

### Must NOT have

- No edits to any file under `references/`.
- No deletion of `LICENSE` / `NOTICE` / provenance files.
- No weakening of existing security tests (auth, evidence, guard).
- No remote-SSH credential scanning (local only).
- No secrets, API keys, cookies, DB credentials, or generated JWT keys committed.
- No reimplementation of the dual-graph, task bindings, failover, or approval-gate systems.

## Verification strategy

- **Identity:** `grep -ri "Autumn-27\|jiwoochris"` over tracked files must be empty (excluding `references/`); `go build ./...` + `go vet ./...` exit 0.
- **Hygiene:** `git status --porcelain` shows no artifact paths; `git check-ignore` confirms `pg/`, `pgdata/`, `references/`, `extract/`, `*.exe`, `*.png`.
- **Language:** `npm run check:i18n` green; `config.DefaultLanguage == "en"`; web `DEFAULT_LOCALE == "en"`; a live UI smoke in English; a UTF-8 console renders CJK without `??`.
- **Ingestion:** extraction manifest exists with counts; >=1 skill per 7 areas; `corpus_search` returns hits.
- **Capability:** CLI discovery lists installed agents; credential dedupe produces a deduped set; a fixture task runs deterministically (rule decision + recipe execution) with zero LLM calls, then escalates only when uncovered.
- **Deployment:** `docker compose build` green; `docker run ... forge -h` prints usage; `docker compose config` valid.
- **Agent-executed QA per task** -- every task's QA is a command/assertion with an evidence path; F3 is the single human sign-off step.

## Execution strategy

Waves are dependency-ordered. **Wave 1 (identity) is a hard prerequisite for every later commit** because it changes every import + runtime literal. Waves 2-3 are independent of each other and of Waves 4-10. Waves 4->5->6 are sequential (extract -> skills -> index). Waves 7-9 are independent of 4-6 (Wave 9's bootstrap depends on Wave 7 discovery + Wave 8 loop). Wave 10 depends on Wave 1 (neutral names). **Wave 11 is last** (documents what Waves 1-10 delivered). Each wave ends with its own green gate; run `go test ./...` with `FORGE_PG_DSN` pointing at a fresh database and `-p 1` for determinism (the test suite shares state across packages).

## Todos

### Wave 1 -- Identity migration (module path + norma)

- [x] 1. Vendor `github.com/Autumn-27/norma@v0.4.3` into `internal/norma/` as part of the main module and rewrite its own internal imports to `forge/internal/norma/...`
  - References: Go module cache `C:\Users\bryan\go\pkg\mod\github.com\!autumn-27\norma@v0.4.3` (source of truth; ~130 `.go` files; `cmd/` + `examples/` are unused `main` packages -- exclude them); `go.mod`; `go.sum`; every `agent/**/*.go`, `server/**/*.go`, `db/**/*.go`, `llmrec/**/*.go`, `llmpool/**/*.go`, `guard/**/*.go`, `mcphttp/**/*.go` that imports `github.com/Autumn-27/norma`.
  - Acceptance: `internal/norma/` contains the full norma package tree (excluding `cmd/` and `examples/`); no file under it references `github.com/Autumn-27`; `internal/norma/go.mod` is either absent (part of main module) or module `forge/internal/norma`.
  - QA (happy): `go build ./...` exit 0 after imports are rewritten; evidence `.omo/evidence/wave1-build.txt`. (failure): temporarily revert one import to `github.com/Autumn-27/norma` -> build must fail; restore; evidence `.omo/evidence/wave1-neg.txt` (run after task 3's `go mod tidy` for a clean negative).
  - Commit: `refactor(norma): vendor the agent SDK in-tree under internal/norma`
  - Recommended task executor category: `deep-high` -- cross-package contract change whose correctness depends on norma's internal package boundaries.

- [x] 2. Rename the module path to bare `forge`, rewrite every internal import, remove the out-of-import `Autumn-27` literals, and delete the self-update feature
  - References: `go.mod` (`module` line); all `*.go` imports; `cmd/forge/main.go`; `selfupdate/github.go` (`const Repo = "Autumn-27/forge"` + `latestURL`); the `selfupdate/` package and every call site; `detections/tests/suricata/run.sh:35` (comment referencing the old norma path); test files importing the old paths.
  - Acceptance: `go.mod` first line is `module forge`; no tracked text file (excl. `references/`) contains `Autumn-27` or `jiwoochris`; the `selfupdate` package and every call site are removed (`grep -r "selfupdate"` shows no live code); `go build ./...` green without it.
  - QA (happy): `go build ./...` + `go vet ./...` exit 0; full-repo grep empty; `grep -r "selfupdate"` returns no live package/call; evidence `.omo/evidence/wave1-rename.txt`. (failure): reinsert `Autumn-27` in a scratch tracked file -> the full-repo grep must fail; evidence `.omo/evidence/wave1-rename-neg.txt`.
  - Commit: `refactor(module): rename module path to forge and remove the self-update feature`
  - Recommended task executor category: `quick` -- mechanical find-replace plus a feature deletion with a build gate.

- [x] 3. Verify identity migration across the full suite
  - References: `go.mod`, `go.sum`, `server/testmain_test.go` (PG advisory lock), `evidence/syncdir_windows.go`.
  - Acceptance: `go mod tidy` leaves no `Autumn-27` entry; `go test ./agent/cli/... ./evidence/...` green; `go test -p 1 ./...` green with a fresh DB.
  - QA (happy): full suite green; evidence `.omo/evidence/wave1-suite.txt`. (failure): run with `FORGE_PG_DSN` unset -> DB tests skip, unit tests still pass; evidence `.omo/evidence/wave1-nodb.txt`.
  - Commit: `test(module): verify identity migration keeps the suite green`
  - Recommended task executor category: `quick`.

### Wave 2 -- Repo hygiene

- [x] 4. Extend `.gitignore` to cover every artifact and sensitive path (`pg/`, `pgdata/`, `pg-bundle.zip`, `extract/`, `repo/`, `forge-smoke.exe`, `*.exe`, `*.png`, `screenshots/`, `references/`, `dist/`, `server/webui/dist/`, `web/out/`)
  - References: current `.gitignore` (85 lines); top-level tree; `.dockerignore`.
  - Acceptance: `git check-ignore` returns match for each listed path; no source path is ignored.
  - QA (happy): `git check-ignore -v` on each path; evidence `.omo/evidence/wave2-gitignore.txt`. (failure): a source file such as `server/cloudenum.go` must NOT be ignored; evidence `.omo/evidence/wave2-gitignore-neg.txt`.
  - Commit: `chore(git): ignore runtime, build, and reference artifacts`
  - Recommended task executor category: `quick`.

- [x] 5. Remove/move stray artifacts and organise the tree (delete `repo/`, stale binaries; consolidate docs under `docs/`; keep `skills/` and `scripts/` at root)
  - References: top-level listing; `repo/` (only `data/`+`jwt.key`); `pg-bundle.zip`; `forge.exe`/`forge-smoke.exe`; `screenshots/`.
  - Acceptance: no stray build artifact at repo root except source dirs and dotfiles; `docs/` holds all `.md` design/report files; tree documented in `docs/repo-layout.md`.
  - QA (happy): `git status --porcelain` lists no artifact; `docs/repo-layout.md` exists; evidence `.omo/evidence/wave2-tree.txt`. (failure): confirm `references/` and `data/` are still present locally but ignored; evidence `.omo/evidence/wave2-tree-neg.txt`.
  - Commit: `chore(repo): remove stray artifacts and document the layout`
  - Recommended task executor category: `unspecified-low`.

- [x] 6. Neutralise image and container-stack names (`forge` service, `forge-pgdata` volume, `forge:local` image, explicit `name: forge` compose project)
  - References: `docker-compose.yml`; `docker-compose.bench.yml`; `Dockerfile`; `.dockerignore`.
  - Acceptance: `docker compose config` shows project `forge`, service `forge`, volume `forge-pgdata`; no `artex`/`jiwoochris` in compose files.
  - QA (happy): `docker compose config` valid; evidence `.omo/evidence/wave2-compose.txt`. (failure): `docker compose --project-name artex-runtime config` must still parse but the default name is `forge`; evidence `.omo/evidence/wave2-compose-neg.txt`.
  - Commit: `chore(docker): neutralise image and container names`
  - Recommended task executor category: `quick`.

### Wave 3 -- Language coherence

- [x] 7. Convert documentation to Chinese (UTF-8, no BOM) -- README, `docs/*.md`, `AGENTS.md`, `INTEGRATION_NOTES.md`; fix the dead `README.zh.md` link
  - References: `README.md`; `docs/*.md`; `AGENTS.md`; `INTEGRATION_NOTES.md`; `.env.example`.
  - Acceptance: every `.md` under the tracked tree is Chinese-language and UTF-8 without BOM; no dead `README.zh.md` link; code identifiers/commands unchanged.
  - QA (happy): strict UTF-8 decode of each `.md`; evidence `.omo/evidence/wave3-docs.txt`. (failure): a file saved as UTF-16 must fail the decode check; evidence `.omo/evidence/wave3-docs-neg.txt`.
  - Commit: `docs: standardise documentation in Chinese (UTF-8)`
  - Recommended task executor category: `writing`.

- [x] 8. Enforce English UI: verify defaults and translate residual non-i18n labels (reconciling the Korean-pinned regression tests)
  - References: `config/config.go` (`DefaultLanguage="en"`); `web/src/i18n/config.ts` (`DEFAULT_LOCALE="en"`); `web/messages/{en,ko,zh,es,ja}.json`; `server/errmsg_catalog.go`; hardcoded labels such as `reporterAgentName`/`reporterAgentDescription` in `server/orchestration.go`; `server/reporter_seed_localized_test.go` and the other `server/*_localized_test.go` golden tests.
  - Acceptance: fresh deploy shows English UI; the residual hardcoded labels are migrated into the i18n catalog (or made English) AND the affected `*_localized_test.go` assertions are updated to the English default; `npm run check:i18n` green; `go test ./server/` green.
  - QA (happy): `npm run check:i18n` exit 0 AND `go test ./server/` green; evidence `.omo/evidence/wave3-i18n.txt`. (failure): remove one `en` key -> check:i18n must fail; restore; evidence `.omo/evidence/wave3-i18n-neg.txt`.
  - Commit: `feat(i18n): enforce English UI and reconcile the localized regression tests`
  - Recommended task executor category: `unspecified-high`.

- [x] 9. Enforce English agent replies + add UTF-8 console guidance
  - References: `agent/prompt.go` (`langDirective`); `agent/outputlang.go`; `server/server.go` (`loadOutputLanguage`); `README.md`/`docs/repo-layout.md` (console note).
  - Acceptance: a fresh task's agent replies are English by default; docs include the `chcp 65001` / `[Console]::OutputEncoding` note.
  - QA (happy): run a fixture LLM turn and assert English wrap-up; evidence `.omo/evidence/wave3-replies.txt`. (failure): set `FORGE_LANG=zh` -> replies switch to Chinese, proving the directive is live; evidence `.omo/evidence/wave3-replies-neg.txt`.
  - Commit: `feat(lang): default agent replies to English and document UTF-8 console setup`
  - Recommended task executor category: `unspecified-high`.

### Wave 4 -- References extraction toolchain

- [x] 10. Build the extraction toolchain (`scripts/extract-references/`): PDF/DOCX/DOC -> text + a manifest
  - References: `references/02..05`; `docs/killchain-corpus-scope-check.md` section 3 (format gaps); `skills/api-recon/scripts/` (existing Python precedent).
  - Acceptance: `python scripts/extract-references/extract.py --src references/02 --out extract/02` produces `.txt` per document and `manifest.json` with `{file, format, status, chars}`.
  - QA (happy): run on a 5-file fixture set; manifest records >=4 successes; evidence `.omo/evidence/wave4-extract.txt`. (failure): a corrupt PDF is recorded as `status:"failed"` without aborting the batch; evidence `.omo/evidence/wave4-extract-neg.txt`.
  - Commit: `feat(refs): add references extraction toolchain`
  - Recommended task executor category: `deep-low`.

- [x] 11. Run extraction over `references/02..05` and record the full manifest
  - References: `references/02` (131), `references/03` (370), `references/04` (157), `references/05` (468) -- totals from the scope doc.
  - Acceptance: `extract/manifest.json` covers all 1126 files with per-format success/failure counts; images/HTML marked skipped.
  - QA (happy): manifest total == 1126; evidence `.omo/evidence/wave4-manifest.txt`. (failure): re-run is idempotent (same counts); evidence `.omo/evidence/wave4-manifest-neg.txt`.
  - Commit: `chore(refs): extract the 02-05 corpus and record the manifest`
  - Recommended task executor category: `quick`.

### Wave 5 -- Option A curated skills

- [x] 12. Classify extracted documents into the seven areas (evasion, EDR interference, sandbox detection, payload generation, credential export, privilege escalation, tunneling)
  - References: `docs/killchain-corpus-scope-check.md` section 4 (Option A); `extract/manifest.json`.
  - Acceptance: `extract/classification.json` maps each document to one area (or `unclassified`) with a reason; classification rules are explicit (keyword/heuristic first, LLM-assisted for ambiguous files, deterministic re-run for unchanged input).
  - QA (happy): every manifest entry has a category; evidence `.omo/evidence/wave5-class.txt`. (failure): an unmapped file is `unclassified`, never dropped; evidence `.omo/evidence/wave5-class-neg.txt`.
  - Commit: `feat(refs): classify the corpus into the seven capability areas`
  - Recommended task executor category: `deep-low`.

- [x] 13. Write the seven curated skill packs under `skills/<area>-recipes/` (`SKILL.md` prose + `recipes/*.yaml` machine-readable steps)
  - References: `skills/api-recon/SKILL.md` (format); `skills/scopesentry/SKILL.md`; `extract/classification.json`.
  - Acceptance: 7 skill directories exist, each with a valid `SKILL.md` (frontmatter + steps + provenance `references/0X <file>`) AND at least one `recipes/*.yaml` (`{id, match, steps:[{tool, params}]}`) for the deterministic runner.
  - QA (happy): `skill.LoadDir` (or the loader test) parses all 7; evidence `.omo/evidence/wave5-skills.txt`. (failure): a malformed `SKILL.md` or recipe fails the loader; evidence `.omo/evidence/wave5-skills-neg.txt`.
  - Commit: `feat(skills): add seven curated reference skill packs with recipes`
  - Recommended task executor category: `writing`.

- [x] 14. Wire the new skills into visibility + verify an agent can load them
  - References: `server/assembly.go` (`wireAgentAugment`, skill registry); `db` `agent_skill_visibility`.
  - Acceptance: an agent bound to the new skills sees them; a load returns the skill body.
  - QA (happy): loader test returns >=1 skill; evidence `.omo/evidence/wave5-wire.txt`. (failure): an unbound agent does not see them; evidence `.omo/evidence/wave5-wire-neg.txt`.
  - Commit: `feat(skills): make the reference skill packs loadable by agents`
  - Recommended task executor category: `unspecified-high`.

### Wave 6 -- Option B retrieval index

- [x] 15. Build a deterministic local BM25 index over `extract/` (build script + manifest with doc ids and term stats)
  - References: `docs/killchain-corpus-scope-check.md` section 4 (Option B); `extract/`; `scripts/extract-references/` (precedent).
  - Acceptance: `scripts/build-corpus-index/` produces `extract/index/bm25.json` + `extract/index/manifest.json`; a rebuild is byte-identical.
  - QA (happy): build twice -> identical hash; evidence `.omo/evidence/wave6-build.txt`. (failure): corrupt input fails the build with a clear error; evidence `.omo/evidence/wave6-build-neg.txt`.
  - Commit: `feat(refs): build a deterministic BM25 corpus index`
  - Recommended task executor category: `deep-low`.

- [x] 16. Expose `corpus_search(query, k)` as a read-only agent tool (bounded output + provenance)
  - References: `server/orchestration.go` (`roTool` pattern); `agent/toolcatalog.go`; `extract/index/`.
  - Acceptance: tool returns top-k passages `{source, page/section, snippet}`; output is bounded; empty query returns an error.
  - QA (happy): a known phrase returns its source; evidence `.omo/evidence/wave6-search.txt`. (failure): empty query returns an error, not a panic; evidence `.omo/evidence/wave6-search-neg.txt`.
  - Commit: `feat(refs): add corpus_search agent tool`
  - Recommended task executor category: `deep-low`.

- [x] 17. Wire `corpus_search` into the tools table + verify an agent can retrieve
  - References: `server/assembly.go` (`wireTools`, host tools); `db` tools table; agent bindings.
  - Acceptance: `corpus_search` appears for the bound agent(s); a call returns a hit.
  - QA (happy): an agent-bound call returns >=1 hit; evidence `.omo/evidence/wave6-wire.txt`. (failure): an unbound agent does not see it; evidence `.omo/evidence/wave6-wire-neg.txt`.
  - Commit: `feat(refs): wire corpus_search into agent tools`
  - Recommended task executor category: `unspecified-high`.

### Wave 7 -- CLI + credential discovery

- [x] 18. Surface every installed CLI agent (reuse the probe) in one discovery report
  - References: `agent/cli/probe.go`; `agent/cli/spec.go` (`adapterSpecs`, `unsupportedProbes`); `server/server_mgmt.go` (`pgCliProbe`).
  - Acceptance: a discovery run reports each installed CLI with present/supported/ready + version; unknown CLIs are listed; version detection uses `--version` only (no LLM turn) wherever possible.
  - QA (happy): on this machine, `claude`/`codex`/`gemini`/`opencode`/`pi`/`agy`/`copilot` are reported; evidence `.omo/evidence/wave7-cli.txt`. (failure): a missing CLI reports `present:false` with a hint; evidence `.omo/evidence/wave7-cli-neg.txt`.
  - Commit: `feat(cli): add a unified installed-CLI discovery report`
  - Recommended task executor category: `unspecified-high`.

- [x] 19. Local credential harvest + dedupe behind an explicit opt-in (CLI configs, env/token files, and browser stores via platform decryption) -> masked, deduped set
  - References: `AGENTS.md` (credential-store policy); `agent/cli/provider.go` (profile model); `db` `llm_profiles`; `server/server_mgmt.go` (`pgSaveProfile`); `docs/phase5-cloud-enum-design.md` (masking precedent).
  - Acceptance: discovery is OFF by default (`credentials_discovery_enabled=false`); when enabled it reads home-dir CLI configs + env/token files, and browser stores only through a platform-specific decryptor (Windows DPAPI `Login Data`+`Local State`; macOS Keychain; Linux gnome-keyring/kwallet); dedupes by value hash; stores masked hints only; never writes plaintext to disk/logs; a consent flag gates the first browser-store read.
  - QA (happy): a fixture encrypted store + fixture config yield 1 deduped masked secret; evidence `.omo/evidence/wave7-creds.txt`. (failure): with discovery off, zero reads and zero secrets; and a planted plaintext secret never appears in logs; evidence `.omo/evidence/wave7-creds-neg.txt`.
  - Commit: `feat(creds): add gated local credential discovery with browser-store support`
  - Recommended task executor category: `deep-high` -- safety-critical secret handling with cross-store semantics.

- [x] 20. Feed discovered credentials into LLM profiles/adapters (masked) and verify a keyless save
  - References: `db/config.go` (`SaveProfile`); `server/server_mgmt.go`; `web/src/components/llm/provider-guide.tsx`.
  - Acceptance: a discovered key can create/activate a profile; the list response exposes only hints; hot-apply works.
  - QA (happy): create a profile from a fixture key; list shows hint only; evidence `.omo/evidence/wave7-profile.txt`. (failure): a profile never returns the raw key; evidence `.omo/evidence/wave7-profile-neg.txt`.
  - Commit: `feat(creds): wire discovered credentials into LLM profiles`
  - Recommended task executor category: `unspecified-high`.

### Wave 8 -- Deterministic-first decisions + execution

- [x] 21. Add a deterministic decision layer: a seeded rule set evaluated before the planner (rule -> deterministic intent/skill step; no rule -> escalate to the existing planner)
  - References: `server/engine.go` (`planner.Plan` is the sole intent producer); `agent/planner.go`; `agent/worker.go`; `skills/` (content source for rules); `guard/`; `config/`.
  - Acceptance: rules live in a seeded `agent/rules/*.yaml` (fields `{id, match{goal_type, asset_type, prior_state}, action{skill|tool, params}, priority}`) loaded at startup; the engine evaluates them before `planner.Plan`; a match emits a deterministic intent (`decision_source=rule, rule_id=<id>`) with zero LLM calls; no match calls the existing planner (`decision_source=llm`); the rule layer feeds the planner path and does not replace the dual-graph/approval systems.
  - QA (happy): a seed rule matches a recon goal -> `decision_source=rule`, `llm_calls=0`, `rule_id` recorded; evidence `.omo/evidence/wave8-det.txt`. (failure): an unmatched goal escalates -> `decision_source=llm, escalated=true`; evidence `.omo/evidence/wave8-det-neg.txt`.
  - Commit: `feat(engine): add a seeded deterministic rule layer before the planner`
  - Recommended task executor category: `ultrabrain` -- one cohesive redesign of the engine's decision path.

- [x] 22. Add a deterministic recipe runner: skill-declared steps execute as scripted tool calls with zero LLM
  - References: `skills/*/recipes/*.yaml` (seeded in task 13); `server/customtool.go` (exec discipline); `agent/tools.go` (tool `Call`); `server/engine.go` (dispatch); `guard/`.
  - Acceptance: a recipe `{id, match, steps:[{tool, params}]}` runs each step in order via the existing tool layer, records per-step output, and uses zero LLM calls; a step marked `needs_llm=true` hands off to the LLM; a failing step aborts with a recorded error and never silently continues; cancellation kills the step's process tree.
  - QA (happy): a fixture 2-bash-step recipe runs with `llm_calls=0` and returns both outputs; evidence `.omo/evidence/wave8-recipe.txt`. (failure): a failing step aborts and records the error; evidence `.omo/evidence/wave8-recipe-neg.txt`.
  - Commit: `feat(engine): add a deterministic recipe runner for skill steps`
  - Recommended task executor category: `deep-high` -- new execution path that must interoperate with the existing tool layer.

- [x] 23. Add an AI-credit budget gate (spend only when deterministic options are exhausted)
  - References: `llmpool/`; `server/engine.go`; `llmrec/`; `config/`.
  - Acceptance: a run with a budget cap stops AI escalation at the cap and records the reason; deterministic work continues.
  - QA (happy): cap=1 fixture task makes exactly 1 LLM call; evidence `.omo/evidence/wave8-budget.txt`. (failure): cap=0 blocks all LLM calls but still runs deterministic steps; evidence `.omo/evidence/wave8-budget-neg.txt`.
  - Commit: `feat(engine): gate AI spend behind a deterministic-first budget`
  - Recommended task executor category: `deep-high`.

- [x] 24. Close the hunt loop: new CVEs/0-days + discovered keys feed back into the graph and profiles
  - References: `agent/tools.go` (findings/assets); `db` finding + asset graph; `llmrec/`; Wave 7 credential path.
  - Acceptance: a fixture finding + a fixture key flow into the graph/profiles and appear in the next planning round's context.
  - QA (happy): fixture finding appears in `graph_overview`; fixture key appears as a masked profile; evidence `.omo/evidence/wave8-hunt.txt`. (failure): a duplicate finding is deduped, not re-added; evidence `.omo/evidence/wave8-hunt-neg.txt`.
  - Commit: `feat(engine): feed findings and discovered keys back into the loop`
  - Recommended task executor category: `deep-high`.

### Wave 9 -- Single bootstrap entry

- [x] 25. Add the `forge bootstrap` subcommand (builds web+binary, runs discovery, seeds config, starts the loop; supports `--dry-run`)
  - References: `cmd/forge/main.go`; `build-cloud.sh`; Wave 7 discovery; Wave 8 loop.
  - Acceptance: `forge bootstrap --dry-run` prints each planned stage; `forge bootstrap` executes them in order.
  - QA (happy): dry-run lists all stages; evidence `.omo/evidence/wave9-cmd.txt`. (failure): a missing dependency fails with a clear message and non-zero exit; evidence `.omo/evidence/wave9-cmd-neg.txt`.
  - Commit: `feat(cli): add forge bootstrap subcommand`
  - Recommended task executor category: `unspecified-high`.

- [x] 26. Add thin shell wrappers (`bootstrap.sh`, `bootstrap.ps1`) that delegate to the subcommand
  - References: `start.sh` (style); `cmd/forge/main.go`.
  - Acceptance: each wrapper is a single invocation of `forge bootstrap` with argv passthrough; documented usage.
  - QA (happy): `sh bootstrap.sh --dry-run` delegates and prints the plan; evidence `.omo/evidence/wave9-wrap.txt`. (failure): a missing binary prints a clear message and exits non-zero; evidence `.omo/evidence/wave9-wrap-neg.txt`.
  - Commit: `feat(cli): add bootstrap wrappers`
  - Recommended task executor category: `quick`.

- [x] 27. Verify a fresh-checkout bootstrap end-to-end
  - References: `bootstrap.sh`; `docker-compose.yml`; Wave 8 loop.
  - Acceptance: a clean temp clone runs bootstrap -> `/api/health` 200 and the loop is started.
  - QA (happy): health 200 after bootstrap; evidence `.omo/evidence/wave9-e2e.txt`. (failure): bootstrap without a database fails clearly and does not half-start; evidence `.omo/evidence/wave9-e2e-neg.txt`.
  - Commit: `test(cli): verify fresh-checkout bootstrap`
  - Recommended task executor category: `unspecified-high`.

### Wave 10 -- Deployment (Kali-class image)

- [x] 28. Add a Kali-class apt toolset + Go/Ruby extras to the image (metasploit optional behind a build arg)
  - References: `Dockerfile`; `docker-compose.yml`; the CVE-hardening changes already in place (vim/telnet/whois never installed; apt upgrade present).
  - Acceptance: apt-installs nmap/sqlmap/hydra/john/nikto/gobuster/dnsutils/iputils-ping/netcat-openbsd; `nuclei` + `ffuf` via `go install`; `wpscan` via `gem install`; metasploit only when `--build-arg WITH_METASPLOIT=1` (Kali repo / omnibus); `forge -h` still runs.
  - QA (happy): `nmap --version && sqlmap --version && hydra -h && nuclei -version && ffuf -V && wpscan --version` succeed (metasploit default-skipped); evidence `.omo/evidence/wave10-tools.txt`. (failure): with `WITH_METASPLOIT` unset, `msfconsole` is absent but the build succeeds; evidence `.omo/evidence/wave10-tools-neg.txt`.
  - Commit: `feat(docker): ship a Kali-class toolset with optional metasploit`
  - Recommended task executor category: `unspecified-high`.

- [x] 29. Rebuild the own-image stack and verify end-to-end
  - References: `build-cloud.sh`; `dist/amd64/forge`; `docker-compose.yml`; `stack-up.ps1`.
  - Acceptance: `docker compose build` green; `docker compose up` healthy; `/api/health` 200; UI loads in English.
  - QA (happy): `curl /api/health` 200; evidence `.omo/evidence/wave10-stack.txt`. (failure): stopping PG makes health fail, proving the check is live; evidence `.omo/evidence/wave10-stack-neg.txt`.
  - Commit: `chore(docker): rebuild and verify the own-image stack`
  - Recommended task executor category: `unspecified-low`.

### Wave 11 -- Documentation close-out

- [x] 30. Document the new capabilities (bootstrap, discovery, deterministic decisions + execution, ingestion) in Chinese docs
  - References: `docs/repo-layout.md`; `README.md`; `docs/killchain-corpus-scope-check.md`.
  - Acceptance: docs describe every new entry point and capability; no stale references to `Autumn`/`jiwoochris`.
  - QA (happy): `grep -ri "Autumn-27\|jiwoochris" --include=*.md` empty (excl. `references/`); evidence `.omo/evidence/wave11-docs.txt`. (failure): a deliberately stale doc line is caught by the grep; evidence `.omo/evidence/wave11-docs-neg.txt`.
  - Commit: `docs: document bootstrap, discovery, deterministic loop and ingestion`
  - Recommended task executor category: `writing`.

- [x] 31. Publish-readiness audit (license/provenance, secrets, ignored paths, README identity block)
  - References: `LICENSE`; `NOTICE`; `.gitignore`; `README.md`; `docs/repo-layout.md`.
  - Acceptance: no secret tracked; `LICENSE`/`NOTICE` intact; README identity block names `forge` not `Autumn`; no `selfupdate` package or `Repo` constant remains.
  - QA (happy): repo secret scan clean; evidence `.omo/evidence/wave11-audit.txt`. (failure): a planted fake key is caught by the scan; evidence `.omo/evidence/wave11-audit-neg.txt`.
  - Commit: `chore(repo): publish-readiness audit`
  - Recommended task executor category: `unspecified-low`.

## Final verification wave

- [x] F1. Plan compliance audit -- every todo from Waves 1-11 is present and checked, no scope drift, `references/` untouched
  - Evidence: `.omo/evidence/final-compliance.md`
  - Recommended task executor category: `unspecified-high`.
- [x] F2. Code quality review -- `go vet ./...`, `npm run check`, no dead code/debug leftovers, no weakened tests
  - Evidence: `.omo/evidence/final-quality.md`
  - Recommended task executor category: `unspecified-high`.
- [x] F3. Real manual QA -- bootstrap on a clean checkout, UI in English, CJK renders, image tools present, discovery report, deterministic decision + recipe execution fixture
  - Evidence: `.omo/evidence/final-qa.md`
  - Recommended task executor category: `unspecified-high`.
- [x] F4. Ideal-state fidelity -- walk IS-1 ... IS-11 one-by-one against the delivered behaviour; any shortfall becomes a new `- [ ] N.` todo, never a note
  - Evidence: `.omo/evidence/final-ideal-state.md`
  - Recommended task executor category: `unspecified-high`.

## Commit strategy

- One commit per todo (the `Commit:` line above). Atomic, conventional-commit subjects.
- Wave 1 lands first and alone (it rewrites every import + runtime literal); do not mix it with hygiene or docs.
- `references/` is never staged; `pg/`, `pgdata/`, `extract/`, binaries, screenshots are never staged.
- Run `git status --porcelain` before each commit and confirm only intended paths are staged.

## Success criteria

| IS row | Proving todo(s) | QA scenario | Evidence path |
|---|---|---|---|
| IS-1 | 1, 2, 3, 31 | `grep -ri "Autumn-27\|jiwoochris"` (excl. `references/`) empty | `.omo/evidence/wave1-rename.txt`, `.omo/evidence/wave11-audit.txt` |
| IS-2 | 1, 3 | `go build ./...` + `go test -p 1 ./...` green; `go.mod` has no norma | `.omo/evidence/wave1-suite.txt` |
| IS-3 | 4, 5 | `git status --porcelain` clean of artifacts; `git check-ignore` covers them | `.omo/evidence/wave2-tree.txt` |
| IS-4 | 7, 8, 9 | docs Chinese; `check:i18n` green; live English UI/replies | `.omo/evidence/wave3-i18n.txt`, `.omo/evidence/wave3-replies.txt` |
| IS-5 | 7, 9 | strict UTF-8 decode; CJK renders under `chcp 65001` | `.omo/evidence/wave3-docs.txt` |
| IS-6 | 10, 11, 12, 13, 14, 15, 16, 17 | 7 skill packs load; `corpus_search` returns a hit | `.omo/evidence/wave5-skills.txt`, `.omo/evidence/wave6-search.txt` |
| IS-7 | 25, 26, 27 | `forge bootstrap --dry-run` plans all stages; fresh checkout boots | `.omo/evidence/wave9-cmd.txt`, `.omo/evidence/wave9-e2e.txt` |
| IS-8 | 18, 19, 20 | discovery lists CLIs; gated dedupe yields masked profiles | `.omo/evidence/wave7-creds.txt`, `.omo/evidence/wave7-cli.txt` |
| IS-9 | 21, 22, 23, 24 | fixture runs rule decision + recipe execution with 0 AI calls; budget gate honoured; findings/keys feed back | `.omo/evidence/wave8-det.txt`, `.omo/evidence/wave8-recipe.txt`, `.omo/evidence/wave8-budget.txt`, `.omo/evidence/wave8-hunt.txt` |
| IS-10 | 6, 28, 29 | `docker compose config` shows `forge` project/service/volume; image runs | `.omo/evidence/wave2-compose.txt`, `.omo/evidence/wave10-stack.txt` |
| IS-11 | 28, 29 | `nmap`/`sqlmap`/`hydra`/`nuclei`/`ffuf`/`wpscan` version checks inside the image | `.omo/evidence/wave10-tools.txt` |

### Wave 7b - Smart CLI readiness (follow-up, owner feedback)

- [x] 32. Stop treating "installed + --version" as usable: add explicit `configured` and `verified` readiness states, detect auth/config cheaply per CLI (no model turn), and never spend a turn on an unconfigured/unauthenticated CLI
  - References: `agent/cli/discover.go`, `agent/cli/probe.go`, `agent/cli/spec.go`, `agent/creds` (config/credential presence), `server/server_mgmt.go`.
  - Acceptance: the report separates `present` / `supported` / `configured` / `ready(verified)` and carries a per-CLI `remediation` hint (e.g. `run: claude login`); an installed-but-not-logged-in CLI is reported `configured=false, ready=false` WITHOUT any model turn; `deep=1` uses only non-turn status commands where the CLI exposes one; a model-turn probe happens only under an explicit opt-in flag and only for CLIs already marked configured; readiness results are cached with a short TTL; the routing layer refuses to dispatch work to a CLI that is not `configured && ready`.
  - QA (happy): live table shows at least one installed-but-unconfigured CLI correctly gated (no turn spent) and one configured CLI verified via a non-turn status check; a dispatch attempt to an unconfigured CLI is refused with the remediation hint.
  - QA (failure): a CLI whose status command reports logged-out is marked not-ready and is not probed with a turn; a CLI with no status command is left `verified=false, needs_probe=true` rather than being assumed usable.
  - Commit: `feat(cli): distinguish configured and verified CLI readiness`

### Wave 7c -- Ideal-state fidelity follow-ups (F4)

- [x] 33. Make the bootstrap wrappers work from a truly fresh checkout: when no `dist/<arch>/forge` binary exists, `bootstrap.sh`/`bootstrap.ps1` must fall back to `go run ./cmd/forge bootstrap "$@"` instead of exiting 2, and the fresh-checkout e2e must run without a prebuilt binary or a copied `node_modules` (so the `npm ci` stage is exercised).
  - Acceptance: in a temp archive of `git ls-files` with no `dist/`, no `forge`/`forge.exe`, and no `web/node_modules`, `bash bootstrap.sh --dry-run` and `pwsh -File bootstrap.ps1 --dry-run` print all 7 stages and exit 0; `FORGE_BIN` still takes precedence and an explicitly set but missing `FORGE_BIN` still exits 2 with a clear message; a non-dry-run fresh bootstrap reaches `/api/health` 200.
  - QA (happy): build the temp archive, run both wrappers with `--dry-run` (exit 0, 7 stages), then run the fresh bootstrap without `--skip-build` and poll `/api/health`; evidence `.omo/evidence/wave9-wrap-fresh.md`.
  - Evidence: .omo/evidence/wave9-wrap-fresh.md
  - Commit: `fix(cli): make bootstrap wrappers work from a fresh checkout`

- [x] 34. Make each of the seven reference skill packs execute its corpus mechanism, not only a read-only baseline plus a planner hand-off: add at least one guard-gated executable recipe per pack whose ordered steps perform the named mechanism (evasion, EDR interference, sandbox detection, payload generation, credential export, privilege escalation, tunneling) through the existing tool layer, and record per-step evidence.
  - Acceptance: each of the 7 packs has >=1 recipe with >=2 executed (non-handoff) steps that implement the mechanism; every step remains behind guard/approval and scope authorization; a fixture run records both step outputs with `llm_calls=0`; a denied approval aborts without executing.
  - QA (happy): `go test -run 'ReferenceSkills' ./server/` loads 7 packs; a fixture execution per pack runs >=2 steps and returns both outputs; evidence `.omo/evidence/wave5-skills-depth.md`.
  - Evidence: .omo/evidence/wave5-skills-depth.md
  - Commit: `feat(skills): execute the seven corpus mechanisms under the approval gate`

- [x] 35. Decrypt browser credential stores on macOS and Linux, not only Windows
  - Acceptance: macOS reads the Chromium key from the login Keychain and Linux from libsecret (`secret-tool`), both on the shared v10/v11 CBS envelope with PKCS#7; unsupported platforms keep a typed error; Windows DPAPI+AES-GCM is unchanged.
  - QA (happy): `GOOS=linux` and `GOOS=darwin` builds plus test compiles pass; Windows `go test ./agent/creds/` passes; evidence `.omo/evidence/final-quality.md` (post-fix section).
  - Commit: `feat(creds): decrypt browser stores on macOS and Linux`
