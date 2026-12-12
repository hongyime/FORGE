# Target Feed Filter -- Rebuild Plan

**Status:** QUEUED -- implement after the kiro + opencode verification fix (t2c) is adopted.
**Date:** 2026-11-18
**Problem:** junk intake targets become live tasks and burn tokens. Dashboard shows
`xxxx.com`, `xxx.xxx.xxx.xxx`, `xxxx.nankai.edu.cn`, `el-autocomplete-suggestion.is`,
`nsrc-pagination.el-pagination.is`, `rap.is`, `td.in`, `is-right.is`, `www.shodan.io`.
Only `xxxx.com` produced findings (5 low). The rest burned 190k-689k input tokens each
for 0 findings (e.g. 22113 rap.is: 458k in, 14m; 22106 xxxx.com: 272k in, 15m).

## Evidence (2026-11-18 09:24 SGT)

- `feed/targets.txt`: 2,347 lines, 56 match `x{2,}` (e.g. `www.xxxx.com`,
  `www.xxxxxx.edu.cn`, `xx.xxx.xxx.xxx`, `admin.xxxx.com`, `xxxx.baidu.com`).
  Re-seeded from the old feed (`processed.log`) on 2026-11-02 -- the junk is baked in.
- DB: 13 tasks match `xxxx` / `xxx.xxx` / `x{3,}` patterns. Recent goals include
  `xxx.edu`, `xxxx.xxxxx.edu.cn`, `xxxx.nankai.edu.cn`, `xxx.xxx.xxx.xxx`.
- History: type filter built Oct 19 in commit `968f49da` (keep URL/domain/IPv4/cloud_ref;
  drop usernames/emails/phones/names/company/junk) was never enabled, needed a restart,
  and leaked 2.2% junk (561/25,000: Twitch CDN `.jpg` URLs, bracket junk like
  `https://kcell.kz/early-pay/[id`, scraped JS fragments). The Python files holding it
  (`forge/automation_target_feed.py`, `forge/targets_import.py`) were deleted Oct 28 in
  commit `a4b2688c` ("Remove deleted project files", 16,320 files, 2.9M lines) when the
  Python layer was wiped in the Go migration. No filter was ever rebuilt in Go.

## Root causes (current Go path)

- G1 -- `processFeedOnce` (`server/feed.go`) is the main path (25/cycle). It applies only
  `normalizeIntakeTarget` (syntax) + threat-intel URL drop + mega-domain rule, then POSTs
  to `/api/intake`. No DNS check, no placeholder/junk check.
- G2 -- `normalizeIntakeTarget` (`server/intake.go:45`) accepts any syntactically valid
  ICANN domain: `xxxx.com`, `xxx.xxx.xxx.xxx` (`.xxx` is a real TLD), `xxxx.nankai.edu.cn`,
  `el-autocomplete-suggestion.is` all pass. Syntax validity is not target validity.
- G3 -- DNS resolution alone cannot fix it: `xxxx.com`, `www.xxxx.com`, `xxxx.baidu.com`
  resolve (registered / wildcard DNS). DNS is necessary but not sufficient.
- G4 -- `feedTargetResolver` (`server/feed.go:21`, DNS check) is only used in
  `enqueueFeedTargets` (`server/feed.go:437`, seed/enqueue path), never in the main
  `processFeedOnce` path.
- G5 -- `classifyFeedTarget` (`server/feed_class.go:43`) separates by SOURCE
  (threat-intel vs observation vs inventory), not by target quality.
- G6 -- No value ranking. Feed is FIFO, 25/cycle. Junk ahead of real targets.

## The fix

### Phase 0 -- Stop the bleed (ops, no code, do first)

- Quarantine junk lines out of `feed/targets.txt` into `feed/targets-junk-<date>.txt`
  (audit copy, not deleted): all `x{2,}` placeholder lines, masked IPs, file-like and
  bracket-junk lines. Count before/after.
- Same pass over the seed corpus `feed/references-seeds.txt` so re-seeding does not
  re-supply junk. Check the seed cursor (`.seed-cursor.json`) still points at valid offsets.
- Do the file edit with the feed paused via the dashboard `feed_enabled` switch (or
  `FORGE_NO_FEED=1`), then re-enable. The file is consumed live (lines removed after
  intake), so do not edit it while the ticker is running.
- Leave the 13 done junk tasks in the DB as history (sunk token cost, already spent).
  No deletion -- deleting tasks needs the same care as the Nov 17 leaked-test cleanup.

### Phase 1 -- Validity gate in Go (code)

Add ONE gate, `isPlausibleTarget` (new, `server/feed.go` or `server/intake.go`), called
by BOTH `processFeedOnce` -> `/api/intake` AND `enqueueFeedTargets` / seed path, so no
path bypasses it. Rejections go to `feed/rejected.log` + `recordFeedClassEvent`
(reason string) + `recordDiscoveryMetric` -- that infra already exists.

Rules (reject if any matches):

1. **Type filter, re-implemented (Oct list):** keep `url`, `domain`, `ipv4`, `cloud_ref`;
   drop usernames, emails, phones, names, company, junk. In Go terms this is mostly
   already covered by `normalizeIntakeTarget` for domain/IP; apply it explicitly to URL
   inputs (strip to host first) and cloud refs.
2. **Placeholder / masked:** any label that is one repeated character, length >= 2
   (`xx`, `xxx`, `xxxx`, `aaa` ...). Covers `xxxx.com`, `xxx.xxx.xxx.xxx`,
   `xxxx.nankai.edu.cn`. Note: single-char labels stay allowed -- `x.com` is real.
   Also reject values containing `xxx`/`xxxx` as a full label.
3. **File-like / scraped fragments:** reject values ending in a file extension
   (`.jpg`, `.png`, `.css`, `.js`, `.svg`, `.pdf`, ...), values containing `[` or `]`,
   and values containing URL path/query leftovers. This is the old
   `_is_filename_like_target` rule, ported.
4. **DNS resolution in the main path:** apply `feedTargetResolver` in
   `processFeedOnce` / intake as well as enqueue. Keep the 2s timeout. Note the
   latency cost: up to 25 resolutions per tick -- run them concurrently with a bounded
   worker pool, or resolve lazily and keep the tick budget. Do not let a slow DNS
   stall the 2s ticker.
5. **Keep what already works:** `normalizeIntakeTarget`, threat-intel URL drop,
   mega-domain rule, `classifyFeedTarget` source separation -- all stay, the new gate
   runs after normalize and before intake.

### Phase 2 -- Value ranking (DECIDED 2026-11-18 by Bryan)

No ranking exists today. Bryan decided the definition on 2026-11-18 (verdict on 30
suggested signals). Ranking is a separate change on top of Phase 1.

**Tiers (FIFO inside each tier):**
- **P0** = live web service + known vuln (CVE match or public exploit for the
  service version). No ownership/authorization criterion -- everything in the feed
  is pre-authorized by design.
- **P1** = live web service, big surface.
- **P2** = resolves, no web service.
- **P3** = everything else.

**Signals that rank a target up (usable now):**
- Live web service on 80/443; multiple open ports (3+); exposed admin/login panel,
  `.env`, `.git`, open directory listing; many subdomains under one root; cloud refs
  attached (S3/Azure/GCS bucket, cloud storage URL); API surface found (api.,
  graphql, swagger/openapi); exposed remote access / DB ports (RDP, SSH, MySQL,
  Redis open to internet).
- Linked to a found credential or a prior FORGE finding (a foothold exists); leaked
  credential in the feed tied to this target.
- Freshness: newly registered domain (RDAP age days/weeks); new cert in CT logs;
  DNS changed recently.
- Exploitability: login page with default/weak credential surface; prior FORGE run
  on it found something.
- Source: urlscan-promoted target (see below); manually added or starred by Bryan
  (explicit intent beats any signal).
- Ordering mechanics: dynamic re-rank (recon finds ports/web -> promote; two cycles
  with zero open ports -> demote); per-org fairness cap (one org's subdomains can't
  starve everything else); score = findings per token spent.

**Signals that do NOT rank (cut by Bryan):** known brand / large org; bug-bounty
program in scope; own or client infra; critical sector (finance, health, gov,
energy). Do not use any of these.

**Narrowed signals:**
- Threat-intel link counts; breach-data link does NOT (no breach-data source exists).
- Curated-source boost applies to urlscan-promoted targets only. 5 curated sources
  exist in code (`nvd`, `kev`, `epss`, `advisory`, `urlscan`) but only urlscan
  produces targets (after asset-link promotion); the other 4 are context-only.

**What high-value is NOT:** raw fame (a famous domain with zero open ports is low
value); big-name alone (a small domain with an open admin panel outranks a big
brand with nothing exposed); feed position (FIFO order is the bug, not a signal).

**Prerequisites -- do these first, as part of item #2, before the gated signals can rank:**
- **P-A: build the CVE corpus index into the image.** `extract/index/bm25.json`
  exists in the repo (3.9MB, Oct 25) but is NOT in the live image
  (`/app/extract/index/` does not exist in the container; the Dockerfile never
  copies it). CVE matching is off live until this lands. Gates signal 3 (banner
  matches a known CVE).
- **P-B: Nuclei template refresh mechanism.** Templates are cloned at a pinned tag
  at build time into `/opt/nuclei-templates` and frozen; nothing pulls new
  templates while the system runs. Add a scheduled pull + rebuild or hot reload.
  Gates signal 18 (public exploit exists for the service version).

### Phase 3 -- Verification (before adopt)

- Unit tests: placeholder labels, masked IP, file-like, bracket junk, valid controls
  (`x.com` allowed, `yahoo.com` allowed, `1.1.1.1` allowed, `www.bbc.co.uk` allowed).
- Dry-run: run the gate over the current 2,347-line `feed/targets.txt` offline and
  report accept/reject counts + the reject list. No tasks created.
- Live cycle check after adopt: junk lines land in `rejected.log`, valid targets still
  flow, dashboard shows no new `xxxx` tasks. Existing suites pass
  (`server` feed/intake tests, `agent/cli`, `db`).
- Phase 2 verification: dry-run the ranker over the feed file offline and report
  tier distribution (P0/P1/P2/P3 counts); every P0 target is verifiably live-web +
  known-vuln (CVE match after P-A, template match after P-B). After adopt: P0
  targets are consumed before P1, and no P3 target jumps ahead of a P0.
- Rollout follows the standard pattern: local main -> test image (regenerate binary
  with release ldflags, clean build) -> fresh Codex vet -> push + adopt + live verify.

## Risks / notes

- DNS in the main path adds latency -- bound it (see rule 4).
- Placeholder regex must not over-reject: legit short/repeated-char domains are rare
  but exist; the repeated-single-char-label rule is deliberately narrow.
- `x.com` stays allowed. `.xxx` TLD stays allowed (only placeholder *labels* are rejected).
- The seed cursor (`.seed-cursor.json`) and `imports/target-feed.json` (if present) need
  a check after the corpus cleanup so seeding does not stall or re-queue junk.

---

## Task Breakdown (Exact)

Delegation rule (same as item #3): each task is dispatched with only its own
slice -- its description, the files it touches, and its acceptance criteria. Never
the full plan. No agent sees the full picture.

Every task: local main only, no push, no live touches, focused tests, isolated
proof (test image with release ldflags, disposable Postgres where the task touches
the DB), then a fresh vet before adopt.

### Phase 0 -- Stop the bleed (ops, no code)

*   **0.1 Quarantine junk from `feed/targets.txt`.** Pause the feed (dashboard
    `feed_enabled` switch or `FORGE_NO_FEED=1`), move all `x{2,}` placeholder
    lines, masked IPs, file-like and bracket-junk lines to
    `feed/targets-junk-<date>.txt` (audit copy, not deleted). Count lines
    before/after. Acceptance: quarantine file holds the junk, feed file holds only
    the rest, counts add up.
*   **0.2 Same pass over the seed corpus.** Quarantine junk lines from
    `feed/references-seeds.txt`; check `.seed-cursor.json` still points at valid
    offsets. Same pause window as 0.1. Acceptance: no junk line remains in the
    seed corpus; cursor valid.
*   **0.3 Re-enable + verify.** Re-enable the feed, confirm intake flows and the
    next cycles consume valid targets only. Depends on 0.1, 0.2. Acceptance: feed
    running, no new junk task created in the next cycles.

### Phase 1 -- Validity gate (code)

*   **1.1 `isPlausibleTarget` gate + rejection logging.** New gate function
    (`server/feed.go` or `server/intake.go`): placeholder/masked labels, file-like
    / bracket junk, Oct type filter. Rejections go to `feed/rejected.log` +
    `recordFeedClassEvent` + `recordDiscoveryMetric`. Unit tests: placeholder
    labels, masked IP, file-like, bracket junk, valid controls (`x.com`,
    `yahoo.com`, `1.1.1.1`, `www.bbc.co.uk` allowed). Foundation for 1.2-1.4.
    Acceptance: all unit tests pass; every rejection carries a reason string.
*   **1.2 Wire the gate into `processFeedOnce` -> `/api/intake`.** Depends on 1.1.
    Parallel with 1.3, 1.4. Acceptance: a junk line in `targets.txt` is rejected
    before intake; a valid line still creates a task (isolated proof).
*   **1.3 Wire the gate into `enqueueFeedTargets` / seed path.** Depends on 1.1.
    Parallel with 1.2, 1.4. Acceptance: a junk seed item is rejected; a valid
    seed item still enqueues.
*   **1.4 DNS resolution in the main path.** Apply `feedTargetResolver` in
    `processFeedOnce` / intake as well as enqueue. Bounded worker pool, 2s
    timeout; must not stall the 2s ticker. Depends on 1.1. Parallel with 1.2,
    1.3. Acceptance: a non-resolving domain is rejected in the main path; tick
    budget holds under load (timed test).
*   **1.5 Tests + dry-run + isolated proof.** Focused suites (`server` feed/intake
    tests, `agent/cli`, `db`) plus an offline dry-run of the gate over the
    2,347-line feed (accept/reject counts + reject list, no tasks created) plus an
    isolated image run. Depends on 1.2-1.4. Acceptance: dry-run counts reported;
    image run shows junk in `rejected.log`, valid targets flowing.

### Prerequisites P-A, P-B (for the Phase 2 gated signals)

*   **P-A Build the CVE corpus index into the image.** Add a Dockerfile step
    copying `extract/index/bm25.json` (exists in repo, 3.9MB, Oct 25) to
    `/app/extract/index/` in the image. Verify the file is present in the test
    image and non-web CVE matching works in isolated proof. Independent of Phase
    0/1 -- parallel workstream. Acceptance: `/app/extract/index/bm25.json` exists
    in the test image; a versioned non-web banner matches a CVE.
*   **P-B Nuclei template refresh mechanism.** Templates are pinned at build time
    in `/opt/nuclei-templates` and frozen. Add a scheduled pull + rebuild or hot
    reload so templates stay current while the system runs; record the template
    version used. Independent of Phase 0/1 -- parallel workstream. Acceptance: a
    refresh run pulls a newer template set and the version is recorded; no manual
    rebuild needed for the next refresh.

### Phase 2 -- Value ranking (code)

*   **2.1 Ranker: score + tier assignment.** Score function and tier assignment
    (P0 live web + known vuln, P1 live web big surface, P2 resolves no web, P3
    rest) from recon facts: live web, open ports, CVE match, exploit match,
    cloud refs, API surface, exposed ports, credential/finding links, freshness
    (RDAP age, CT first-seen, DNS change), threat-intel link, urlscan provenance,
    manual star. CVE/exploit inputs are pluggable -- they wire in when P-A/P-B
    land; until then the ranker runs without them. Depends on 1.5; can start
    alongside P-A/P-B with stubs. Acceptance: fixture targets score into the
    expected tiers; cut signals (brand, bug-bounty, own/client infra, sector)
    never affect the score (unit test).
*   **2.2 Feed ordering by tier.** Consume P0 first, then P1, P2, P3; FIFO inside
    each tier; per-org fairness cap. Depends on 2.1. Parallel with 2.3, 2.4.
    Acceptance: a mixed fixture queue is consumed in tier order; one org's
    subdomains do not starve the rest.
*   **2.3 Dynamic re-rank.** Promote when recon finds ports/web; demote after
    two cycles with zero open ports. Depends on 2.1. Parallel with 2.2, 2.4.
    Acceptance: fixture target promotes after a ports-found recon and demotes
    after two empty cycles.
*   **2.4 Findings-per-token score tracking.** Record cost/yield per target and
    feed it into the rank. Depends on 2.1. Parallel with 2.2, 2.3. Acceptance:
    a high-yield cheap target outranks a low-yield expensive one in a fixture.
*   **2.5 Tests + dry-run + isolated proof.** Focused suites plus an offline
    dry-run of the ranker over the feed file (tier distribution P0/P1/P2/P3) plus
    an isolated image run: P0 consumed before P1, no P3 jumps ahead of a P0.
    Depends on 2.2-2.4. Acceptance: tier distribution reported; image run shows
    tier-ordered consumption.

### Order map (waves + parallel workstreams)

*   **Wave 1 (parallel, 4 streams):** Phase 0 ops (0.1-0.3) . 1.1 gate core .
    P-A corpus index . P-B template refresh.
*   **Wave 2 (parallel, 2 streams, after 1.1):** 1.2 + 1.3 wiring . 1.4 DNS in
    main path.
*   **Wave 3:** 1.5 verification (after Wave 2) . 2.1 ranker (after 1.5; stubs for
    gated signals until P-A/P-B land).
*   **Wave 4 (parallel, 3 streams, after 2.1):** 2.2 ordering . 2.3 dynamic
    re-rank . 2.4 token score.
*   **Wave 5:** 2.5 verification -> fresh vet -> adopt.
