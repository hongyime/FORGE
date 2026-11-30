# APT/TTP + DVWA plan review

- Reviewed commit requested: `910c1216d9fe1e76b09bc4f1357c974cc66fa681`.
- Checkout observed at review start/end: `38e3010f620f38079f32c23dfeddf1b4f090eff3` on `main`; it has one worktree. The requested base is therefore no longer `HEAD`.
- Scope: the ten supplied checks only. No product code, safety control, worktree, remote, target, or live service was changed.

## Checklist

1. **FAIL — base / main / worktree.** `git rev-parse HEAD` returned `38e3010f620f38079f32c23dfeddf1b4f090eff3`, not the requested reviewed SHA. The branch and worktree portions are correct (`main`, one worktree), but the combined condition fails. `git log 910c121..HEAD` contains seven intervening dependency/heartbeat/config commits.
2. **FAIL — scoped VPN and egress exception.** The existing bypass is global: `config/config.go:178-180` reads only `FORGE_SKIP_VPN_CHECK`; `server/server.go:1998-2005` and `server/intake.go:179-185` apply it without a target predicate. `server/feed.go:297-304` and `server/rediscovery.go:74-86` gate all paths through unscoped egress checks. The only relevant tests prove the global bypass, `server/createtask_vpn_test.go:15-42`; the two required lab/prod tests are absent.
3. **FAIL — lab feed segregation/provenance.** `server/feed.go:40-45,62-66` accepts `FORGE_TARGET_FEED` as one generic feed path, with no lab provenance value or target classification. `server/feed_test.go:470-484` proves its target is made into an ordinary task goal. No lab feed isolation or non-leak test exists.
4. **FAIL — disposable final DB runner.** The only DB suite helper fixes both the database and destructive recreation to `forge_test`: `scripts/test-with-pg.sh:16,29-37`; no unique-name runner exists. `go vet ./...` and `go build ./cmd/forge` completed successfully in this checkout, but that cannot satisfy the missing disposable-runner requirement.
5. **FAIL — grader artifact schema and invalid-fixture validation.** No APT/DVWA grader artifact or schema/test path exists in the reviewed tree; the nearest generic verdict support is `db/findings.go:70-134`, which has no grader JSON schema, MITRE source, selection rule, or exit-code contract.
6. **FAIL — APT four-check/90% fixed denominator gate.** `server/recipe_sync_cron.go:21-44` registers only KEV, GTFOBins, LOLBAS, and nuclei jobs; no APT catalog or grader is present. No code/test defines four binary technique checks, a fixed denominator, or a 90% gate.
7. **FAIL — DVWA 56-cell/exploitable-cell gate.** No DVWA key, matrix, cell-comparison code, or test exists. The only requested 56-cell and impossible-finding rules have no implementation evidence.
8. **FAIL — safety-control preservation cannot be accepted.** The reviewed tree still exposes a global environment-controlled VPN bypass (`config/config.go:178-180`) and uses it at admission (`server/server.go:1998-2005`), contrary to the required scoped safety boundary. The intervening diff has no `references/`, `Kiro`, or `.kiro` path, but that does not cure the unsafe global bypass.
9. **PASS (static tracked-tree check) — no VT key exposure found.** The tracked-tree search for `virustotal`, `virus_total`, `VT_API`, and `vt.*key`, excluding vendored SBOM/reference material, found only the classifier keyword at `scripts/classify-references/classify.py:171`; it found no VT integration, key, log, or report. This is not a network or ignored/untracked-file secret scan.
10. **FAIL — phase reports with verbatim exit codes.** The state ledger ends with unrelated integration timing verification at `.agents/STATE.md:166-168`; no APT/DVWA phase report or agent-log report artifact exists in the reviewed tree. Consequently, verbatim final-suite and vet exit-code reports are not available.

## Commands and limits

- Inspected `git status --short`, `git rev-parse HEAD`, `git branch --show-current`, `git worktree list`, `git log 910c121..HEAD`, revision-pinned source with line numbers, tracked file paths, and targeted static searches.
- Ran `go vet ./...` and `go build ./cmd/forge` on the current checkout; both completed successfully.
- Did not implement anything, run live targets, pull/rebase/push, probe Windows SSH reachability, or test VT network behavior. The requested review SHA could be inspected from Git but was no longer the checkout `HEAD`.

VERDICT: REJECT
