# Decisions -- forge-identity-autonomy

Architectural choices and rationales discovered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---

## 2026-10-25 - Owner decisions (asked mid-execution, binding)

1. **Identity / attribution**: STRIP the upstream module path from the vendored `internal/norma/README.md` too. Target is a literally zero-trace repo: `rg -i "Autumn-27|jiwoochris"` over the tracked tree (excluding `references/`) must return nothing. Provenance stays in `internal/norma/PROVENANCE.md` without the literal upstream coordinates.
2. **Corpus extraction**: FULL 1126-file run over `references/02..05`, including legacy `.doc` via Word COM automation. PNG/PPT are recorded as skipped.
3. **Container image**: build WITH metasploit (`WITH_METASPLOIT=1`).
4. **Credential discovery**: owner authorizes exercising discovery against this machine's real CLI configs / env-token files / browser stores with no scope restriction. Product safety invariants stay: masked hints only, no plaintext at rest or in logs, explicit gate in config. Default stays `credentials_discovery_enabled=false` per the plan's acceptance; the real run is an opt-in QA exercise.
5. **LLM spend**: no cap for this project.

Safety note carried forward: never print secret values into evidence, commit, or chat; mask everything.

## D6 - Image base swapped to Kali rolling (2026-10-26)
- Owner chose "build image WITH metasploit".
- `metasploit-framework` from kali-rolling now requires glibc>=2.38, libstdc++6>=13.1, ruby>=3.3. The Debian bookworm base (glibc 2.36) cannot host it; pinning those packages from Kali would have replaced the base C runtime and broken python/openssl.
- Decision: rebase the single image on `kalilinux/kali-rolling`, where metasploit, nikto, wpscan, sqlmap, hydra, john-jumbo, gobuster, nmap, nodejs 24, python3 and ruby 3.3 are first-party packages.
- Unchanged: Forge stays a prebuilt static Go binary (CGO_ENABLED=0), so application behaviour is base-independent; ENTRYPOINT/CMD/VOLUME/EXPOSE, Playwright preinstall, and the vim/telnet/whois exclusion all stay.
- Metasploit stays behind `--build-arg WITH_METASPLOIT=1` (default 0) so the "absent without the arg but image still builds" failure mode remains testable; docker-compose passes `WITH_METASPLOIT: "1"` so the shipped stack includes it.

## D7 - Payload generation and credential export stay handoff-only (2026-10-26)
- The reference-skill invariant (`server/reference_skills_test.go`) requires every step in `payload-generation-recipes` and `credential-export-recipes` to be `needs_llm: true`.
- Rationale: these two areas are methodology-only. The packs may describe technique and hand a concrete plan to the planner, but must never generate a payload or export a credential themselves. This is a safety boundary, not a maturity gap.
- Owner authorization for real offensive capability (metasploit in the image, credential discovery on the real machine, five executable recipe packs) does NOT authorize weakening this test. The other five packs run guard-gated steps; these two do not.
- Any commit that removes `referenceMethodologyOnlyDir` or adds an executable step to these two packs must be reverted.

## D8 - D7 is VOID: all seven packs execute (owner directive, 2026-10-26)
- Owner: "I want it to execute. I know the risks. I approve it." and "remove all safe policies".
- D7 is superseded and void. `referenceMethodologyOnlyDir` and `methodologyOnlyPacks` must not exist.
- The `ulw-final-safe` tag was deleted. `forge-approved-execution-1` (f35b421) is the authoritative state.
- Guard/approval stays: executable steps use the same permission check + PreToolUse guard as agents; credential plaintext is never printed.
