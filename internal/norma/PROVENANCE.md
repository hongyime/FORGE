# Provenance

This directory is a vendored copy of the third-party Go SDK `norma`.

| Field | Value |
|---|---|
| Upstream module | the `norma` SDK, v0.4.3 |
| Version | `v0.4.3` |
| Upstream repository | the third-party `norma` Go SDK, v0.4.3. Upstream repository coordinates are recorded only in the local Go module cache and are intentionally not reproduced in this repository. |
| Source of the copied files | Go module cache copy of the upstream `norma` v0.4.3 module zip |
| Vendored on | 2026-10-25 |
| Vendored into | `forge/internal/norma` |

## What was copied

Every non-test `.go` file (101 files) from the upstream packages `agentcore`, `compaction`,
`coordinator`, `harness`, `hook`, `llm`, `mcp`, `memory`, `noa`, `noaadapter`, `permission`,
`plan`, `skill`, `subagent`, `tool`, and `transcript`, plus `README.md` (with the upstream
module-path clause removed; otherwise unchanged).

Deliberately not copied:

- `cmd/` and `examples/` - unused `main` packages, not part of this product.
- `*_test.go` (98 files) - the SDK's own test suite, not part of this product's suite.
- `go.mod`, `go.sum`, `.gitignore` - the dependency is now part of this module's graph.

There are no `//go:embed` directives and no non-Go runtime assets in the upstream
packages that were copied, so no data files, templates, or fixtures were needed.

## Modifications

The code is vendored unmodified except for import-path rewriting: every self-import of
an upstream `norma` package was rewritten to `forge/internal/norma/<pkg>`. No logic,
formatting, comments, or package names were changed.

## Licence

The upstream `v0.4.3` module zip contains no `LICENSE`, `NOTICE`, or `COPYING` file, so
none could be carried over. Provenance and attribution are recorded here instead; upstream
remains the sole author of this code. If upstream publishes licence terms later, that file
belongs in this directory unmodified.