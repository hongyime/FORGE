# Todo 35 research -- source/supply-chain audit tooling

Date: 2026-11-01. Scope: decide whether FORGE should ship a deterministic
`source_audit` tool wrapping external repo/supply-chain scanners, or record a
NO-GO.

## Candidates evaluated

| Tool | Role | License | Packaging reality |
| --- | --- | --- | --- |
| gitleaks | repo secret scan | MIT | single Go binary, GitHub releases |
| trufflehog | repo secret scan | AGPL-3.0 | single Go binary |
| semgrep | SAST | LGPL-2.1 | Python package / container |
| opengrep | SAST (semgrep fork) | LGPL-2.1 | binary/container, young project |
| osv-scanner | lockfile CVE scan | Apache-2.0 | single Go binary |
| trivy | deps + IaC + SBOM | Apache-2.0 | single binary, large DB downloads |
| syft | SBOM | Apache-2.0 | single Go binary |

Sources: project repositories (github.com/gitleaks/gitleaks,
github.com/trufflesecurity/trufflehog, github.com/semgrep/semgrep,
github.com/opengrep/opengrep, github.com/google/osv-scanner,
github.com/aquasecurity/trivy, github.com/anchore/syft).

## Assessment

- **Licensing:** none of the candidates blocks use. Wrapping an installed
  binary is not linking, so even AGPL/LGPL tools are usable without vendoring.
- **Packaging / determinism:** FORGE's deterministic tools wrap pinned tool
  argv with bounded output and a stable parser. No candidate has a pinned
  version + checksum install path in this repo or the runtime image; output
  schemas (and trivy's DB downloads) vary by version and network state.
- **Supply-chain risk:** running unpinned third-party scanners against the
  operator's hosts/repos, with network and filesystem access, adds a new
  supply-chain surface with no verification step in this wave.
- **Testability:** the suite has no scanner binaries; a fake exec seam would
  only prove argv plumbing, not real detection parity, and vendoring binaries
  is forbidden by the task constraints.

## Verdict: NO-GO

No `source_audit` tool, `source-audit-recipes` pack or `source-audit-dispatch`
rule is added in this wave. Re-evaluate when the project has (a) pinned scanner
versions with checksums in the image build, (b) a versioned output adapter per
tool, and (c) a hermetic fixture that exercises the real binary in CI. The
NO-GO is asserted by `TestSourceAuditMemoRecordsNoGo` (memo exists, no tool
registered).
