# Learnings -- forge-ioc-graph-and-ui-cleanup

Conventions, patterns, and successful approaches discovered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---

## 2026-10-27 -- follow-up work (post-boulder)

- `bash` on PATH is WSL (`C:\Windows\system32\bash.exe`); Git Bash lives at `C:\Program Files\Git\bin\bash.exe`.
  Integration tests that need a POSIX shell with Windows path mapping and an overridable `$HOME` must use Git Bash,
  otherwise `d=/tmp/...` resolves to empty and the stub HOME is invisible.
- Recipe validation rejects shell `${var}` because `{var}` looks like a recipe placeholder. Write `$var` (no braces)
  or escape with `%{...}`. `TestEveryPackHasAnExecutableMechanismRecipe` catches this.
- `npm install -D @vitest/coverage-v8` installs but its native postinstall is blocked by this machine's npm
  `install-scripts` policy, so `vitest --coverage` hangs (900s timeout observed). Use Go coverage instead; the
  `scripts/coverage.sh` runner degrades gracefully when the provider is absent.
- `gofmt -l` flags most of the repo because the working tree stores CRLF. A pre-existing file's diff is a
  whole-file rewrite with textually identical `-`/`+` pairs (verified 718/718 on agent/tools_insert.go).
  New files written with LF are gofmt-clean; never run `gofmt -w` across pre-existing files (2k-line unrelated diff).
- Full Go suite is order/state dependent: on the long-lived dev DB six tests failed; on a fresh database all pass.
  Always verify with a fresh DB (`CREATE DATABASE forge_verify`) before blaming a change.
- The `??` mojibake the operator saw is the Windows console code page (cp1252/cp437), not the files: 1223 files
  scanned, 0 invalid UTF-8, 0 lossy `?`+CJK. Only two U+FFFD exist and both are deliberate `ToValidUTF8(s, "�")`
  arguments. Write evidence files as UTF-8 and read them with a tool rather than echoing CJK to the console.
- `writeErr` runs `trMsg`; the canonical catalogue keys are Korean and map to en/zh/es/ja in `server/errmsg_catalog.go`.
  English literals such as `task not found` are an established exception used by ~8 evidence handlers; new endpoints
  follow that same exception and are pinned by `evidence_file_localized_test.go` via `assertEnglishOutput`.
