# Issues - forge-autonomous-hunt

Problems and gotchas encountered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---

## F4 ideal-state audit - 2026-11-01

- IS-1..IS-5 individually proven against todos 1-43 (full report: `.omo/qa/forge-autonomous-hunt/F4-fidelity.md`).
- BLOCKING (row 44): `runTypedPostCleanup` (`server/typed_post.go:70`) has zero callers; the no-LLM terminal (`server/typed_goal.go:247 markTypedLadderTerminal`) and planner-error/cancel/fail paths mark done without running the cleanup pack. Only objective/goal met calls `runCleanupForTask` (`server/engine.go:984,1038`).
- Evidence gaps (rows 45-46): `31-live-7phase.json` has 14 x `"llm_calls": null` phase rows (no per-phase 0 counts); `33-fullsuite.txt`'s only recorded `go test -p 1 ./...` exits 1, while the clean-env pass is a prose claim. F4 independently reran clean-env `go test -p 1 ./...` -> exit 0.
- Plan-text (row 47): Success criteria omits todo 12 (resume) and todo 9 (no-LLM terminal) from IS-2; todo 1's QA line says `git branch -a` lists only main + origin/main while the plan keeps other stale branches out of scope.
- F1/F2/F3 artifacts absent at audit time; F3 must run an operator-list target with the VPN tunnel up (the 31/32 local runs are pre-checks).
- Verdict: REJECT (blocking row 44 + evidence/plan-text rows 45-47 + F1-F3/F3 wave gates).
