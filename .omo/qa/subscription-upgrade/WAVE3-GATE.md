# Wave 3 gate

Date: 2026-12-19.

## Independent review

Initial source-and-diff review command:

```sh
codex exec --sandbox read-only -C /home/bryan/Projects/FORGE "Review only the staged Wave 3 remediation and W3-05 projection-watermark changes..."
```

Initial verdict: `VERDICT: REJECT`.

Findings and disposition:

- Forged untrusted-output markers could suppress the fence: fixed by always adding an outer fence and a marker-like payload regression test.
- Hint deduplication was check-then-insert: fixed with `ExplorationStore.AddHint`, one transaction-scoped PostgreSQL advisory lock, conversion of both current writers, and an eight-worker concurrency test.
- The projection migration removed an unshipped table: fixed by removing cleanup DDL entirely and creating triggers conditionally for schema reapplication.
- Session-injected tools bypassed assembly-time fencing: fixed with the final `agentcore.Options.TransformTool` pass, applied by all production agent sessions; TaskOutput and other raw-output readers are fenced.
- Cancelled rounds could commit a snapshot: fixed by checking the execution context while holding the same engine lock as `cancelExec`.

Final source-and-test review command:

```sh
codex exec --sandbox read-only -C /home/bryan/Projects/FORGE "Final focused re-review of staged Wave 3 only. Verify: TaskOutput is fenced after agentcore injection; projection commits serialize against cancelExec and rule/LLM paths cannot commit a cancelled context. Recheck atomic AddHint and non-destructive idempotent migration. Source/test review only. End exactly VERDICT: APPROVE, VERDICT: REJECT, or VERDICT: INCONCLUSIVE. Do not edit."
```

Final result (verbatim):

```
VERDICT: APPROVE
```

## Verification

`W3-05.md` records focused checks, `go vet`, `go build ./cmd/forge`, and the final full `./scripts/test-with-pg.sh -count=1` PASS run.

VERDICT: APPROVE
