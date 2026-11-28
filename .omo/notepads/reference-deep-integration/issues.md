# Issues - reference-deep-integration

Problems and gotchas encountered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---

## Ticket 20 -- transient shared-worktree build breaks (not caused by this ticket)

- During implementation `server/privesc_cloud_rules_test.go` (concurrent ticket) declared `ruleByID`, colliding with `server/ptr_rule_test.go`. It was resolved by the concurrent commit `76b334c2`; plain `go test ./server ./agent/rules -run 'CloudDispatch|CloudDetect'` passed after that.
- After the same commit, `server/exfil.go` carries three unused imports (`encoding/json`, `os`, `path/filepath`) and breaks `go build ./...` / `go vet ./...` for the whole server package. This is unrelated to cloud-dispatch; verification used a read-only overlay that drops those imports. Re-run the plain build once the exfil ticket lands its fix.
